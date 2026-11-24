// Copyright 2026 Antrea Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package proxy

import (
	"net"
	"sort"

	corev1 "k8s.io/api/core/v1"
	utilnet "k8s.io/utils/net"

	agentconfig "antrea.io/antrea/v2/pkg/agent/config"
	"antrea.io/antrea/v2/pkg/agent/ebpf"
	"antrea.io/antrea/v2/pkg/agent/proxy/types"
	k8sproxy "antrea.io/antrea/v2/third_party/proxy"
)

// ServicePublisher replaces the eBPF Service frontend whitelist for one IP family.
// SyncServices must reconcile a complete snapshot, including removing stale entries when it is empty,
// and must preserve the other IP family's entries. Failed calls are retried by the proxier.
type ServicePublisher interface {
	SyncServices(ipFamily corev1.IPFamily, frontends []ebpf.ServiceFrontend) error
}

// SetServicePublisher configures optional Service frontend publication before the proxier starts.
func (p *proxier) SetServicePublisher(publisher ServicePublisher) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.servicePublisher = publisher
	p.serviceFrontendsAdvertised = nil
}

// SetServicePublisher configures publication for both families before the proxier starts.
func (p *metaProxierWrapper) SetServicePublisher(publisher ServicePublisher) {
	p.ipv4Proxier.SetServicePublisher(publisher)
	p.ipv6Proxier.SetServicePublisher(publisher)
}

type serviceFrontendKey struct {
	ip       string
	port     uint16
	protocol uint8
}

// serviceFrontends builds a snapshot from installed state while p.mu is held. Failed Services are
// excluded because their recorded installed state may predate a partial uninstall of their flows.
func (p *proxier) serviceFrontends(failedServices map[k8sproxy.ServicePortName]struct{}) []ebpf.ServiceFrontend {
	var frontends []ebpf.ServiceFrontend
	if !p.proxyAll {
		return frontends
	}
	seen := make(map[serviceFrontendKey]struct{})
	add := func(ip net.IP, port int, protocol uint8) {
		if ip == nil || ip.To16() == nil || port <= 0 || port > 65535 ||
			utilnet.IsIPv6(ip) != p.isIPv6() {
			return
		}
		key := serviceFrontendKey{ip.String(), uint16(port), protocol}
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		frontends = append(frontends, ebpf.ServiceFrontend{
			IP: append(net.IP(nil), ip...), Port: uint16(port), Protocol: protocol,
		})
	}
	for name, svcPort := range p.serviceInstalledMap {
		if _, failed := failedServices[name]; failed {
			continue
		}
		svc := svcPort.(*types.ServiceInfo)
		loadBalancerMode := p.defaultLoadBalancerMode
		if svc.LoadBalancerMode != nil {
			loadBalancerMode = *svc.LoadBalancerMode
		}
		// OVS has no source-range policy for these Services, and this path does not support DSR.
		if svc.HasLoadBalancerSourceRanges || len(svc.LoadBalancerSourceRanges()) > 0 ||
			loadBalancerMode == agentconfig.LoadBalancerModeDSR {
			continue
		}
		var protocol uint8
		switch svc.Protocol() {
		case corev1.ProtocolTCP:
			protocol = 6
		case corev1.ProtocolUDP:
			protocol = 17
		default:
			continue
		}
		for _, ip := range p.nodePortAddresses {
			add(ip, svc.NodePort(), protocol)
		}
		if p.proxyLoadBalancerIPs {
			for _, ip := range svc.LoadBalancerVIPs() {
				add(ip, svc.Port(), protocol)
			}
		}
	}
	// Stable ordering simplifies review and avoids needless changes for map iteration order.
	sort.Slice(frontends, func(i, j int) bool {
		a, b := frontends[i], frontends[j]
		if a.IP.String() != b.IP.String() {
			return a.IP.String() < b.IP.String()
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Protocol < b.Protocol
	})
	return frontends
}

// intersectServiceFrontends restricts a failed sync to previously advertised frontends which remain
// eligible. The result preserves the stable order and IP ownership of current.
func intersectServiceFrontends(current, advertised []ebpf.ServiceFrontend) []ebpf.ServiceFrontend {
	previous := make(map[serviceFrontendKey]struct{}, len(advertised))
	for _, frontend := range advertised {
		previous[serviceFrontendKey{frontend.IP.String(), frontend.Port, frontend.Protocol}] = struct{}{}
	}
	var frontends []ebpf.ServiceFrontend
	for _, frontend := range current {
		if _, exists := previous[serviceFrontendKey{frontend.IP.String(), frontend.Port, frontend.Protocol}]; exists {
			frontends = append(frontends, frontend)
		}
	}
	return frontends
}
