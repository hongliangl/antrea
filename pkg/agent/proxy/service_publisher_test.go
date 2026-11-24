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
	"fmt"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	corev1 "k8s.io/api/core/v1"

	agentconfig "antrea.io/antrea/v2/pkg/agent/config"
	"antrea.io/antrea/v2/pkg/agent/ebpf"
	"antrea.io/antrea/v2/pkg/agent/openflow"
	antreatypes "antrea.io/antrea/v2/pkg/agent/types"
	binding "antrea.io/antrea/v2/pkg/ovs/openflow"
	k8sproxy "antrea.io/antrea/v2/third_party/proxy"
)

type servicePublisherFunc func(corev1.IPFamily, []ebpf.ServiceFrontend) error

func (f servicePublisherFunc) SyncServices(family corev1.IPFamily, frontends []ebpf.ServiceFrontend) error {
	return f(family, frontends)
}

func TestServiceFrontends(t *testing.T) {
	tests := []struct {
		name         string
		mutate       func(*proxier, *corev1.Service)
		wantNodePort bool
		wantLB       bool
	}{
		{name: "NodePort and LoadBalancer only", wantNodePort: true, wantLB: true},
		{name: "proxyAll disabled", mutate: func(p *proxier, _ *corev1.Service) { p.proxyAll = false }},
		{
			name:         "LoadBalancer disabled",
			mutate:       func(p *proxier, _ *corev1.Service) { p.proxyLoadBalancerIPs = false },
			wantNodePort: true,
		},
		{
			name:   "no NodePort allocation",
			mutate: func(_ *proxier, s *corev1.Service) { s.Spec.Ports[0].NodePort = 0 },
			wantLB: true,
		},
		{
			name:   "no configured NodePort addresses",
			mutate: func(p *proxier, _ *corev1.Service) { p.nodePortAddresses = nil },
			wantLB: true,
		},
		{name: "DSR annotation", mutate: func(_ *proxier, s *corev1.Service) {
			s.Annotations[antreatypes.ServiceLoadBalancerModeAnnotationKey] = "dsr"
		}},
		{name: "default DSR", mutate: func(p *proxier, _ *corev1.Service) {
			p.defaultLoadBalancerMode = agentconfig.LoadBalancerModeDSR
		}},
		{name: "source ranges", mutate: func(_ *proxier, s *corev1.Service) {
			s.Spec.LoadBalancerSourceRanges = []string{"192.0.2.0/24"}
		}},
		{name: "allow all source range", mutate: func(_ *proxier, s *corev1.Service) {
			s.Spec.LoadBalancerSourceRanges = []string{"0.0.0.0/0"}
		}},
		{name: "legacy source ranges", mutate: func(_ *proxier, s *corev1.Service) {
			s.Annotations[corev1.AnnotationLoadBalancerSourceRangesKey] = "192.0.2.0/24"
		}},
		{name: "unsupported SCTP", mutate: func(_ *proxier, s *corev1.Service) { s.Spec.Ports[0].Protocol = corev1.ProtocolSCTP }},
	}
	for _, ipv6 := range []bool{false, true} {
		for _, protocol := range []corev1.Protocol{corev1.ProtocolTCP, corev1.ProtocolUDP} {
			for _, tt := range tests {
				t.Run(fmt.Sprintf("IPv6=%t/%s/%s", ipv6, protocol, tt.name), func(t *testing.T) {
					ctrl := gomock.NewController(t)
					of, route := getMockClients(ctrl)
					nodeIP := svcNodePortIP(ipv6)
					p := newFakeProxier(route, of, []net.IP{nodeIP, nodeIP, nil}, openflow.NewGroupAllocator(), ipv6, withProxyAll)
					s := makeTestLoadBalancerService(&svcPortName, svc1IP(ipv6), []net.IP{externalIP(ipv6)},
						[]net.IP{loadBalancerIP(ipv6)}, []net.IP{loadBalancerIPModeProxyIP(ipv6)},
						80, 30008, protocol, nil, nil, corev1.ServiceExternalTrafficPolicyCluster)
					if tt.mutate != nil {
						tt.mutate(p, s)
					}
					makeServiceMap(p, s)
					p.serviceChanges.Update(p.serviceMap)
					require.Empty(t, p.serviceFrontends(nil), "desired Services must not be published before installation")
					p.serviceInstalledMap = p.serviceMap
					var want []ebpf.ServiceFrontend
					proto := uint8(6)
					if protocol == corev1.ProtocolUDP {
						proto = 17
					}
					if tt.wantNodePort {
						want = append(want, ebpf.ServiceFrontend{IP: nodeIP, Port: 30008, Protocol: proto})
					}
					if tt.wantLB {
						want = append(want, ebpf.ServiceFrontend{IP: loadBalancerIP(ipv6), Port: 80, Protocol: proto})
					}
					assert.ElementsMatch(t, want, p.serviceFrontends(nil))
				})
			}
		}
	}
}

func TestServicePublisherSyncLifecycle(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		t.Run(fmt.Sprintf("IPv6=%t", ipv6), func(t *testing.T) {
			ctrl := gomock.NewController(t)
			of, route := getMockClients(ctrl)
			nodeIP := svcNodePortIP(ipv6)
			p := newFakeProxier(route, of, []net.IP{nodeIP}, openflow.NewGroupAllocator(), ipv6, withProxyAll)
			s := makeTestNodePortService(&svcPortName, svc1IP(ipv6), nil, 80, 30008, corev1.ProtocolTCP,
				nil, corev1.ServiceInternalTrafficPolicyCluster, corev1.ServiceExternalTrafficPolicyCluster)
			var snapshots [][]ebpf.ServiceFrontend
			publishFailure := false
			p.SetServicePublisher(servicePublisherFunc(func(family corev1.IPFamily, frontends []ebpf.ServiceFrontend) error {
				assert.Equal(t, p.ipFamily, family)
				assert.True(t, p.SyncedOnce(), "readiness must be available independently of publication")
				snapshots = append(snapshots, frontends)
				if publishFailure {
					return fmt.Errorf("map update failed")
				}
				return nil
			}))
			require.NoError(t, p.syncProxyRules())
			require.Empty(t, snapshots, "wait for informer initialization")
			makeServiceMap(p, s)
			p.endpointsChanges.OnEndpointsSynced()
			of.EXPECT().InstallServiceGroup(gomock.Any(), false, gomock.Any()).Return(nil).AnyTimes()
			installFailure := true
			of.EXPECT().InstallServiceFlows(gomock.Any()).DoAndReturn(func(cfg *antreatypes.ServiceConfig) error {
				if cfg.IsNodePort && installFailure {
					return fmt.Errorf("bundle failed")
				}
				return nil
			}).AnyTimes()
			route.EXPECT().AddNodePortConfigs(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
			require.Error(t, p.syncProxyRules())
			require.Len(t, snapshots, 1)
			require.Empty(t, snapshots[0], "partial OVS installation must not advertise additions")
			installFailure = false
			publishFailure = true
			require.ErrorContains(t, p.syncProxyRules(), "map update failed")
			require.Len(t, snapshots, 2)
			want := []ebpf.ServiceFrontend{{IP: nodeIP, Port: 30008, Protocol: 6}}
			assert.Equal(t, want, snapshots[1])
			assert.Empty(t, p.serviceFrontendsAdvertised, "failed publication must not advance advertised state")
			publishFailure = false
			require.NoError(t, p.syncProxyRules())
			require.Len(t, snapshots, 3)
			assert.Equal(t, want, snapshots[2], "publisher failure must retry without a Service event")

			// Change the NodePort and verify complete replacement after installing the new flows.
			updated := s.DeepCopy()
			updated.Spec.Ports[0].NodePort = 30009
			removeFailure := false
			of.EXPECT().UninstallServiceFlows(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
				func(net.IP, uint16, binding.Protocol) error {
					if removeFailure {
						return fmt.Errorf("uninstall failed")
					}
					return nil
				}).AnyTimes()
			route.EXPECT().DeleteNodePortConfigs(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
			of.EXPECT().UninstallServiceGroup(gomock.Any()).Return(nil).AnyTimes()
			p.serviceChanges.OnServiceUpdate(s, updated)
			installFailure = true
			require.Error(t, p.syncProxyRules())
			require.Len(t, snapshots, 4)
			assert.Empty(t, snapshots[3], "a partially uninstalled Service must be withdrawn")
			installFailure = false
			require.NoError(t, p.syncProxyRules())
			require.Len(t, snapshots, 5)
			assert.Equal(t, uint16(30009), snapshots[4][0].Port)
			p.serviceChanges.OnServiceUpdate(updated, nil)
			removeFailure = true
			require.Error(t, p.syncProxyRules())
			require.Len(t, snapshots, 6)
			assert.Empty(t, snapshots[5], "a failed removal may already have uninstalled some flows")
			removeFailure = false
			require.NoError(t, p.syncProxyRules())
			require.Len(t, snapshots, 7)
			assert.Empty(t, snapshots[6], "last removal must publish an empty family snapshot")
			p.SetServicePublisher(nil)
			require.NoError(t, p.syncProxyRules())
			assert.Len(t, snapshots, 7)
		})
	}
}

func TestDualStackServicePublisher(t *testing.T) {
	ctrl := gomock.NewController(t)
	of, route := getMockClients(ctrl)
	of.EXPECT().InstallServiceGroup(gomock.Any(), false, gomock.Any()).Return(nil).AnyTimes()
	v4 := newFakeProxier(route, of, nodePortAddressesIPv4, openflow.NewGroupAllocator(), false, withProxyAll)
	v6 := newFakeProxier(route, of, nodePortAddressesIPv6, openflow.NewGroupAllocator(), true, withProxyAll)
	p := &metaProxierWrapper{ipv4Proxier: v4, ipv6Proxier: v6}
	snapshots := make(map[corev1.IPFamily][]ebpf.ServiceFrontend)
	p.SetServicePublisher(servicePublisherFunc(func(family corev1.IPFamily, frontends []ebpf.ServiceFrontend) error {
		snapshots[family] = frontends
		return nil
	}))
	for _, child := range []*proxier{v4, v6} {
		ipv6 := child.isIPv6()
		s := makeTestNodePortService(&svcPortName, svc1IP(ipv6), nil, 80, 30008, corev1.ProtocolTCP,
			nil, corev1.ServiceInternalTrafficPolicyCluster, corev1.ServiceExternalTrafficPolicyCluster)
		makeServiceMap(child, s)
		child.serviceChanges.Update(child.serviceMap)
		child.serviceInstalledMap = make(k8sproxy.ServicePortMap)
		for key, value := range child.serviceMap {
			child.serviceInstalledMap[key] = value
		}
		child.endpointsChanges.OnEndpointsSynced()
		require.NoError(t, child.syncProxyRules())
	}
	require.Len(t, snapshots, 2)
	assert.Equal(t, svcNodePortIPv4, snapshots[corev1.IPv4Protocol][0].IP)
	assert.Equal(t, svcNodePortIPv6, snapshots[corev1.IPv6Protocol][0].IP)
	// An empty IPv4 snapshot must leave the IPv6 frontend intact.
	v4.serviceMap = make(k8sproxy.ServicePortMap)
	v4.serviceInstalledMap = make(k8sproxy.ServicePortMap)
	require.NoError(t, v4.syncProxyRules())
	assert.Empty(t, snapshots[corev1.IPv4Protocol])
	assert.Len(t, snapshots[corev1.IPv6Protocol], 1)
}

func TestServicePublisherWithdrawsDeletedServiceDuringPartialFailure(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		t.Run(fmt.Sprintf("IPv6=%t", ipv6), func(t *testing.T) {
			ctrl := gomock.NewController(t)
			of, route := getMockClients(ctrl)
			nodeIP := svcNodePortIP(ipv6)
			p := newFakeProxier(route, of, []net.IP{nodeIP}, openflow.NewGroupAllocator(), ipv6, withProxyAll)
			makeService := func(name string, nodePort int32) *corev1.Service {
				portName := makeSvcPortName("ns", name, "80", corev1.ProtocolTCP)
				clusterIP := append(net.IP(nil), svc1IP(ipv6)...)
				clusterIP[len(clusterIP)-1] += byte(nodePort - 30008)
				return makeTestNodePortService(&portName, clusterIP, nil, 80, nodePort, corev1.ProtocolTCP,
					nil, corev1.ServiceInternalTrafficPolicyCluster, corev1.ServiceExternalTrafficPolicyCluster)
			}
			deleted := makeService("deleted", 30008)
			retained := makeService("retained", 30009)
			failing := makeService("failing", 30010)
			newService := makeService("new", 30011)
			var snapshot []ebpf.ServiceFrontend
			failPublish := false
			p.SetServicePublisher(servicePublisherFunc(func(family corev1.IPFamily, frontends []ebpf.ServiceFrontend) error {
				assert.Equal(t, p.ipFamily, family)
				snapshot = frontends
				if failPublish {
					return fmt.Errorf("withdrawal failed")
				}
				return nil
			}))
			of.EXPECT().InstallServiceGroup(gomock.Any(), false, gomock.Any()).Return(nil).AnyTimes()
			failInstall := false
			of.EXPECT().InstallServiceFlows(gomock.Any()).DoAndReturn(func(cfg *antreatypes.ServiceConfig) error {
				if failInstall && cfg.IsNodePort && cfg.ServicePort == 30010 {
					return fmt.Errorf("new Service install failed")
				}
				return nil
			}).AnyTimes()
			of.EXPECT().UninstallServiceFlows(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
			of.EXPECT().UninstallServiceGroup(gomock.Any()).Return(nil).AnyTimes()
			route.EXPECT().AddNodePortConfigs(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
			route.EXPECT().DeleteNodePortConfigs(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
			makeServiceMap(p, deleted, retained)
			p.endpointsChanges.OnEndpointsSynced()
			require.NoError(t, p.syncProxyRules())
			require.Len(t, snapshot, 2)

			p.serviceChanges.OnServiceUpdate(deleted, nil)
			p.serviceChanges.OnServiceUpdate(nil, failing)
			p.serviceChanges.OnServiceUpdate(nil, newService)
			failInstall = true
			failPublish = true
			err := p.syncProxyRules()
			require.ErrorContains(t, err, "could not be fully synced")
			require.ErrorContains(t, err, "withdrawal failed")
			assert.Len(t, p.serviceFrontendsAdvertised, 2, "failed withdrawal must be retried")
			failPublish = false
			require.Error(t, p.syncProxyRules())
			assert.Equal(t, []ebpf.ServiceFrontend{{IP: nodeIP, Port: 30009, Protocol: 6}}, snapshot,
				"withdraw the deleted Service, retain the unchanged one, and advertise neither new Service")
			assert.Equal(t, snapshot, p.serviceFrontendsAdvertised)

			failInstall = false
			require.NoError(t, p.syncProxyRules())
			assert.ElementsMatch(t, []ebpf.ServiceFrontend{
				{IP: nodeIP, Port: 30009, Protocol: 6},
				{IP: nodeIP, Port: 30010, Protocol: 6},
				{IP: nodeIP, Port: 30011, Protocol: 6},
			}, snapshot, "a successful retry may advertise the complete installed snapshot")
		})
	}
}
