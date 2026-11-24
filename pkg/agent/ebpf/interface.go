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

// Package ebpf accelerates host forwarding for Pod and Service traffic under the EBPFHostDataPath gate.
//
// It accelerates cross-Node Pod traffic using direct routes in noEncap and hybrid modes. The Node route
// controller adds only directly routed peers to the BPF route maps; tunneled traffic keeps its existing path.
// Service frontend whitelists select external NodePort and LoadBalancer requests to redirect into OVS.
// OVS performs Service NAT and policy processing. A shared forwarding cache stores output interfaces and
// next hops, with FIB lookup on misses and expiration. Accelerated packets bypass host netfilter hooks.
//
// Kernel routes remain installed for unsupported packets and failed route lookups. The programs use
// bpf_redirect_neigh for Ethernet addressing, neighbor resolution and revalidation through the kernel.
//
// The programs live in bpf/host_datapath.bpf.c. hack/gen-bpf-objects extracts their compiled instructions
// into internal/objects, so the Agent needs neither a compiler nor an ELF loader at runtime.
package ebpf

import (
	"net"

	corev1 "k8s.io/api/core/v1"

	agentconfig "antrea.io/antrea/v2/pkg/agent/config"
)

// Stats counts packet processing outcomes. Redirect counters record attempts, not confirmed delivery.
type Stats struct {
	// Forwarded and Returned count redirect requests toward a peer Node and a local Pod.
	Forwarded uint64
	Returned  uint64
	// ForwardMisses and ReturnMisses count lookup, packet rewrite and redirect-helper failures.
	ForwardMisses uint64
	ReturnMisses  uint64
	// Passed counts the packets which are not cross-Node Pod packets.
	Passed uint64
	// TTLExpired and TooBig count the packets left to the stack so that it reports them to their sender.
	TTLExpired uint64
	TooBig     uint64
	// ServiceRequests and ServiceReplies count Service redirect requests and replies.
	ServiceRequests uint64
	ServiceReplies  uint64
}

// ServiceFrontend identifies a Service address and transport port eligible for acceleration.
// Protocol is the IP protocol number (for example, 6 for TCP or 17 for UDP).
type ServiceFrontend struct {
	IP       net.IP
	Port     uint16
	Protocol uint8
}

// Interface is the eBPF host datapath as the rest of the Agent uses it. Eligible remote Pod CIDRs are
// set by the Node route controller alongside kernel routes.
type Interface interface {
	// Initialize creates the maps, loads the programs and attaches them to the Node interfaces.
	// Call it once, before other methods are used concurrently.
	Initialize(nodeConfig *agentconfig.NodeConfig) error
	// Run periodically restores missing program attachments on the original interfaces.
	// Interface or MTU changes require an Agent restart.
	// It must be called after Initialize succeeds.
	Run(stopCh <-chan struct{})
	// AddPodRoute enables acceleration for a directly routed remote podCIDR.
	// Until the CIDR is added, its traffic goes through the host stack.
	AddPodRoute(podCIDR *net.IPNet) error
	// DeletePodRoute disables acceleration for podCIDR.
	DeletePodRoute(podCIDR *net.IPNet) error
	// SyncServices replaces the frontend whitelist for one IP family. Obsolete entries are removed
	// before new entries are inserted. Updates are not atomic; successful changes are retained on
	// error, and callers must retry the complete snapshot. An empty snapshot clears the family.
	SyncServices(ipFamily corev1.IPFamily, frontends []ServiceFrontend) error
	// Stats reports the counters of the programs.
	Stats() (Stats, error)
	// Close detaches the programs and releases the maps.
	Close() error
}
