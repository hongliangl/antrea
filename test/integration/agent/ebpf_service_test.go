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

//go:build linux

package agent

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/require"

	agentconfig "antrea.io/antrea/v2/pkg/agent/config"
	nodeiptest "antrea.io/antrea/v2/pkg/agent/nodeip/testing"
	ofClient "antrea.io/antrea/v2/pkg/agent/openflow"
	"antrea.io/antrea/v2/pkg/agent/types"
	binding "antrea.io/antrea/v2/pkg/ovs/openflow"
	"antrea.io/antrea/v2/pkg/ovs/ovsconfig"
	ofTestUtils "antrea.io/antrea/v2/test/integration/ovs"
	k8sproxy "antrea.io/antrea/v2/third_party/proxy"
)

// TestServiceOriginalFrontendFromGateway verifies the OVS contract used by eBPF Service steering.
func TestServiceOriginalFrontendFromGateway(t *testing.T) {
	bridge := fmt.Sprintf("es%06d", os.Getpid()%1000000)
	require.NoError(t, ofTestUtils.PrepareOVSBridge(bridge))
	t.Cleanup(func() {
		require.NoError(t, ofTestUtils.DeleteOVSBridge(bridge))
		ofClient.CleanOFTableCache()
		ofClient.ResetOFTable()
	})
	for _, port := range []struct {
		name string
		id   uint32
	}{{bridge + "g", 2}, {bridge + "p", 11}} {
		out, err := exec.Command("ovs-vsctl", "add-port", bridge, port.name, "--", "set", "Interface",
			port.name, "type=internal", fmt.Sprintf("ofport_request=%d", port.id)).CombinedOutput()
		require.NoError(t, err, "%s", out)
	}
	client := ofClient.NewClient(bridge, binding.GetMgmtAddress(ovsconfig.DefaultOVSRunDir, bridge),
		nodeiptest.NewFakeNodeIPChecker(), true, false, false, false, false, false, true,
		false, false, false, false, false, ofClient.NewGroupAllocator(), false, defaultPacketInRate)
	t.Cleanup(func() { require.NoError(t, client.Disconnect()) })
	config := prepareConfiguration(true, true, false)
	config.nodeConfig.GatewayConfig.OFPort = 2
	_, err := client.Initialize(roundInfo, config.nodeConfig,
		&agentconfig.NetworkConfig{TrafficEncapMode: agentconfig.TrafficEncapModeNoEncap,
			IPv4Enabled: true, IPv6Enabled: true}, &agentconfig.EgressConfig{},
		&agentconfig.ServiceConfig{
			NodePortAddressesIPv4: []net.IP{config.nodeConfig.NodeIPv4Addr.IP},
			NodePortAddressesIPv6: []net.IP{config.nodeConfig.NodeIPv6Addr.IP},
		}, &agentconfig.L7NetworkPolicyConfig{})
	require.NoError(t, err)
	pod := config.localPods[0]
	require.NoError(t, client.InstallPodFlows(pod.name, pod.ips, pod.mac, pod.ofPort, 0, nil))

	group := binding.GroupIDType(100)
	for _, family := range []struct {
		name, clientIP, nodeIP, vip, backendIP, ipDstField string
		protocols                                          []binding.Protocol
		flowProtocols                                      []string
	}{
		{"IPv4", "198.51.100.2", config.nodeConfig.NodeIPv4Addr.IP.String(), "203.0.113.100",
			pod.ips[0].String(), "nw_dst", []binding.Protocol{binding.ProtocolTCP, binding.ProtocolUDP},
			[]string{"tcp", "udp"}},
		{"IPv6", "fdff::2", config.nodeConfig.NodeIPv6Addr.IP.String(), "fdff::100",
			pod.ips[1].String(), "ipv6_dst", []binding.Protocol{binding.ProtocolTCPv6, binding.ProtocolUDPv6},
			[]string{"tcp6", "udp6"}},
	} {
		for i, protocol := range family.protocols {
			for _, nodePort := range []bool{true, false} {
				group++
				frontend := family.vip
				svcIP := net.ParseIP(frontend)
				name := "LoadBalancer"
				if nodePort {
					frontend = family.nodeIP
					svcIP = agentconfig.VirtualNodePortDNATIPv4
					if family.name == "IPv6" {
						svcIP = agentconfig.VirtualNodePortDNATIPv6
					}
					name = "NodePort"
				}
				t.Run(family.name+"/"+family.flowProtocols[i]+"/"+name, func(t *testing.T) {
					endpoints := []k8sproxy.Endpoint{k8sproxy.NewBaseEndpointInfo(
						family.backendIP, 8080, true, true, false, false, nil, nil)}
					require.NoError(t, client.InstallEndpointFlows(protocol, endpoints))
					require.NoError(t, client.InstallServiceGroup(group, false, endpoints))
					require.NoError(t, client.InstallServiceFlows(&types.ServiceConfig{
						ServiceIP: svcIP, ServicePort: 30080, Protocol: protocol,
						ClusterGroupID: group, IsExternal: true, IsNodePort: nodePort,
					}))
					srcField := "nw_src"
					if family.name == "IPv6" {
						srcField = "ipv6_src"
					}
					portProtocol := "tcp"
					if i == 1 {
						portProtocol = "udp"
					}
					flow := fmt.Sprintf("in_port=2,dp_hash=0x1,dl_src=%s,dl_dst=%s,%s,%s=%s,%s=%s,%s_src=40000,%s_dst=30080,nw_ttl=64",
						config.nodeConfig.GatewayConfig.MAC, config.globalMAC, family.flowProtocols[i],
						srcField, family.clientIP, family.ipDstField, frontend, portProtocol, portProtocol)
					out, err := exec.Command("ovs-appctl", "ofproto/trace", bridge, flow,
						"--ct-next", "trk,new", "-generate").CombinedOutput()
					require.NoError(t, err, "%s", out)
					trace := string(out)
					require.Contains(t, trace, "Final flow:")
					require.Contains(t, trace, family.ipDstField+"="+family.backendIP, "%s", trace)
					require.Contains(t, trace, "dl_dst="+pod.mac.String(), "%s", trace)
					require.Contains(t, trace, "output port is 11", "%s", trace)
				})
			}
		}
	}
}
