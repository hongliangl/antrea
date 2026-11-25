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

package ebpf

import (
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"

	agentconfig "antrea.io/antrea/v2/pkg/agent/config"
	"antrea.io/antrea/v2/pkg/agent/ebpf/internal/bpf"
	"antrea.io/antrea/v2/pkg/agent/ebpf/internal/objects"
	"antrea.io/antrea/v2/pkg/util/ip"
)

// TestDatapathObjects checks the generated objects against the client's data layouts and entry points.
func TestDatapathObjects(t *testing.T) {
	byName := map[string]objects.Map{}
	for _, m := range objects.Maps {
		byName[m.Name] = m
	}
	// Route keys contain a uint32 prefix length followed by the address bytes.
	require.Contains(t, byName, mapPodRoutes)
	assert.EqualValues(t, 4+net.IPv4len, byName[mapPodRoutes].KeySize)
	assert.EqualValues(t, 1, byName[mapPodRoutes].ValueSize)
	require.Contains(t, byName, mapPodRoutes6)
	assert.EqualValues(t, 4+net.IPv6len, byName[mapPodRoutes6].KeySize)
	assert.EqualValues(t, 1, byName[mapPodRoutes6].ValueSize)
	require.Contains(t, byName, mapNodeConfig)
	assert.EqualValues(t, 1, byName[mapNodeConfig].MaxEntries)
	assert.EqualValues(t, unsafe.Sizeof(nodeConfig{}), byName[mapNodeConfig].ValueSize,
		"nodeConfig and struct node_config have drifted apart")
	// Keep the Go layout in sync with struct node_config and its nested IP configuration structures.
	assert.EqualValues(t, 16, unsafe.Sizeof(ipConfig4{}))
	assert.EqualValues(t, 52, unsafe.Sizeof(ipConfig6{}))
	assert.EqualValues(t, 0, unsafe.Offsetof(nodeConfig{}.gatewayMTU))
	assert.EqualValues(t, 4, unsafe.Offsetof(nodeConfig{}.gatewayIfIndex))
	assert.EqualValues(t, 8, unsafe.Offsetof(nodeConfig{}.ipv4))
	assert.EqualValues(t, 24, unsafe.Offsetof(nodeConfig{}.ipv6))
	assert.EqualValues(t, 76, unsafe.Offsetof(nodeConfig{}.gatewayMAC))
	assert.EqualValues(t, 82, unsafe.Offsetof(nodeConfig{}.padding))
	assert.EqualValues(t, 84, unsafe.Sizeof(nodeConfig{}))
	assert.EqualValues(t, 4, unsafe.Offsetof(ipConfig4{}.localPodNet))
	assert.EqualValues(t, 8, unsafe.Offsetof(ipConfig4{}.gatewayIP))
	assert.EqualValues(t, 12, unsafe.Offsetof(ipConfig4{}.virtualServiceIP))
	assert.EqualValues(t, 4, unsafe.Offsetof(ipConfig6{}.localPodNet))
	assert.EqualValues(t, 20, unsafe.Offsetof(ipConfig6{}.gatewayIP))
	assert.EqualValues(t, 36, unsafe.Offsetof(ipConfig6{}.virtualServiceIP))
	for _, name := range []string{mapServiceFront4, mapServiceFront6} {
		require.Contains(t, byName, name)
		assert.EqualValues(t, unix.BPF_MAP_TYPE_HASH, byName[name].Type)
		assert.EqualValues(t, 1, byName[name].ValueSize)
		assert.EqualValues(t, 65536, byName[name].MaxEntries)
	}
	assert.EqualValues(t, 8, byName[mapServiceFront4].KeySize)
	assert.EqualValues(t, 20, byName[mapServiceFront6].KeySize)
	assert.EqualValues(t, 7, statServiceRequests)
	assert.EqualValues(t, 8, statServiceReplies)
	assert.EqualValues(t, 9, statCount)
	require.Contains(t, byName, mapStats)
	assert.EqualValues(t, unix.BPF_MAP_TYPE_PERCPU_ARRAY, byName[mapStats].Type)
	for _, name := range []string{"flow_cache4", "flow_cache6"} {
		require.Contains(t, byName, name)
		assert.EqualValues(t, unix.BPF_MAP_TYPE_LRU_HASH, byName[name].Type)
		assert.EqualValues(t, unix.BPF_F_NO_COMMON_LRU, byName[name].Flags)
	}
	for _, name := range []string{"vsvc_nat4", "vsvc_nat6"} {
		require.Contains(t, byName, name)
		assert.EqualValues(t, unix.BPF_MAP_TYPE_LRU_HASH, byName[name].Type)
		assert.EqualValues(t, 0, byName[name].Flags)
		assert.EqualValues(t, 262144, byName[name].MaxEntries)
	}
	assert.EqualValues(t, statCount, byName[mapStats].MaxEntries,
		"stats does not hold exactly the counters Stats reads")

	programs := map[string]objects.Program{}
	for _, p := range objects.Programs {
		programs[p.Name] = p
	}
	assert.Contains(t, programs, programForward)
	assert.Contains(t, programs, programReturn)
}

// TestRelocate checks that patching a program leaves the instructions alone apart from the map references,
// which the kernel would otherwise reject or, worse, accept pointing at the wrong map.
func TestRelocate(t *testing.T) {
	c := &client{mapFDs: map[string]int{}}
	for i, m := range objects.Maps {
		c.mapFDs[m.Name] = 100 + i
	}
	for _, def := range objects.Programs {
		t.Run(def.Name, func(t *testing.T) {
			patched, err := c.relocate(def)
			require.NoError(t, err)
			require.Len(t, patched, len(def.Instructions))

			relocated := map[int]bool{}
			for _, r := range def.Relocations {
				offset := int(r.Instruction) * instructionSize
				relocated[offset] = true
				expectedFD := 100 + int(r.MapIndex)
				assert.EqualValues(t, expectedFD, binary.LittleEndian.Uint32(patched[offset+4:]),
					"the immediate at instruction %d is not the map's descriptor", r.Instruction)
				assert.EqualValues(t, pseudoMapFD, patched[offset+1]>>4,
					"the source register at instruction %d does not say the immediate is a map", r.Instruction)
			}
			// Everything else is byte for byte what was generated.
			for offset := 0; offset < len(patched); offset += instructionSize {
				if relocated[offset] || relocated[offset-instructionSize] {
					continue
				}
				assert.Equal(t, def.Instructions[offset:offset+instructionSize],
					string(patched[offset:offset+instructionSize]),
					"instruction %d was changed and holds no map reference", offset/instructionSize)
			}
		})
	}
}

func TestRouteKeyOf(t *testing.T) {
	tests := []struct {
		name              string
		cidr              string
		expectedPrefixLen uint32
		expectedAddr      []byte
	}{
		{
			// The address is kept in the order it has on the wire, which is the one the trie
			// compares a prefix in. Storing it the other way round matches nothing.
			name:              "IPv4",
			cidr:              "10.10.1.0/24",
			expectedPrefixLen: 24,
			expectedAddr:      []byte{10, 10, 1, 0},
		},
		{
			name:              "IPv4 single address",
			cidr:              "10.10.1.5/32",
			expectedPrefixLen: 32,
			expectedAddr:      []byte{10, 10, 1, 5},
		},
		{
			name:              "IPv6",
			cidr:              "2001:db8::/64",
			expectedPrefixLen: 64,
			expectedAddr:      []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		},
		{
			name:              "IPv6 single address",
			cidr:              "2001:db8::5/128",
			expectedPrefixLen: 128,
			expectedAddr:      []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, cidr, err := net.ParseCIDR(tt.cidr)
			require.NoError(t, err)
			key := routeKeyOf(cidr)
			require.Len(t, key, 4+len(tt.expectedAddr))
			assert.Equal(t, tt.expectedPrefixLen, binary.NativeEndian.Uint32(key[:4]))
			assert.Equal(t, tt.expectedAddr, key[4:])
		})
	}
}

func TestNetworkOrder(t *testing.T) {
	// IPv4 addresses use four bytes, including when net.IP stores them in IPv4-mapped form.
	expected := []byte{192, 168, 50, 2}
	assert.Equal(t, expected, networkOrder(net.ParseIP("192.168.50.2")))
	assert.Equal(t, expected, networkOrder(net.IPv4(192, 168, 50, 2)), "a 16 byte IPv4 address reads the same")
	expected = []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	assert.Equal(t, expected, networkOrder(net.ParseIP("2001:db8::1")))
}

// TestNotInitialized checks that the datapath is inert before initialization and after Close: the Node route controller
// mirrors every route into it whether it initialized or not, and it must not fail those calls.
func TestNotInitialized(t *testing.T) {
	c := &client{}
	_, podCIDR, err := net.ParseCIDR("10.10.1.0/24")
	require.NoError(t, err)
	assert.NoError(t, c.AddPodRoute(podCIDR))
	assert.NoError(t, c.DeletePodRoute(podCIDR))
	assert.NoError(t, c.SyncServices(corev1.IPv4Protocol, nil))
	stats, err := c.Stats()
	assert.NoError(t, err)
	assert.Equal(t, Stats{}, stats)
	assert.NoError(t, c.Close())
}

func TestSyncProgram(t *testing.T) {
	loopback, err := net.InterfaceByName("lo")
	require.NoError(t, err)
	tests := []struct {
		name          string
		interfaceName string
		ifIndex       int
		expectedErr   string
	}{
		{
			name:          "interface missing",
			interfaceName: "missing-ebpf",
			ifIndex:       loopback.Index,
			expectedErr:   "getting interface missing-ebpf",
		},
		{
			name:          "interface replaced",
			interfaceName: loopback.Name,
			ifIndex:       loopback.Index + 1,
			expectedErr:   "index changed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stored := storedInterfaceState{
				program: programForward,
				name:    tt.interfaceName,
				ifIndex: tt.ifIndex,
			}
			c := &client{}
			require.ErrorContains(t, c.syncProgram(&stored), tt.expectedErr)
			assert.Equal(t, tt.ifIndex, stored.ifIndex, "the initial attachment target must not change")
			assert.Empty(t, c.attachments)
		})
	}
}

func TestInitializeTransportIPOverlap(t *testing.T) {
	tests := []struct {
		name        string
		nodeConfig  agentconfig.NodeConfig
		expectedErr string
	}{
		{
			name: "IPv4",
			nodeConfig: agentconfig.NodeConfig{
				PodIPv4CIDR: ip.MustParseCIDR("10.10.0.0/24"),
				NodeTransportIPv4Addr: &net.IPNet{
					IP: net.ParseIP("10.10.0.9"),
				},
			},
			expectedErr: "the Node transport address 10.10.0.9 is inside the local Pod CIDR 10.10.0.0/24",
		},
		{
			name: "IPv6",
			nodeConfig: agentconfig.NodeConfig{
				PodIPv6CIDR: ip.MustParseCIDR("fd00:10::/64"),
				NodeTransportIPv6Addr: &net.IPNet{
					IP: net.ParseIP("fd00:10::9"),
				},
			},
			expectedErr: "the Node transport address fd00:10::9 is inside the local Pod CIDR fd00:10::/64",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := NewClient(&agentconfig.NetworkConfig{
				TrafficEncapMode: agentconfig.TrafficEncapModeNoEncap,
			})
			assert.ErrorContains(t, c.Initialize(&tt.nodeConfig), tt.expectedErr)
			assert.NoError(t, c.Close())
		})
	}
}

func TestNewClientInitialization(t *testing.T) {
	tests := []struct {
		name string
		mode agentconfig.TrafficEncapModeType
	}{
		{
			name: "encap",
			mode: agentconfig.TrafficEncapModeEncap,
		},
		{
			name: "noEncap",
			mode: agentconfig.TrafficEncapModeNoEncap,
		},
		{
			name: "hybrid",
			mode: agentconfig.TrafficEncapModeHybrid,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Construction succeeds before interfaces exist; Initialize resolves them.
			c := NewClient(&agentconfig.NetworkConfig{
				TrafficEncapMode: tt.mode,
			})
			err := c.Initialize(&agentconfig.NodeConfig{
				NodeTransportInterfaceName: "missing-ebpf-interface",
				PodIPv4CIDR:                ip.MustParseCIDR("10.10.0.0/24"),
				GatewayConfig: &agentconfig.GatewayConfig{
					Name: "antrea-gw0",
					IPv4: net.ParseIP("10.10.0.1"),
				},
			})
			require.ErrorContains(t, err, "error getting the transport interface missing-ebpf-interface")
			assert.NoError(t, c.Close())
		})
	}
}

func TestServiceFrontendKey(t *testing.T) {
	tests := []struct {
		name     string
		family   corev1.IPFamily
		ip       net.IP
		expected []byte
		err      string
	}{
		{name: "IPv4 mapped", family: corev1.IPv4Protocol, ip: net.ParseIP("192.0.2.3"), expected: []byte{192, 0, 2, 3, 0x12, 0x34, 17, 0}},
		{name: "IPv4 short", family: corev1.IPv4Protocol, ip: net.IP{192, 0, 2, 3}, expected: []byte{192, 0, 2, 3, 0x12, 0x34, 17, 0}},
		{name: "IPv6", family: corev1.IPv6Protocol, ip: net.ParseIP("2001:db8::1"), expected: []byte{0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x12, 0x34, 17, 0}},
		{name: "IPv4 in IPv6", family: corev1.IPv6Protocol, ip: net.ParseIP("192.0.2.3"), err: "does not match"},
		{name: "IPv6 in IPv4", family: corev1.IPv4Protocol, ip: net.ParseIP("2001:db8::1"), err: "does not match"},
		{name: "nil", family: corev1.IPv4Protocol, err: "does not match"},
		{name: "invalid family", family: "invalid", err: "unsupported"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := serviceFrontendKey(tt.family, ServiceFrontend{IP: tt.ip, Port: 0x1234, Protocol: 17})
			if tt.err != "" {
				require.ErrorContains(t, err, tt.err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expected, key)
		})
	}
}

func TestResolveHostInterfaces(t *testing.T) {
	transport := &net.Interface{Name: "eth0", Index: 2}
	gateway := &net.Interface{Name: "antrea-gw0", Index: 3}
	external := &net.Interface{Name: "eth1", Index: 4}
	lookup := func(name string) (*net.Interface, error) {
		for _, iface := range []*net.Interface{transport, gateway, external} {
			if iface.Name == name {
				return iface, nil
			}
		}
		return nil, errors.New("missing interface")
	}
	interfaces, err := resolveHostInterfaces(transport, gateway, []string{"eth1", "eth0", "eth1"}, lookup)
	require.NoError(t, err)
	assert.Equal(t, []*net.Interface{transport, external}, interfaces)
	interfaces, err = resolveHostInterfaces(transport, gateway, nil, lookup)
	require.NoError(t, err)
	assert.Equal(t, []*net.Interface{transport}, interfaces)
	_, err = resolveHostInterfaces(transport, gateway, []string{"missing"}, lookup)
	require.ErrorContains(t, err, "host interface missing")
	_, err = resolveHostInterfaces(transport, gateway, []string{gateway.Name}, lookup)
	require.ErrorContains(t, err, "both the gateway and a host ingress")
	_, err = resolveHostInterfaces(gateway, gateway, nil, lookup)
	require.ErrorContains(t, err, "both the gateway and a host ingress")
	_, err = resolveHostInterfaces(&net.Interface{Name: "lo", Index: 1, Flags: net.FlagLoopback}, gateway, nil, lookup)
	require.ErrorContains(t, err, "not a valid host ingress")
}

func TestAttachmentKeys(t *testing.T) {
	c := NewClient(nil).(*client)
	a := attachmentKey{program: programReturn, ifIndex: 2}
	b := attachmentKey{program: programReturn, ifIndex: 4}
	f := attachmentKey{program: programForward, ifIndex: 2}
	c.attachments[a] = &bpf.Attachment{}
	c.attachments[b] = &bpf.Attachment{}
	c.attachments[f] = &bpf.Attachment{}
	c.attachments[a] = nil // One missing attachment must not overwrite the others.
	require.Len(t, c.attachments, 3)
	assert.NotNil(t, c.attachments[b])
	assert.NotNil(t, c.attachments[f])
	c.interfaceStates[a] = &storedInterfaceState{program: programReturn, ifIndex: 2}
	c.interfaceStates[b] = &storedInterfaceState{program: programReturn, ifIndex: 4}
	require.Len(t, c.interfaceStates, 2)
}

func TestGatewayMAC(t *testing.T) {
	configured := net.HardwareAddr{2, 1, 2, 3, 4, 5}
	hardware := net.HardwareAddr{2, 5, 4, 3, 2, 1}
	mac, err := gatewayMAC(configured, hardware)
	require.NoError(t, err)
	assert.Equal(t, [6]byte{2, 1, 2, 3, 4, 5}, mac)
	mac, err = gatewayMAC(nil, hardware)
	require.NoError(t, err)
	assert.Equal(t, [6]byte{2, 5, 4, 3, 2, 1}, mac)
	_, err = gatewayMAC(nil, nil)
	require.ErrorContains(t, err, "6 bytes")
	_, err = gatewayMAC(net.HardwareAddr{1}, hardware)
	require.ErrorContains(t, err, "6 bytes")
}

func TestSyncServiceKeysRetries(t *testing.T) {
	installed := map[string]struct{}{"old": {}, "keep": {}}
	desired := map[string]struct{}{"keep": {}, "new1": {}, "new2": {}}
	var operations []string
	failDelete := true
	updates := 0
	remove := func(key []byte) error {
		operations = append(operations, "delete "+string(key))
		if failDelete {
			return unix.EPERM
		}
		return unix.ENOENT // An already missing key is successfully removed from tracking.
	}
	update := func(key []byte) error {
		operations = append(operations, "update "+string(key))
		updates++
		if updates == 2 {
			return unix.ENOSPC
		}
		return nil
	}
	require.ErrorIs(t, syncServiceKeys(installed, desired, update, remove), unix.EPERM)
	assert.Equal(t, []string{"delete old"}, operations)
	assert.Contains(t, installed, "old")
	failDelete = false
	require.ErrorIs(t, syncServiceKeys(installed, desired, update, remove), unix.ENOSPC)
	assert.NotContains(t, installed, "old")
	require.Len(t, installed, 2, "the successful insertion must survive the error")
	require.NoError(t, syncServiceKeys(installed, desired, update, remove))
	assert.Equal(t, desired, installed)
	assert.Equal(t, 3, updates, "a successful insertion must not be repeated")
	require.NoError(t, syncServiceKeys(installed, nil, update, remove))
	assert.Empty(t, installed)
}

func TestSyncServicesValidationAndCleanup(t *testing.T) {
	c := NewClient(nil).(*client)
	c.initialized = true
	c.mapFDs[mapServiceFront4] = -1
	c.installedServices[corev1.IPv4Protocol] = map[string]struct{}{"original": {}}
	c.installedServices[corev1.IPv6Protocol] = map[string]struct{}{"other family": {}}
	require.ErrorContains(t, c.SyncServices("invalid", nil), "unsupported")
	require.ErrorContains(t, c.SyncServices(corev1.IPv4Protocol, []ServiceFrontend{
		{IP: net.ParseIP("192.0.2.1"), Port: 80, Protocol: 6},
		{IP: net.ParseIP("2001:db8::1"), Port: 80, Protocol: 6},
	}), "does not match")
	assert.Equal(t, map[string]struct{}{"original": {}}, c.installedServices[corev1.IPv4Protocol])
	assert.Equal(t, map[string]struct{}{"other family": {}}, c.installedServices[corev1.IPv6Protocol])
	delete(c.mapFDs, mapServiceFront4)
	require.NoError(t, c.Close())
	assert.Empty(t, c.installedServices)
	assert.NoError(t, c.SyncServices(corev1.IPv4Protocol, nil))
}

func TestNewClientCopiesInterfaceNames(t *testing.T) {
	names := []string{"eth0", "eth1"}
	c := NewClient(nil, names...).(*client)
	names[0] = "changed"
	assert.Equal(t, []string{"eth0", "eth1"}, c.interfaceNames)
}

func TestSyncServiceKeysPartialDeletion(t *testing.T) {
	installed := map[string]struct{}{"delete": {}, "retry": {}}
	desired := map[string]struct{}{"new": {}}
	var removed []string
	require.ErrorIs(t, syncServiceKeys(installed, desired, func([]byte) error {
		t.Fatal("new entries must not be inserted while an obsolete entry remains")
		return nil
	}, func(key []byte) error {
		removed = append(removed, string(key))
		if string(key) == "retry" {
			return unix.EPERM
		}
		return nil
	}), unix.EPERM)
	assert.ElementsMatch(t, []string{"delete", "retry"}, removed)
	assert.Equal(t, map[string]struct{}{"retry": {}}, installed)
	var operations []string
	require.NoError(t, syncServiceKeys(installed, desired, func(key []byte) error {
		operations = append(operations, "insert "+string(key))
		return nil
	}, func(key []byte) error {
		operations = append(operations, "delete "+string(key))
		return nil
	}))
	assert.Equal(t, []string{"delete retry", "insert new"}, operations)
	assert.Equal(t, desired, installed)
}

func TestInitializeUnsupportedTrafficMode(t *testing.T) {
	c := NewClient(&agentconfig.NetworkConfig{TrafficEncapMode: agentconfig.TrafficEncapModeNetworkPolicyOnly})
	require.ErrorContains(t, c.Initialize(&agentconfig.NodeConfig{}), "supports encap, noEncap and hybrid modes")
	require.NoError(t, c.Close())
}

func TestParsePossibleCPUs(t *testing.T) {
	tests := []struct {
		spec    string
		want    int
		wantErr bool
	}{
		{spec: "0", want: 1},
		{spec: "0-15\n", want: 16},
		{spec: "0-3,8-11", want: 12},
		{spec: "", wantErr: true},
		{spec: "5-2", wantErr: true},
		{spec: "abc", wantErr: true},
	}
	for _, tt := range tests {
		got, err := parsePossibleCPUs(tt.spec)
		if tt.wantErr {
			assert.Error(t, err, tt.spec)
			continue
		}
		require.NoError(t, err, tt.spec)
		assert.Equal(t, tt.want, got, tt.spec)
	}
}
