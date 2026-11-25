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
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/klog/v2"

	agentconfig "antrea.io/antrea/v2/pkg/agent/config"
	"antrea.io/antrea/v2/pkg/agent/ebpf/internal/bpf"
	"antrea.io/antrea/v2/pkg/agent/ebpf/internal/objects"
)

// instructionSize is the size of an eBPF instruction. A wide one, which is what holds a map reference, takes
// two of those, and its immediate is the first four bytes after the opcode and the registers.
const instructionSize = bpf.InstructionSize

// opcodeLoadImm64 is the opcode of the wide instruction loading a 64 bit immediate, which is the only one a
// map relocation applies to. pseudoMapFD in its source register is what tells the kernel that the immediate
// is the descriptor of a map rather than a value.
const (
	opcodeLoadImm64 = 0x18
	pseudoMapFD     = 1
)

// The stats indices must match bpf/host_datapath.bpf.c.
const (
	statForward uint32 = iota
	statForwardMiss
	statReturn
	statReturnMiss
	statPass
	statTTLExpired
	statTooBig
	statServiceRequests
	statServiceReplies
	statCount
)

// The names the programs are attached under, which must match the ones bpf/host_datapath.bpf.c defines.
const (
	programForward = "hostdp_fwd"
	programReturn  = "hostdp_return"
)

const (
	mapPodRoutes     = "pod_routes"
	mapPodRoutes6    = "pod_routes6"
	mapNodeConfig    = "node_config"
	mapStats         = "stats"
	mapServiceFront4 = "svc_front4"
	mapServiceFront6 = "svc_front6"
)

// syncInterval controls program attachment checks.
const syncInterval = 30 * time.Second

// ipConfig4 matches struct ip_config4.
type ipConfig4 struct {
	prefixLen        uint32
	localPodNet      uint32
	gatewayIP        uint32
	virtualServiceIP uint32
}

// ipConfig6 matches struct ip_config6.
type ipConfig6 struct {
	prefixLen        uint32
	localPodNet      [16]byte
	gatewayIP        [16]byte
	virtualServiceIP [16]byte
}

// nodeConfig matches struct node_config.
type nodeConfig struct {
	gatewayMTU     uint32
	gatewayIfIndex uint32
	ipv4           ipConfig4
	ipv6           ipConfig6
	gatewayMAC     [6]byte
	padding        [2]byte
}

// storedInterfaceState records the initial attachment target.
type storedInterfaceState struct {
	// program is the program attached to the interface, and name the name the interface is looked up by.
	program string
	name    string
	ifIndex int
}

// attachmentKey distinguishes attachments of the same program on different interfaces.
type attachmentKey struct {
	program string
	ifIndex int
}

// client owns the maps, programs and interface attachments.
type client struct {
	// networkConfig supplies the traffic mode checked during initialization.
	networkConfig *agentconfig.NetworkConfig
	// interfaceNames are the additional host ingress targets resolved during initialization.
	interfaceNames []string
	// installedServices tracks only successful map changes, independently for each IP family.
	installedServices map[corev1.IPFamily]map[string]struct{}
	// mutex protects kernel resources and runtime state during reconciliation, route updates, Stats and Close.
	mutex sync.Mutex
	// mapFDs holds open BPF map descriptors by map name.
	mapFDs map[string]int
	// programFDs holds loaded BPF program descriptors by program name.
	programFDs map[string]int
	// attachments owns each program's hook attachment; an entry is nil between detach and successful reattach.
	attachments map[attachmentKey]*bpf.Attachment
	// interfaceStates stores initial attachment targets and their availability by program and interface index.
	interfaceStates map[attachmentKey]*storedInterfaceState
	// initialized is true while maps and programs are ready for use.
	initialized bool
}

var _ Interface = (*client)(nil)

// NewClient prepares the eBPF client. Initialize creates its kernel resources and resolves the host
// ingress interfaceNames. The transport interface is always included, and duplicates are ignored.
func NewClient(networkConfig *agentconfig.NetworkConfig, interfaceNames ...string) Interface {
	return &client{
		networkConfig:     networkConfig,
		interfaceNames:    append([]string(nil), interfaceNames...),
		installedServices: make(map[corev1.IPFamily]map[string]struct{}),
		mapFDs:            make(map[string]int),
		programFDs:        make(map[string]int),
		attachments:       make(map[attachmentKey]*bpf.Attachment),
		interfaceStates:   make(map[attachmentKey]*storedInterfaceState),
	}
}

func (c *client) Initialize(agentNodeConfig *agentconfig.NodeConfig) error {
	if c.networkConfig.TrafficEncapMode != agentconfig.TrafficEncapModeEncap &&
		c.networkConfig.TrafficEncapMode != agentconfig.TrafficEncapModeNoEncap &&
		c.networkConfig.TrafficEncapMode != agentconfig.TrafficEncapModeHybrid {
		return fmt.Errorf("the eBPF host datapath supports encap, noEncap and hybrid modes, got %s",
			c.networkConfig.TrafficEncapMode)
	}
	// The BPF programs classify a transport IP inside the Pod CIDR as a local Pod.
	if agentNodeConfig.PodIPv4CIDR != nil &&
		agentNodeConfig.NodeTransportIPv4Addr != nil &&
		agentNodeConfig.PodIPv4CIDR.Contains(agentNodeConfig.NodeTransportIPv4Addr.IP) {
		return fmt.Errorf("the Node transport address %s is inside the local Pod CIDR %s",
			agentNodeConfig.NodeTransportIPv4Addr.IP,
			agentNodeConfig.PodIPv4CIDR)
	}
	if agentNodeConfig.PodIPv6CIDR != nil &&
		agentNodeConfig.NodeTransportIPv6Addr != nil &&
		agentNodeConfig.PodIPv6CIDR.Contains(agentNodeConfig.NodeTransportIPv6Addr.IP) {
		return fmt.Errorf("the Node transport address %s is inside the local Pod CIDR %s",
			agentNodeConfig.NodeTransportIPv6Addr.IP,
			agentNodeConfig.PodIPv6CIDR)
	}
	transport, err := net.InterfaceByName(agentNodeConfig.NodeTransportInterfaceName)
	if err != nil {
		return fmt.Errorf("error getting the transport interface %s: %w", agentNodeConfig.NodeTransportInterfaceName, err)
	}
	gateway, err := net.InterfaceByName(agentNodeConfig.GatewayConfig.Name)
	if err != nil {
		return fmt.Errorf("error getting the gateway interface %s: %w", agentNodeConfig.GatewayConfig.Name, err)
	}

	hostInterfaces, err := resolveHostInterfaces(transport, gateway, c.interfaceNames, net.InterfaceByName)
	if err != nil {
		return err
	}
	mac, err := gatewayMAC(agentNodeConfig.GatewayConfig.MAC, gateway.HardwareAddr)
	if err != nil {
		return err
	}

	// A kernel older than 5.11 accounts the memory of the maps against the locked memory limit rather
	// than against the cgroup of the process, and the default limit is far below what they need.
	if err = unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: unix.RLIM_INFINITY, Max: unix.RLIM_INFINITY}); err != nil {
		klog.V(2).InfoS("Could not raise the locked memory limit, which a kernel 5.11 or later ignores anyway", "err", err)
	}

	config := nodeConfig{
		gatewayMTU:     uint32(gateway.MTU),
		gatewayIfIndex: uint32(gateway.Index),
		gatewayMAC:     mac,
	}
	if agentNodeConfig.PodIPv4CIDR != nil {
		ones, _ := agentNodeConfig.PodIPv4CIDR.Mask.Size()
		config.ipv4.prefixLen = uint32(ones)
		config.ipv4.localPodNet = binary.NativeEndian.Uint32(networkOrder(agentNodeConfig.PodIPv4CIDR.IP))
		config.ipv4.gatewayIP = binary.NativeEndian.Uint32(networkOrder(agentNodeConfig.GatewayConfig.IPv4))
		config.ipv4.virtualServiceIP = binary.NativeEndian.Uint32(networkOrder(agentconfig.VirtualServiceIPv4))
	}
	if agentNodeConfig.PodIPv6CIDR != nil {
		ones, _ := agentNodeConfig.PodIPv6CIDR.Mask.Size()
		config.ipv6.prefixLen = uint32(ones)
		copy(config.ipv6.localPodNet[:], networkOrder(agentNodeConfig.PodIPv6CIDR.IP))
		copy(config.ipv6.gatewayIP[:], networkOrder(agentNodeConfig.GatewayConfig.IPv6))
		copy(config.ipv6.virtualServiceIP[:], networkOrder(agentconfig.VirtualServiceIPv6))
	}

	if err = c.load(config, gateway, hostInterfaces); err != nil {
		// Leave nothing half attached behind: what was done so far is undone, and the Node keeps
		// forwarding through the host stack.
		if cleanupErr := c.cleanup(); cleanupErr != nil {
			klog.ErrorS(cleanupErr, "Failed to clean up eBPF resources after initialization failure")
		}
		return err
	}
	c.initialized = true
	klog.InfoS("Loaded the eBPF host datapath",
		"transportIfIndex", transport.Index,
		"gatewayIfIndex", gateway.Index,
		"localPodCIDR", agentNodeConfig.PodIPv4CIDR,
		"localPodIPv6CIDR", agentNodeConfig.PodIPv6CIDR)

	return nil
}

func (c *client) Run(stopCh <-chan struct{}) {
	klog.InfoS("Starting the eBPF client", "interval", syncInterval)
	defer klog.InfoS("Shutting down the eBPF client")

	ticker := time.NewTicker(syncInterval)
	defer ticker.Stop()
	c.sync()

	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			c.sync()
		}
	}
}

func (c *client) sync() {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if !c.initialized {
		return
	}
	for _, stored := range c.interfaceStates {
		if err := c.syncProgram(stored); err != nil {
			klog.ErrorS(err, "Failed to reconcile eBPF program",
				"interface", stored.name,
				"program", stored.program)
		}
	}
}

// syncProgram restores a missing program attachment on its original interface.
func (c *client) syncProgram(stored *storedInterfaceState) error {
	link, err := netlink.LinkByName(stored.name)
	if err != nil {
		return fmt.Errorf("getting interface %s: %w", stored.name, err)
	}
	if link.Attrs().Index != stored.ifIndex {
		return fmt.Errorf("interface %s index changed from %d to %d", stored.name, stored.ifIndex, link.Attrs().Index)
	}

	key := attachmentKey{program: stored.program, ifIndex: stored.ifIndex}
	if old := c.attachments[key]; old != nil {
		attached, err := old.Attached()
		if err != nil {
			return err
		}
		if attached {
			return nil
		}
		if err := old.Detach(); err != nil {
			return err
		}
		c.attachments[key] = nil
	}

	attached, err := bpf.Attach(c.programFDs[stored.program], stored.ifIndex, true, stored.program)
	if err != nil {
		return err
	}
	c.attachments[key] = attached
	klog.InfoS("Restored eBPF program", "interface", stored.name, "program", stored.program)

	return nil
}

func (c *client) load(config nodeConfig, gateway *net.Interface, hostInterfaces []*net.Interface) error {
	for _, def := range objects.Maps {
		fd, err := bpf.CreateMap(bpf.MapSpec{
			Name:       def.Name,
			Type:       def.Type,
			KeySize:    def.KeySize,
			ValueSize:  def.ValueSize,
			MaxEntries: def.MaxEntries,
			Flags:      def.Flags,
		})
		if err != nil {
			return err
		}
		c.mapFDs[def.Name] = fd
	}
	// The configuration is written before the programs are attached, so that the first packet they see
	// is matched against the real Pod CIDR rather than against an empty one.
	if err := c.writeNodeConfig(config); err != nil {
		return err
	}

	for _, def := range objects.Programs {
		instructions, err := c.relocate(def)
		if err != nil {
			return err
		}
		fd, err := bpf.LoadProgram(def.Name, instructions)
		if err != nil {
			return err
		}
		c.programFDs[def.Name] = fd
	}

	// The gateway handles Pod requests. Every configured host ingress handles return traffic
	// and Service requests, using the same loaded hostdp_return program.
	targets := []*storedInterfaceState{{program: programForward, name: gateway.Name, ifIndex: gateway.Index}}
	for _, iface := range hostInterfaces {
		targets = append(targets, &storedInterfaceState{program: programReturn, name: iface.Name, ifIndex: iface.Index})
	}
	for _, stored := range targets {
		key := attachmentKey{program: stored.program, ifIndex: stored.ifIndex}
		attached, err := bpf.Attach(c.programFDs[stored.program], stored.ifIndex, true, stored.program)
		if err != nil {
			return err
		}
		c.attachments[key] = attached
		c.interfaceStates[key] = stored
	}

	return nil
}

// relocate copies the instructions of a program and replaces the immediate of each instruction referring to a
// map with the descriptor of that map.
func (c *client) relocate(def objects.Program) ([]byte, error) {
	instructions := []byte(def.Instructions)
	patched := make([]byte, len(instructions))
	copy(patched, instructions)

	for _, reloc := range def.Relocations {
		offset := int(reloc.Instruction) * instructionSize
		// A wide instruction takes two slots, so its second half has to be there as well.
		if offset < 0 || offset+2*instructionSize > len(patched) {
			return nil, fmt.Errorf("program %s has a relocation at instruction %d, which is outside "+
				"its %d instructions", def.Name, reloc.Instruction, len(patched)/instructionSize)
		}
		if patched[offset] != opcodeLoadImm64 {
			return nil, fmt.Errorf("program %s has a relocation at instruction %d, whose opcode is "+
				"%#02x rather than a wide load", def.Name, reloc.Instruction, patched[offset])
		}
		if int(reloc.MapIndex) >= len(objects.Maps) {
			return nil, fmt.Errorf("program %s refers to map %d, and there are %d",
				def.Name, reloc.MapIndex, len(objects.Maps))
		}
		name := objects.Maps[reloc.MapIndex].Name
		fd, ok := c.mapFDs[name]
		if !ok {
			return nil, fmt.Errorf("program %s refers to map %s, which was not created", def.Name, name)
		}
		// The high nibble of the second byte is the source register, which says what the immediate is.
		patched[offset+1] = patched[offset+1]&0x0f | pseudoMapFD<<4
		binary.LittleEndian.PutUint32(patched[offset+4:], uint32(fd))
	}
	return patched, nil
}

// writeNodeConfig initializes the Node configuration before attaching the programs.
func (c *client) writeNodeConfig(config nodeConfig) error {
	key := uint32(0)
	if err := bpf.UpdateMapElement(c.mapFDs[mapNodeConfig], unsafe.Pointer(&key), unsafe.Pointer(&config), 0); err != nil {
		return fmt.Errorf("writing the Node configuration: %w", err)
	}

	return nil
}

func (c *client) AddPodRoute(podCIDR *net.IPNet) error {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if !c.initialized {
		return nil
	}

	mapName := getMapPodRouteName(podCIDR)
	key := routeKeyOf(podCIDR)
	value := uint8(1)
	err := bpf.UpdateMapElement(c.mapFDs[mapName],
		unsafe.Pointer(&key[0]),
		unsafe.Pointer(&value),
		0)
	if err != nil {
		return fmt.Errorf("adding the remote Pod CIDR %s: %w", podCIDR, err)
	}

	return nil
}

func (c *client) DeletePodRoute(podCIDR *net.IPNet) error {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if !c.initialized {
		return nil
	}

	mapName := getMapPodRouteName(podCIDR)
	key := routeKeyOf(podCIDR)
	err := bpf.DeleteMapElement(c.mapFDs[mapName], unsafe.Pointer(&key[0]))
	// A route which was never installed is already in the wanted state.
	if err != nil && err != unix.ENOENT {
		return fmt.Errorf("deleting the route to %s: %w", podCIDR, err)
	}
	return nil
}

func (c *client) Stats() (Stats, error) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	var stats Stats
	if !c.initialized {
		return stats, nil
	}
	numCPUs := possibleCPUs()
	perCPU := make([]uint64, numCPUs)
	values := make([]uint64, statCount)
	for slot := range values {
		key := uint32(slot)
		clear(perCPU)
		if err := bpf.LookupMapElement(c.mapFDs[mapStats], unsafe.Pointer(&key), unsafe.Pointer(&perCPU[0])); err != nil {
			return Stats{}, fmt.Errorf("reading counter %d: %w", slot, err)
		}
		var total uint64
		for _, v := range perCPU {
			total += v
		}
		values[slot] = total
	}
	return Stats{
		Forwarded:       values[statForward],
		ForwardMisses:   values[statForwardMiss],
		Returned:        values[statReturn],
		ReturnMisses:    values[statReturnMiss],
		Passed:          values[statPass],
		TTLExpired:      values[statTTLExpired],
		TooBig:          values[statTooBig],
		ServiceRequests: values[statServiceRequests],
		ServiceReplies:  values[statServiceReplies],
	}, nil
}

// possibleCPUs returns the number of possible CPUs expected by Linux per-CPU BPF map lookups.
func possibleCPUs() int {
	data, err := os.ReadFile("/sys/devices/system/cpu/possible")
	if err == nil {
		if n, parseErr := parsePossibleCPUs(string(data)); parseErr == nil && n > 0 {
			return n
		}
	}
	return runtime.NumCPU()
}

// parsePossibleCPUs parses Linux cpulist format (for example "0-15" or "0-3,8-11") and returns
// maxCPU+1, which matches kernel num_possible_cpus() sizing for BPF_MAP_TYPE_PERCPU_ARRAY buffers.
func parsePossibleCPUs(spec string) (int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return 0, fmt.Errorf("empty CPU list")
	}
	maxID := -1
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if loStr, hiStr, hasRange := strings.Cut(part, "-"); hasRange {
			lo, err := strconv.Atoi(loStr)
			if err != nil || lo < 0 {
				return 0, fmt.Errorf("invalid CPU range %q", part)
			}
			hi, err := strconv.Atoi(hiStr)
			if err != nil || hi < lo {
				return 0, fmt.Errorf("invalid CPU range %q", part)
			}
			if hi > maxID {
				maxID = hi
			}
		} else {
			id, err := strconv.Atoi(part)
			if err != nil || id < 0 {
				return 0, fmt.Errorf("invalid CPU ID %q", part)
			}
			if id > maxID {
				maxID = id
			}
		}
	}
	if maxID < 0 {
		return 0, fmt.Errorf("no CPUs in %q", spec)
	}
	return maxID + 1, nil
}

func (c *client) Close() error {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.cleanup()
}

// cleanup releases resources in reverse order and returns the first error after trying all of them.
// Call during initialization or with the client mutex held.
func (c *client) cleanup() error {
	var firstErr error
	record := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for name, a := range c.attachments {
		if a != nil {
			record(a.Detach())
		}
		delete(c.attachments, name)
	}
	clear(c.interfaceStates)
	clear(c.installedServices)
	for name, fd := range c.programFDs {
		record(unix.Close(fd))
		delete(c.programFDs, name)
	}
	for name, fd := range c.mapFDs {
		record(unix.Close(fd))
		delete(c.mapFDs, name)
	}
	c.initialized = false
	return firstErr
}

// networkOrder returns the address bytes in network order: 4 bytes for IPv4 or 16 for IPv6.
func networkOrder(ip net.IP) []byte {
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip.To16()
}

// routeKeyOf encodes struct pod_route_key or pod_route_key6: a native-order prefix length followed by address bytes.
func routeKeyOf(podCIDR *net.IPNet) []byte {
	addr := networkOrder(podCIDR.IP)
	ones, _ := podCIDR.Mask.Size()
	key := make([]byte, 4+len(addr))
	binary.NativeEndian.PutUint32(key, uint32(ones))
	copy(key[4:], addr)
	return key
}

func getMapPodRouteName(podCIDR *net.IPNet) string {
	if podCIDR.IP.To4() != nil {
		return mapPodRoutes
	}
	return mapPodRoutes6
}

// resolveHostInterfaces freezes the host ingress targets at startup, including the transport interface.
func resolveHostInterfaces(transport, gateway *net.Interface, names []string,
	lookup func(string) (*net.Interface, error)) ([]*net.Interface, error) {
	var interfaces []*net.Interface
	seen := make(map[int]struct{})
	add := func(iface *net.Interface) error {
		if iface.Index == gateway.Index {
			return fmt.Errorf("interface %s cannot be both the gateway and a host ingress interface", iface.Name)
		}
		if iface.Index <= 0 || iface.Flags&net.FlagLoopback != 0 {
			return fmt.Errorf("interface %s is not a valid host ingress interface", iface.Name)
		}
		if _, exists := seen[iface.Index]; !exists {
			seen[iface.Index] = struct{}{}
			interfaces = append(interfaces, iface)
		}
		return nil
	}
	if err := add(transport); err != nil {
		return nil, err
	}
	for _, name := range names {
		iface, err := lookup(name)
		if err != nil {
			return nil, fmt.Errorf("error getting the host interface %s: %w", name, err)
		}
		if err := add(iface); err != nil {
			return nil, err
		}
	}
	return interfaces, nil
}

// gatewayMAC prefers the configured gateway MAC, falling back only when it is absent.
func gatewayMAC(configured, hardware net.HardwareAddr) ([6]byte, error) {
	var mac [6]byte
	if len(configured) == 0 {
		configured = hardware
	}
	if len(configured) != len(mac) {
		return mac, fmt.Errorf("gateway MAC must contain 6 bytes, got %d", len(configured))
	}
	copy(mac[:], configured)
	return mac, nil
}

// serviceFrontendKey encodes the address, network-order port, protocol and zero padding.
func serviceFrontendKey(family corev1.IPFamily, frontend ServiceFrontend) ([]byte, error) {
	var addr net.IP
	switch family {
	case corev1.IPv4Protocol:
		addr = frontend.IP.To4()
	case corev1.IPv6Protocol:
		if frontend.IP.To4() == nil {
			addr = frontend.IP.To16()
		}
	default:
		return nil, fmt.Errorf("unsupported Service IP family %q", family)
	}
	if addr == nil {
		return nil, fmt.Errorf("Service frontend address %s does not match family %s", frontend.IP, family)
	}
	key := make([]byte, len(addr)+4)
	copy(key, addr)
	binary.BigEndian.PutUint16(key[len(addr):], frontend.Port)
	key[len(addr)+2] = frontend.Protocol
	return key, nil
}

func (c *client) SyncServices(ipFamily corev1.IPFamily, frontends []ServiceFrontend) error {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if !c.initialized {
		return nil
	}
	var mapName string
	switch ipFamily {
	case corev1.IPv4Protocol:
		mapName = mapServiceFront4
	case corev1.IPv6Protocol:
		mapName = mapServiceFront6
	default:
		return fmt.Errorf("unsupported Service IP family %q", ipFamily)
	}
	desired := make(map[string]struct{}, len(frontends))
	// Validate the complete snapshot before changing the published whitelist.
	for _, frontend := range frontends {
		key, err := serviceFrontendKey(ipFamily, frontend)
		if err != nil {
			return err
		}
		desired[string(key)] = struct{}{}
	}
	fd, exists := c.mapFDs[mapName]
	if !exists {
		return fmt.Errorf("Service frontend map %s is not available", mapName)
	}
	if c.installedServices == nil {
		c.installedServices = make(map[corev1.IPFamily]map[string]struct{})
	}
	installed := c.installedServices[ipFamily]
	if installed == nil {
		installed = make(map[string]struct{})
		c.installedServices[ipFamily] = installed
	}
	return syncServiceKeys(installed, desired, func(key []byte) error {
		value := uint8(1)
		return bpf.UpdateMapElement(fd, unsafe.Pointer(&key[0]), unsafe.Pointer(&value), 0)
	}, func(key []byte) error {
		return bpf.DeleteMapElement(fd, unsafe.Pointer(&key[0]))
	})
}

// syncServiceKeys records each successful syscall immediately so a retry starts from the actual map state.
func syncServiceKeys(installed, desired map[string]struct{}, update, remove func([]byte) error) error {
	var errs []error
	for key := range installed {
		if _, keep := desired[key]; keep {
			continue
		}
		if err := remove([]byte(key)); err != nil && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, fmt.Errorf("deleting Service frontend %x: %w", key, err))
			continue
		}
		delete(installed, key)
	}
	// Do not publish new entries while an obsolete entry could not be removed.
	if len(errs) != 0 {
		return errors.Join(errs...)
	}
	for key := range desired {
		if _, exists := installed[key]; exists {
			continue
		}
		if err := update([]byte(key)); err != nil {
			return fmt.Errorf("adding Service frontend %x: %w", key, err)
		}
		installed[key] = struct{}{}
	}
	return nil
}
