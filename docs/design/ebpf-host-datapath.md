# eBPF Host Network Datapath

## Table of Contents

<!-- toc -->
- [Packet path](#packet-path)
- [Service forwarding](#service-forwarding)
- [Kernel fallback](#kernel-fallback)
- [Neighbor refresh](#neighbor-refresh)
- [Build and loading](#build-and-loading)
- [Counters and limits](#counters-and-limits)
- [Limitations](#limitations)
<!-- /toc -->

The `EBPFHostDataPath` feature gate enables cross-Node Pod TCP/UDP forwarding with eBPF.
It is Alpha and disabled by default. It supports IPv4, IPv6 and dual-stack Nodes in
noEncap and hybrid modes. Only traffic that uses direct routing to the peer Node is
accelerated. In hybrid mode, traffic between Nodes in the same transport subnet is
accelerated; traffic between Nodes in different transport subnets keeps using tunnels.

For an illustrated framework overview and prototype performance results, see
[Antrea eBPF Host Forwarding Framework](ebpf-host-forwarding-framework.md).

## Packet path

Normally, OVS sends a remote Pod packet through `antrea-gw0`, then the host network
stack routes it to the peer Node. The eBPF programs redirect it between interfaces,
skipping host IP forwarding and netfilter:

```text
Outbound: Pod -> OVS -> antrea-gw0 ingress -> hostdp_fwd -> transport interface -> peer Node
Inbound:  peer Node -> transport ingress -> hostdp_return -> antrea-gw0 -> OVS -> Pod
```

Both directions are handled to avoid having only one direction of a connection pass
through host conntrack. OVS still handles Pod networking, Service translation and
Antrea NetworkPolicy. This feature adds no NAT or connection tracking in eBPF.

The Node route controller copies eligible remote Pod CIDRs into the
`pod_routes` and `pod_routes6` BPF maps only when `NeedsDirectRoutingToPeer` is true.
Peers reached through tunnels are excluded from both maps. For each matching packet,
the program calls `bpf_fib_lookup` with the packet's destination Pod IP to
resolve the output interface and actual next hop. It skips neighbor lookup.

The program decrements IPv4 TTL or IPv6 Hop Limit, updates the IPv4 header checksum,
then calls `bpf_redirect_neigh` with the resolved interface and next hop. The kernel
supplies Ethernet addresses from its neighbor subsystem and sends the packet.

Pod addresses are identified by Pod CIDRs. The local gateway IP is excluded so that
Node-originated traffic keeps using the host stack. Loading fails if the Node's own
transport IP falls inside its local Pod CIDR.

## Service forwarding

With AntreaProxy `proxyAll`, frontend whitelist maps select external NodePort and
LoadBalancer TCP/UDP requests. The host ingress program preserves the original IP tuple,
writes the gateway Ethernet header and redirects into OVS. OVS performs Service NAT.
Additional ingress interfaces are configured with `ebpfHostDataPath.interfaces` at startup.

Service responses and Pod-to-Pod traffic share directional LRU route caches. Cache entries
store output ifindex and next-hop IP for 30 seconds. Cache misses and expired entries
perform a full FIB lookup. Service requests seed the reverse entry with a route constrained
to their receiving interface. Cache loss or expiration can change the response interface.

MTU and TTL/Hop Limit checks apply to every redirected packet. Service forwarding also
supports encap mode. Details and configuration are in
[eBPF Service Forwarding](ebpf-service-forwarding.md).

## Kernel fallback

Antrea continues to install the normal kernel routes. A program returns `TC_ACT_OK`
to let the host stack handle traffic it cannot accelerate, including:

- ICMP, ICMPv6, SCTP and other protocols outside TCP/UDP.
- IPv4 options, IPv6 extension headers, IPv6 fragments and IPv6 jumbograms.
- Missing route-map entries or failed FIB lookups.
- Expired TTL or Hop Limit, and packets that need kernel MTU handling.

GRO aggregates can be redirected while preserving their segmentation metadata.
When an skb exceeds the output MTU, `bpf_check_mtu` with `BPF_MTU_CHK_SEGS` checks
its segment lengths against the output interface. Aggregates whose segments fit
continue through eBPF even when the input interface has a larger MTU. Ordinary
oversized packets and aggregates with oversized segments fall back to the stack.

Failure to load the programs is logged; the Antrea Agent continues using the host stack.
Accelerated packets are redirected at TC ingress before reaching the host's
netfilter `FORWARD` hook, so iptables/nftables rules at that hook do not apply to them.

## Neighbor refresh

`bpf_redirect_neigh` uses the kernel neighbor subsystem for Ethernet addresses,
neighbor probing and unresolved-packet queuing. The programs do not cache MAC
addresses, so neighbor updates take effect through the kernel.

Neighbor resolution and revalidation are driven by packet transmission through
`bpf_redirect_neigh`, using ARP for IPv4 and NDP for IPv6. Unresolved packets are queued
by the kernel while it resolves their next hop. Idle neighbors follow the normal kernel
neighbor lifecycle; the Agent does not pre-register, pin or periodically probe them.

The eBPF client does not subscribe to CNI Pod updates or maintain per-Pod neighbor state.
Normal kernel routes remain installed, and the kernel remains responsible for neighbor
entries, including administrator-configured static entries.

## Build and loading

The implementation has three parts: C programs process packets, the Go client manages
their maps and lifecycle, and a build-time generator embeds the compiled programs in Go.

```text
pkg/agent/ebpf/
  bpf/                C datapath programs and map definitions
  internal/objects/   Generated Go instructions and map metadata
  internal/bpf/       Linux BPF syscalls and TC attachment
  *.go                Go client: Node configuration, route maps and program lifecycle

hack/gen-bpf-objects/  Build-time ELF-to-Go generator
```

```text
C source --clang--> ELF object --Go generator--> Generated Go data
                                                    |
                                              Antrea Agent build
                                                    |
                                              Antrea Agent binary
                                                    |
                                              Initialization
                                                    |
                                          Kernel maps + TC programs
```

When changing the datapath:

1. Edit the C source, then run `make bpf-objects`. This uses Docker to compile with
   clang 18 and regenerate the program instructions, map metadata and map references.
   It runs natively on amd64 and arm64 Linux containers, including on macOS hosts;
   no host clang or Go installation is needed for this step.
2. If a map's key or value layout changes, update the corresponding Go layout and
   map access code as well. Field sizes, padding and byte order must match C.
3. Include the regenerated Go data with the source changes, then rebuild the Antrea Agent.
   Generated files should not be edited directly. Changes only to the Go client do
   not require regenerating the BPF objects.

Normal Antrea Agent builds use the committed Go data and need neither clang nor an eBPF library.
CI uses the same Docker build to check that the committed BPF objects are up to date.

At initialization, the Antrea Agent creates maps, writes Node configuration and loads the programs.
It tries BPF link attachment first and falls back to a clsact TC filter.
BPF links detach when their descriptors close. TC filters can survive an Antrea Agent crash;
the Antrea Agent replaces its filters on startup and removes its attachments on shutdown.
The 30-second check restores missing program attachments on the original interfaces.
Missing or replaced interfaces are logged as errors. Interface indices and MTUs are fixed at initialization.

## Counters and limits

`antrea_agent_ebpf_packets_total` exports these results:

- `host_dp_forwarded`: redirect requested toward a peer Node.
- `host_dp_returned`: redirect requested toward OVS through `antrea-gw0`.
- `host_dp_forward_miss`: outbound lookup, packet rewrite or redirect-helper failure.
- `host_dp_return_miss`: inbound lookup, packet rewrite or redirect-helper failure.
- `host_dp_passed`: packet is outside the acceleration scope.
- `host_dp_ttl_expired`: TTL or Hop Limit exhausted, or the IPv4 TTL/checksum update failed.
- `host_dp_too_big`: packet falls back to the host stack for MTU handling.
- `service_requests`: external Service redirect requested toward OVS.
- `service_replies`: Service reply redirect requested toward a host interface.

Redirect counters record attempts, not confirmed delivery. Miss counters do not
distinguish lookup failures, packet rewrite failures and redirect-helper rejection.
Lookup and rewrite failures return to the host stack; a redirect-helper rejection drops
the packet rather than returning a packet with an already modified TTL to the stack.

Each route map holds up to 1024 CIDR entries. IPv4 and IPv6 use separate maps;
both families share one Node configuration structure and one set of counters. Route keys store IP bytes in
network order for longest-prefix matching.

## Route lookup caching idea

The Service extension implements a directional LRU cache shared with Pod forwarding,
using a 30-second route lifetime and FIB fallback. The notes below retain the earlier
discussion and flow-cache experiment as background for further evaluation.

The earlier datapath checked remote Pod CIDR membership and performed one FIB lookup per
accelerated packet. The optimization considered was to cache the output interface index and
next-hop IP in a BPF map, then pass both directly to `bpf_redirect_neigh`. Kernel neighbor
output would continue to resolve Ethernet addresses and maintain ARP/NDP state.

```text
Current:   CIDR membership lookup -> FIB lookup -> neighbor redirect
Candidate: cached forwarding lookup -> neighbor redirect
```

Caching only the peer Node IP still requires a FIB lookup to determine the output interface
and actual next hop. Avoiding that lookup requires caching the resolved forwarding result.

Before implementing this idea, evaluate:

- Whether a per-CIDR cache can represent the supported routes, including more-specific
  routes and ECMP decisions that depend on packet fields.
- How entries are populated, refreshed and invalidated when routes, interfaces or next
  hops change, including partial updates and missed notifications.
- How cache misses return to FIB lookup and how MTU and TTL/Hop Limit checks are preserved.
- Whether eliminating FIB lookups improves throughput, packet rate or CPU use enough to
  justify maintaining the additional state.

This remains a design candidate. Cache granularity and invalidation behavior need to be
chosen alongside performance measurements.

### Previous flow-cache experiment

An earlier implementation already cached output interface indices and next-hop IPs per
directional five-tuple. IPv4 and IPv6 each used an LRU hash map with 65,536 entries.
Entries also contained a route generation, which was checked against Node configuration
to invalidate cached results after Agent-managed route updates. Cache hits reused the
forwarding result and continued to use kernel neighbor output for Ethernet addressing.

The experiment was removed in
[Remove eBPF flow caches](https://github.com/hongliangl/antrea/commit/7b1fe4f79d1a3ead1ff7e84b95cef1de78279cce).
The earlier benchmark discussion reported insufficient benefit to justify the additional
state and invalidation complexity. Raw cache comparison measurements are unavailable in
this document, so the magnitude of that benefit remains unquantified here.

The current idea revisits that optimization, including a possible per-CIDR cache. Any
follow-up should compare against the removed implementation and the current per-packet
FIB path, and account for route changes outside the Agent's own updates.

## Limitations

- NodePortLocal or hostPort connections that preserve a directly routed remote Pod's
  source IP (for example, noEncap with `noSNAT: true`) are not supported. Backend
  replies can bypass host reverse NAT and break the connection, for both IPv4 and IPv6.
- Interface replacement or MTU changes require restarting the Antrea Agent.
- Neighbor recovery time depends on kernel settings and peer reachability.
- Verifier errors report instruction indices without mapping them back to C source lines.
