# eBPF Service Forwarding

## Forwarding contract

Accelerate externally originated NodePort and LoadBalancer TCP/UDP traffic between
configured host interfaces and `antrea-gw0`. Preserve the original Service address on
entry to OVS. OVS selects the backend and performs Service NAT, affinity and policy
processing. The eBPF programs record the receiving interface and use it for replies.

The design uses the existing AntreaProxy full Service implementation (`proxyAll`).
Service frontends enter acceleration through an explicit whitelist. Agent startup
configuration supplies the host interface list. NodePort addresses and that interface
list take effect at Agent startup.

The first implementation covers regular routed Pod networking with Service NAT mode,
IPv4 and IPv6, local and remote backends, and external traffic policies Local and Cluster.
Local processes continue through the existing OUTPUT path. NPL, hostPort and Service
DSR require their own forwarding designs. The packet tests below exercise supported topologies.

## Attachments

Load a shared host-ingress program and attach it to each configured host interface.
Attach the gateway program to `antrea-gw0` ingress. The configured interface set also
includes the transport interface needed by existing Pod-to-Pod acceleration.

```mermaid
flowchart LR
    A[eth0 ingress] --> H[Shared host ingress program]
    B[eth1 ingress] --> H
    C[bond0 ingress] --> H
    H --> G[antrea-gw0 egress into OVS]
    O[OVS output] --> R[antrea-gw0 ingress program]
    R --> E[Recorded host interface egress]
```

The Agent resolves configured names to interface indices, validates gateway and host
interface roles, and attaches only after maps and gateway configuration are ready.
Attachments are keyed by interface index and program role. The existing periodic
attachment check restores hooks on the original interfaces. Interface replacement
requires restarting the Agent. Startup recreates the forwarding maps.

Bond, bridge and VLAN configurations require selecting the attachment layer for their
packet path. A plain multi-NIC configuration is the first packet-test topology.

## Maps

Pod-to-Pod and Service replies share a directional forwarding cache per address family.

| Map | Type | Key | Value |
| --- | --- | --- | --- |
| `svc_front4` / `svc_front6` | HASH | Frontend IP, protocol, port | One-byte whitelist membership |
| `flow_cache4` / `flow_cache6` | LRU_HASH | Directional five-tuple and TOS | Output ifindex, next-hop IP, route MTU, expiration |

Each cache holds 65,536 entries. Routes expire 30 seconds after resolution, including
for continuously active connections. Misses and expired entries are resolved through
FIB and replace the cached result. Ethernet addresses remain kernel-owned.

The proxier publishes one whitelist snapshot per IP family from installed Service state.
NodePort entries use the configured NodePort addresses, and LoadBalancer entries use
published ingress IPs when proxyLoadBalancerIPs is enabled. Services with source ranges
or DSR mode stay on the normal path. Existing host rules handle packets passed through.

## Request path

```mermaid
flowchart TD
    I[Configured host interface ingress] --> P[Parse supported TCP or UDP packet]
    P --> W{Frontend whitelist hit?}
    W -->|No| S[Normal host path]
    W -->|Yes| B{Reverse route available?}
    B -->|Yes| M[Cache reverse route through receiving interface]
    B -->|Fallback| S
    M --> T[Check MTU and TTL or Hop Limit]
    T --> L[Set gateway Ethernet header]
    L --> G[Redirect to gateway egress]
    G --> O[OVS Service processing]
```

1. Apply protocol and format checks and match the frontend whitelist.
2. Complete gateway MTU and TTL/Hop Limit checks before packet mutation.
3. Construct the reverse five-tuple and use the receiving interface as an output
   constraint for FIB lookup. Cache the result for replies. A valid cache entry from
   the same receiving interface can be reused.
4. Decrement TTL/Hop Limit and write the gateway source MAC and OVS virtual destination
   MAC, then call `bpf_redirect(gateway_ifindex, 0)` to transmit into OVS.

The request retains its client IP, frontend IP and transport ports. The program accounts
for the host routing hop with one TTL/Hop Limit decrement. Packet tests must check the
combined OVS and eBPF hop count against the existing host path.

The normal PREROUTING and OUTPUT rules remain available to packets taking the normal
path. A successfully redirected external request reaches OVS before host PREROUTING.
It bypasses the host virtual-IP DNAT used for NodePort steering.

Enabling acceleration on established connections can change host NAT steering.
Existing NodePort connections using the host virtual steering IP can select a new OVS
connection/backend when requests start retaining the original Node IP. Packet validation
must include Service changes and Agent restart behavior.

## Reply path and cache lifecycle

```mermaid
flowchart LR
    O[OVS completes reverse Service NAT] --> G[Gateway ingress]
    G --> W{Source frontend whitelist}
    W -->|Hit| C{Directional route cache}
    C -->|Valid| R[Cached ifindex and next hop]
    C -->|Miss or expired| F[Full FIB lookup and cache fill]
    R --> N[bpf_redirect_neigh]
    F --> N
    N --> E[Host interface egress]
    W -->|Miss| S[Existing Pod classification or host path]
```

The Service reply check precedes the gateway program's local-Pod-source check.
After OVS reverse NAT, the response source is the original Service frontend.
A cache entry created from the incoming request sends replies through that request's
receiving interface with its resolved next-hop IP.

Cache eviction and expiration fall back to a complete FIB query using the response's
actual tuple. That query can select a different interface from the historical ingress.
Interface affinity therefore lasts while the cached binding remains valid. Route changes
can take up to 30 seconds to affect cached flows. Agent restart recreates the maps and
also loses historical interface affinity. These are the accepted cache tradeoffs.

Pod-to-Pod packets use the same lookup, fill and expiration path after CIDR classification.
Service and Pod-CIDR whitelist checks precede cache access so stale entries cannot expand
the allowed acceleration scope. LRU handles capacity pressure, and timestamps force route
refresh. Collection does not depend on OVS conntrack lifetime or TCP close tracking.

Every packet checks output MTU, including GRO segment lengths, and TTL/Hop Limit.
A cache hit retains these checks. The kernel neighbor subsystem resolves and revalidates
ARP/NDP state for `bpf_redirect_neigh(ifindex, &next_hop, sizeof(next_hop), 0)`.

Policy-routing and VRF compatibility needs separate validation. On the tested Linux 6.8
kernel, an IPv6 source-policy blackhole rule did not reject a constrained reverse FIB
lookup, while a main-table destination blackhole did. These deployments require further
work before enabling Service acceleration.

## Configuration

```yaml
featureGates:
  EBPFHostDataPath: true
antreaProxy:
  proxyAll: true
ebpfHostDataPath:
  interfaces:
    - eth1
```

The transport interface is always included. The list adds host interfaces at startup.
Service acceleration supports encap, noEncap and hybrid modes. Pod acceleration retains
its existing directly routed peer scope. Local processes use existing OUTPUT rules.

## Integration and validation

The eBPF client owns interface attachments, frontend maps, forwarding caches
and counters. The proxier mirrors frontend lifecycle events into that client. An
acceleration publication failure is logged and leaves normal Service installation
successful. Frontend identity and reconciliation prevent stale entries after partial
installation or removal. The Node route controller retains ownership of Pod-CIDR maps.

Existing code provides these integration points:

- `pkg/agent/proxy/proxier.go` installs NodePort and LoadBalancer OVS flows and host rules.
- `pkg/agent/openflow/pipeline.go` classifies gateway traffic, matches configured NodePort
  addresses and performs Service NAT and return-to-gateway forwarding.
- `pkg/agent/ebpf/client_linux.go` owns maps, loading and hook attachment.

Implementation proceeds through the following reviewable steps:

1. Multi-interface attachment and frontend publication, with admission disabled.
2. End-to-end OVS traces and real TCP packets for direct NodePort and LoadBalancer entry,
   including reverse-NAT tuple observation and gateway Ethernet handling.
3. Reverse-route caching and FIB fallback for TCP and UDP.
4. Multi-NIC return routing, routed external clients, MTU/GRO checks and failure injection.
5. Repeated performance comparison against the normal host path.

Required cases include IPv4/IPv6, both external traffic policies, local/remote backends,
overlapping NodePort and LoadBalancer exposure, concurrent first packets, different
receiving interfaces, long-idle connections, TCP half-close/retransmission, UDP tuple
reuse, map pressure, Service deletion/recreation, Agent restart, cache expiration,
interface replacement, and route/neighbor changes. Locally originated Service traffic
must continue through the existing host path throughout these tests.

OVS trace and packet tests must also confirm that Host NetworkPolicy, LB source ranges
and connection modes outside the whitelist retain their required processing. Service
DSR and host filtering configurations need explicit eligibility checks in publication.

The implementation uses this whitelist, redirect and cache model. Topology-specific OVS
packet validation and performance measurements determine deployment coverage.
