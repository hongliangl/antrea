//go:build ignore

// Accelerate whitelisted cross-Node Pod and external Service TCP/UDP traffic.
// Host ingress steers Service requests into OVS, restores OVS virtual Service SNAT replies for
// directly routed remote backends, and delivers directly routed remote Pod traffic to local Pods.
// Gateway ingress forwards eligible Pod traffic, remote-backend virtual Service SNAT traffic,
// and Service replies using directional route caches.
// Cache misses and expiration use the kernel FIB. OVS owns Service NAT; kernel neighbor output owns L2.
// Packets returned with TC_ACT_OK continue through the normal host path.
// Regenerate the embedded programs with make bpf-objects.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>
#include <linux/udp.h>

// Constants
#define AF_INET  2  // IPv4 address family.
#define AF_INET6 10 // IPv6 address family.

#define IP_TTL_OFF         (ETH_HLEN + 8)  // IPv4 TTL offset from the Ethernet header start.
#define IP_CHECK_OFF       (ETH_HLEN + 10) // IPv4 checksum offset from the Ethernet header start.
#define IP_SADDR_OFF       (ETH_HLEN + 12) // IPv4 source address offset from the Ethernet header start.
#define IP_DADDR_OFF       (ETH_HLEN + 16) // IPv4 destination address offset from the Ethernet header start.
#define IPV6_HOP_LIMIT_OFF (ETH_HLEN + 7)  // IPv6 Hop Limit offset from the Ethernet header start.
#define IPV6_SADDR_OFF     (ETH_HLEN + 8)  // IPv6 source address offset from the Ethernet header start.
#define IPV6_DADDR_OFF     (ETH_HLEN + 24) // IPv6 destination address offset from the Ethernet header start.

#define TCP_CHECK_OFF4     (ETH_HLEN + sizeof(struct iphdr) + 16)
#define UDP_CHECK_OFF4     (ETH_HLEN + sizeof(struct iphdr) + 6)
#define TCP_CHECK_OFF6     (ETH_HLEN + sizeof(struct ipv6hdr) + 16)
#define UDP_CHECK_OFF6     (ETH_HLEN + sizeof(struct ipv6hdr) + 6)

#define FLOW_CACHE_SIZE    65536
#define FLOW_CACHE_TTL_NS  (30ULL * 1000000000)
#define VSVC_NAT_SIZE      262144
#define VSVC_NAT_TTL_NS    (120ULL * 1000000000)
#define VSVC_NAT_REFRESH_NS (60ULL * 1000000000)

// stats indices shared with the Go client.
#define STAT_FWD             0 // Redirect requested toward a peer Node.
#define STAT_FWD_MISS        1 // Outbound lookup or packet rewrite failed.
#define STAT_RETURN          2 // Redirect requested toward OVS through antrea-gw0.
#define STAT_RETURN_MISS     3 // Inbound lookup or packet rewrite failed.
#define STAT_PASS            4 // Packet is outside the acceleration scope.
#define STAT_TTL_EXPIRED     5 // TTL/Hop Limit exhausted, or IPv4 TTL/checksum update failed.
#define STAT_TOO_BIG         6 // Packet needs MTU handling by the host stack.
#define STAT_SERVICE_REQUEST 7
#define STAT_SERVICE_REPLY   8

enum forwarding_target {
	FORWARD_TO_REMOTE_NODE, // Check the remote Pod destination.
	FORWARD_TO_LOCAL_POD,   // Check the remote Pod source.
	FORWARD_SERVICE_REPLY,
};

// Kernel helper IDs, declared locally to avoid a libbpf dependency.
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)BPF_FUNC_map_lookup_elem;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value,
                                   __u64 flags) = (void *)BPF_FUNC_map_update_elem;
static __u64 (*bpf_ktime_get_coarse_ns)(void) = (void *)BPF_FUNC_ktime_get_coarse_ns;
static long (*bpf_redirect)(__u32 ifindex, __u64 flags) = (void *)BPF_FUNC_redirect;

static long (*bpf_skb_store_bytes)(struct __sk_buff *skb,
                                   __u32 offset,
                                   const void *from,
                                   __u32 len,
                                   __u64 flags) = (void *)BPF_FUNC_skb_store_bytes;
static long (*bpf_skb_load_bytes)(struct __sk_buff *skb, __u32 offset, void *to,
                                  __u32 len) = (void *)BPF_FUNC_skb_load_bytes;

static long (*bpf_l3_csum_replace)(struct __sk_buff *skb,
                                   __u32 offset,
                                   __u64 from,
                                   __u64 to,
                                   __u64 size) = (void *)BPF_FUNC_l3_csum_replace;

static long (*bpf_l4_csum_replace)(struct __sk_buff *skb,
                                   __u32 offset,
                                   __u64 from,
                                   __u64 to,
                                   __u64 flags) = (void *)BPF_FUNC_l4_csum_replace;

static long (*bpf_redirect_neigh)(__u32 ifindex,
                                  struct bpf_redir_neigh *params,
                                  int plen,
                                  __u64 flags) = (void *)BPF_FUNC_redirect_neigh;

static long (*bpf_fib_lookup)(void *ctx,
                              struct bpf_fib_lookup *params,
                              int plen,
                              __u32 flags) = (void *)BPF_FUNC_fib_lookup;

static long (*bpf_check_mtu)(void *ctx,
                             __u32 ifindex,
                             __u32 *mtu_len,
                             __s32 len_diff,
                             __u64 flags) = (void *)BPF_FUNC_check_mtu;

// Map descriptors in .bpf_maps are consumed by hack/gen-bpf-objects and the Go client.
// Keep this layout synchronized with the generator; the custom format does not require BTF.
struct bpf_map_def {
	__u32 type;
	__u32 key_size;
	__u32 value_size;
	__u32 max_entries;
	__u32 map_flags;
};

// LPM keys contain a prefix length followed by network-order address bytes.
struct pod_route_key {
	__u32 prefixlen;
	__u8 addr[4];
};

// Eligible remote Pod CIDRs; values are unused membership markers.
__attribute__((section(".bpf_maps"), used))
struct bpf_map_def pod_routes = {
	.type = BPF_MAP_TYPE_LPM_TRIE,
	.key_size = sizeof(struct pod_route_key),
	.value_size = sizeof(__u8),
	.max_entries = 1024,
	.map_flags = BPF_F_NO_PREALLOC,
};

// Address fields use network byte order; other fields use host byte order.
struct ip_config4 {
	__u32 prefixlen;
	__u32 local_pod_net;
	__u32 gateway_ip;
	__u32 virtual_service_ip;
};

struct ip_config6 {
	__u32 prefixlen;
	__u32 local_pod_net[4];
	__u32 gateway_ip[4];
	__u32 virtual_service_ip[4];
};

struct node_config {
	__u32 gateway_mtu;
	__u32 gateway_ifindex;
	struct ip_config4 ipv4;
	struct ip_config6 ipv6;
	__u8 gateway_mac[ETH_ALEN];
	__u8 padding[2];
};

// Node configuration, written before attaching the programs.
__attribute__((section(".bpf_maps"), used))
struct bpf_map_def node_config = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct node_config),
	.max_entries = 1,
	.map_flags = 0,
};

// Per-CPU counters avoid cross-core cache-line bouncing on high-rate traffic.
__attribute__((section(".bpf_maps"), used))
struct bpf_map_def stats = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u64),
	.max_entries = 9,
	.map_flags = 0,
};

// IPv6 routes use 128-bit address keys.
struct pod_route_key6 {
	__u32 prefixlen;
	__u8 addr[16];
};

__attribute__((section(".bpf_maps"), used))
struct bpf_map_def pod_routes6 = {
	.type = BPF_MAP_TYPE_LPM_TRIE,
	.key_size = sizeof(struct pod_route_key6),
	.value_size = sizeof(__u8),
	.max_entries = 1024,
	.map_flags = BPF_F_NO_PREALLOC,
};

struct service_key4 {
	__be32 addr;
	__be16 port;
	__u8 protocol;
	__u8 padding;
};

struct service_key6 {
	struct in6_addr addr;
	__be16 port;
	__u8 protocol;
	__u8 padding;
};

__attribute__((section(".bpf_maps"), used))
struct bpf_map_def svc_front4 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct service_key4),
	.value_size = sizeof(__u8),
	.max_entries = 65536,
};

__attribute__((section(".bpf_maps"), used))
struct bpf_map_def svc_front6 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct service_key6),
	.value_size = sizeof(__u8),
	.max_entries = 65536,
};

struct flow_key4 {
	__be32 saddr;
	__be32 daddr;
	__be16 sport;
	__be16 dport;
	__u8 protocol;
	__u8 tos;
	__u8 padding[2];
};

struct flow_key6 {
	struct in6_addr saddr;
	struct in6_addr daddr;
	__be16 sport;
	__be16 dport;
	__u8 protocol;
	__u8 tos;
	__u8 padding[2];
};

struct flow_value4 {
	__u32 ifindex;
	__be32 next_hop;
	__u32 mtu;
	__u32 padding;
	__u64 expires_at_ns;
};

struct flow_value6 {
	__u32 ifindex;
	struct in6_addr next_hop;
	__u32 mtu;
	__u64 expires_at_ns;
};

// BPF_F_NO_COMMON_LRU avoids global LRU lock contention across CPUs on cache misses.
__attribute__((section(".bpf_maps"), used))
struct bpf_map_def flow_cache4 = {
	.type = BPF_MAP_TYPE_LRU_HASH,
	.key_size = sizeof(struct flow_key4),
	.value_size = sizeof(struct flow_value4),
	.max_entries = FLOW_CACHE_SIZE,
	.map_flags = BPF_F_NO_COMMON_LRU,
};

__attribute__((section(".bpf_maps"), used))
struct bpf_map_def flow_cache6 = {
	.type = BPF_MAP_TYPE_LRU_HASH,
	.key_size = sizeof(struct flow_key6),
	.value_size = sizeof(struct flow_value6),
	.max_entries = FLOW_CACHE_SIZE,
	.map_flags = BPF_F_NO_COMMON_LRU,
};

// Tracks remote-backend OVS virtual-IP SNAT flows rewritten to the local gateway IP so
// return packets from the remote Pod bypass host masquerade and re-enter OVS directly.
struct nat_key4 {
	__be32 saddr;
	__be32 daddr;
	__be16 sport;
	__be16 dport;
	__u8 protocol;
	__u8 padding[3];
};

struct nat_key6 {
	struct in6_addr saddr;
	struct in6_addr daddr;
	__be16 sport;
	__be16 dport;
	__u8 protocol;
	__u8 padding[3];
};

// Use a shared LRU pool so short-lived CRR bursts on one CPU cannot evict idle long-lived flows.
__attribute__((section(".bpf_maps"), used))
struct bpf_map_def vsvc_nat4 = {
	.type = BPF_MAP_TYPE_LRU_HASH,
	.key_size = sizeof(struct nat_key4),
	.value_size = sizeof(__u64),
	.max_entries = VSVC_NAT_SIZE,
};

__attribute__((section(".bpf_maps"), used))
struct bpf_map_def vsvc_nat6 = {
	.type = BPF_MAP_TYPE_LRU_HASH,
	.key_size = sizeof(struct nat_key6),
	.value_size = sizeof(__u64),
	.max_entries = VSVC_NAT_SIZE,
};

// All helpers must be inlined: the client does not relocate BPF-to-BPF calls.
__attribute__((always_inline))
static inline struct node_config *load_config(void) {
	__u32 key = 0;
	return bpf_map_lookup_elem(&node_config, &key);
}

__attribute__((always_inline))
static inline void increment_stat(__u32 slot) {
	__u64 *v = bpf_map_lookup_elem(&stats, &slot);
	if (v == 0) {
		return;
	}
	(*v)++;
}

__attribute__((always_inline))
static inline int ipv6_equal_words(const struct in6_addr *a, const __u32 b[4]) {
	return a->s6_addr32[0] == b[0] &&
	       a->s6_addr32[1] == b[1] &&
	       a->s6_addr32[2] == b[2] &&
	       a->s6_addr32[3] == b[3];
}

__attribute__((always_inline))
static inline int ipv6_nonzero_words(const __u32 a[4]) {
	return (a[0] | a[1] | a[2] | a[3]) != 0;
}

// Read only complete transport headers. Fragments remain on the normal host path.
__attribute__((always_inline))
static inline int read_ports(struct __sk_buff *skb, void *header, __u8 protocol,
                              __be16 *sport, __be16 *dport) {
	void *data_end = (void *)(long)skb->data_end;
	if (protocol == IPPROTO_TCP) {
		struct tcphdr *tcp = header;
		if ((void *)(tcp + 1) > data_end || tcp->doff < 5) {
			return -1;
		}
		*sport = tcp->source;
		*dport = tcp->dest;
	} else {
		struct udphdr *udp = header;
		if ((void *)(udp + 1) > data_end) {
			return -1;
		}
		*sport = udp->source;
		*dport = udp->dest;
	}
	return 0;
}

__attribute__((always_inline))
static inline int flow_key4_of(struct __sk_buff *skb, const struct iphdr *ip,
                                struct flow_key4 *key) {
	if (ip->frag_off & __builtin_bswap16(0x3fff)) {
		return -1;
	}
	key->saddr = ip->saddr;
	key->daddr = ip->daddr;
	key->protocol = ip->protocol;
	// Mask out ECN bits so ECN marking differences do not defeat request/reply cache sharing.
	key->tos = ip->tos & 0xfc;
	return read_ports(skb, (void *)(ip + 1), ip->protocol, &key->sport, &key->dport);
}

__attribute__((always_inline))
static inline int flow_key6_of(struct __sk_buff *skb, const struct ipv6hdr *ip,
                                struct flow_key6 *key) {
	key->saddr = ip->saddr;
	key->daddr = ip->daddr;
	key->protocol = ip->nexthdr;
	key->tos = ((((const __u8 *)ip)[0] << 4) | (((const __u8 *)ip)[1] >> 4)) & 0xfc;
	return read_ports(skb, (void *)(ip + 1), ip->nexthdr, &key->sport, &key->dport);
}

__attribute__((always_inline))
static inline int is_service4(__be32 addr, __be16 port, __u8 protocol) {
	struct service_key4 key = {.addr = addr, .port = port, .protocol = protocol};
	return bpf_map_lookup_elem(&svc_front4, &key) != 0;
}

__attribute__((always_inline))
static inline int is_service6(const struct in6_addr *addr, __be16 port, __u8 protocol) {
	struct service_key6 key = {.addr = *addr, .port = port, .protocol = protocol};
	return bpf_map_lookup_elem(&svc_front6, &key) != 0;
}

// A nonzero output_ifindex constrains a Service reply lookup to the request interface.
__attribute__((always_inline))
static inline int lookup_route4(struct __sk_buff *skb, const struct flow_key4 *key,
                                 __u32 output_ifindex, struct flow_value4 *route) {
	__u64 now = bpf_ktime_get_coarse_ns();
	struct flow_value4 *cached = bpf_map_lookup_elem(&flow_cache4, key);
	if (cached && now < cached->expires_at_ns &&
	    (output_ifindex == 0 || cached->ifindex == output_ifindex)) {
		*route = *cached;
		return BPF_FIB_LKUP_RET_SUCCESS;
	}

	struct bpf_fib_lookup fib = {};
	fib.family = AF_INET;
	fib.tot_len = 1; // Request the route MTU without testing a GRO aggregate's total length.
	fib.tos = key->tos;
	fib.ipv4_src = key->saddr;
	fib.ipv4_dst = key->daddr;
	fib.l4_protocol = key->protocol;
	fib.sport = key->sport;
	fib.dport = key->dport;
	fib.ifindex = output_ifindex ? output_ifindex : skb->ifindex;
	__u32 flags = BPF_FIB_LOOKUP_SKIP_NEIGH;
	if (output_ifindex) {
		flags |= BPF_FIB_LOOKUP_OUTPUT;
	}
	int ret = bpf_fib_lookup(skb, &fib, sizeof(fib), flags);
	if (ret != BPF_FIB_LKUP_RET_SUCCESS) {
		return ret;
	}
	if (fib.family != AF_INET) {
		return BPF_FIB_LKUP_RET_UNSUPP_LWT;
	}
	if (output_ifindex && fib.ifindex != output_ifindex) {
		return BPF_FIB_LKUP_RET_NOT_FWDED;
	}
	route->ifindex = fib.ifindex;
	route->next_hop = fib.ipv4_dst;
	route->mtu = fib.mtu_result;
	route->expires_at_ns = now + FLOW_CACHE_TTL_NS;
	// Cache pressure affects subsequent lookup cost; this packet already has a route.
	if (bpf_map_update_elem(&flow_cache4, key, route, BPF_ANY) < 0) {
		increment_stat(STAT_FWD_MISS);
	}
	return BPF_FIB_LKUP_RET_SUCCESS;
}

__attribute__((always_inline))
static inline int lookup_route6(struct __sk_buff *skb, const struct flow_key6 *key,
                                 __u32 output_ifindex, struct flow_value6 *route) {
	__u64 now = bpf_ktime_get_coarse_ns();
	struct flow_value6 *cached = bpf_map_lookup_elem(&flow_cache6, key);
	if (cached && now < cached->expires_at_ns &&
	    (output_ifindex == 0 || cached->ifindex == output_ifindex)) {
		*route = *cached;
		return BPF_FIB_LKUP_RET_SUCCESS;
	}

	struct bpf_fib_lookup fib = {};
	fib.family = AF_INET6;
	fib.tot_len = 1;
	fib.flowinfo = __builtin_bswap32((__u32)key->tos << 20);
	__builtin_memcpy(fib.ipv6_src, &key->saddr, sizeof(fib.ipv6_src));
	__builtin_memcpy(fib.ipv6_dst, &key->daddr, sizeof(fib.ipv6_dst));
	fib.l4_protocol = key->protocol;
	fib.sport = key->sport;
	fib.dport = key->dport;
	fib.ifindex = output_ifindex ? output_ifindex : skb->ifindex;
	__u32 flags = BPF_FIB_LOOKUP_SKIP_NEIGH;
	if (output_ifindex) {
		flags |= BPF_FIB_LOOKUP_OUTPUT;
	}
	int ret = bpf_fib_lookup(skb, &fib, sizeof(fib), flags);
	if (ret != BPF_FIB_LKUP_RET_SUCCESS) {
		return ret;
	}
	if (output_ifindex && fib.ifindex != output_ifindex) {
		return BPF_FIB_LKUP_RET_NOT_FWDED;
	}
	route->ifindex = fib.ifindex;
	__builtin_memcpy(&route->next_hop, fib.ipv6_dst, sizeof(route->next_hop));
	route->mtu = fib.mtu_result;
	route->expires_at_ns = now + FLOW_CACHE_TTL_NS;
	if (bpf_map_update_elem(&flow_cache6, key, route, BPF_ANY) < 0) {
		increment_stat(STAT_FWD_MISS);
	}
	return BPF_FIB_LKUP_RET_SUCCESS;
}

// Accept TCP/UDP with a fixed IPv4 header; leave other protocols and IP options to the stack.
__attribute__((always_inline))
static inline int parse_ipv4(struct __sk_buff *skb, struct iphdr **ip_out) {
	// Direct access covers only the linear headers; GRO payload may be non-linear.
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end) {
		return -1;
	}
	if (eth->h_proto != __builtin_bswap16(ETH_P_IP)) {
		return -1;
	}

	struct iphdr *ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end) {
		return -1;
	}
	if (ip->version != 4 || ip->ihl != 5 ||
	    (ip->frag_off & __builtin_bswap16(0x3fff))) {
		return -1;
	}
	if (ip->protocol != IPPROTO_TCP && ip->protocol != IPPROTO_UDP) {
		return -1;
	}

	*ip_out = ip;
	return 0;
}

// Exclude the gateway to keep Node-originated traffic with the stack in both directions.
__attribute__((always_inline))
static inline int is_local_pod_ip(const struct node_config *config, __u32 addr) {
	__u32 prefix = config->ipv4.prefixlen;
	if (prefix == 0 || prefix > 32) {
		return 0;
	}

	if (addr == config->ipv4.gateway_ip) {
		return 0;
	}

	// Match raw network-order addresses without converting them to host byte order.
	__u32 mask = __builtin_bswap32(~(((__u32)1 << (32 - prefix)) - 1));

	return (addr & mask) == (config->ipv4.local_pod_net & mask);
}

// Match remote Pod CIDRs that use the accelerated direct-routing path.
__attribute__((always_inline))
static inline int is_remote_pod_ip(__u32 addr) {
	struct pod_route_key key = {.prefixlen = 32};
	__builtin_memcpy(key.addr, &addr, sizeof(key.addr));

	return bpf_map_lookup_elem(&pod_routes, &key) != 0;
}

// Leave expired TTLs to the stack for ICMP Time Exceeded generation.
// Keep skb->csum coherent for CHECKSUM_COMPLETE NICs.
__attribute__((always_inline))
static inline int dec_ttl_fields(struct __sk_buff *skb, __u8 ttl, __u8 protocol) {
	if (ttl <= 1) {
		return -1;
	}

	__u8 new_ttl = ttl - 1;

	// TTL shares a 16-bit checksum word with protocol, which remains unchanged.
	__u16 old_word = ((__u16)ttl << 8) | protocol;
	__u16 new_word = ((__u16)new_ttl << 8) | protocol;

	if (bpf_skb_store_bytes(skb, IP_TTL_OFF, &new_ttl, 1, BPF_F_RECOMPUTE_CSUM) < 0) {
		return -1;
	}

	if (bpf_l3_csum_replace(skb,
	                        IP_CHECK_OFF,
	                        __builtin_bswap16(old_word),
	                        __builtin_bswap16(new_word),
	                        2) < 0) {
		return -1;
	}

	return 0;
}

__attribute__((always_inline))
static inline int rewrite_ipv4_addr(struct __sk_buff *skb, __u32 addr_off,
                                     __be32 old_addr, __be32 new_addr, __u8 protocol) {
	__u32 l4_off = (protocol == IPPROTO_TCP) ? TCP_CHECK_OFF4 : UDP_CHECK_OFF4;
	__u64 l4_flags = BPF_F_PSEUDO_HDR | sizeof(__be32);
	if (protocol == IPPROTO_UDP) {
		l4_flags |= BPF_F_MARK_MANGLED_0;
	}
	if (bpf_l4_csum_replace(skb, l4_off, old_addr, new_addr, l4_flags) < 0) {
		return -1;
	}
	if (bpf_l3_csum_replace(skb, IP_CHECK_OFF, old_addr, new_addr, sizeof(__be32)) < 0) {
		return -1;
	}
	if (bpf_skb_store_bytes(skb, addr_off, &new_addr, sizeof(new_addr), BPF_F_RECOMPUTE_CSUM) < 0) {
		return -1;
	}
	return 0;
}

__attribute__((always_inline))
static inline int rewrite_ipv6_addr(struct __sk_buff *skb, __u32 addr_off,
                                     const struct in6_addr *old_addr,
                                     const __u32 new_words[4], __u8 protocol) {
	__u32 l4_off = (protocol == IPPROTO_TCP) ? TCP_CHECK_OFF6 : UDP_CHECK_OFF6;
	__u64 l4_flags = BPF_F_PSEUDO_HDR | sizeof(__u32);
	if (protocol == IPPROTO_UDP) {
		l4_flags |= BPF_F_MARK_MANGLED_0;
	}
#pragma unroll
	for (int i = 0; i < 4; i++) {
		__u32 ow = old_addr->s6_addr32[i];
		__u32 nw = new_words[i];
		if (ow != nw) {
			if (bpf_l4_csum_replace(skb, l4_off, ow, nw, l4_flags) < 0) {
				return -1;
			}
		}
	}
	if (bpf_skb_store_bytes(skb, addr_off, new_words, sizeof(struct in6_addr), BPF_F_RECOMPUTE_CSUM) < 0) {
		return -1;
	}
	return 0;
}

// Validate segment lengths when an aggregate exceeds the fixed output MTU.
__attribute__((always_inline))
static inline int check_mtu(struct __sk_buff *skb, __u32 ifindex, __u32 egress_mtu) {
	if (egress_mtu != 0 && skb->len - ETH_HLEN <= egress_mtu) {
		return BPF_MTU_CHK_RET_SUCCESS;
	}

	__u32 mtu = 0;
	int ret = bpf_check_mtu(skb, ifindex, &mtu, 0, BPF_MTU_CHK_SEGS);
	if (ret != BPF_MTU_CHK_RET_SUCCESS || egress_mtu == 0 || egress_mtu >= mtu) {
		return ret;
	}
	// The helper checks device MTU. Enforce a smaller route MTU on each GRO segment too.
	if (skb->gso_size == 0) {
		return BPF_MTU_CHK_RET_FRAG_NEEDED;
	}
	__u32 ip_len = sizeof(struct ipv6hdr);
	__u32 protocol_offset = ETH_HLEN + 6;
	if (skb->protocol == __builtin_bswap16(ETH_P_IP)) {
		ip_len = sizeof(struct iphdr);
		protocol_offset = ETH_HLEN + 9;
	}
	__u8 protocol;
	if (bpf_skb_load_bytes(skb, protocol_offset, &protocol, sizeof(protocol)) < 0) {
		return BPF_MTU_CHK_RET_FRAG_NEEDED;
	}
	__u32 transport_len = sizeof(struct udphdr);
	if (protocol == IPPROTO_TCP) {
		__u8 data_offset;
		if (bpf_skb_load_bytes(skb, ETH_HLEN + ip_len + 12, &data_offset, sizeof(data_offset)) < 0) {
			return BPF_MTU_CHK_RET_FRAG_NEEDED;
		}
		transport_len = (data_offset >> 4) * 4;
	}
	if (ip_len + transport_len + skb->gso_size > egress_mtu) {
		return BPF_MTU_CHK_RET_SEGS_TOOBIG;
	}
	return BPF_MTU_CHK_RET_SUCCESS;
}

// Resolve cache misses through the FIB; the kernel supplies Ethernet addresses on redirect.
__attribute__((always_inline))
static inline int redirect_via(struct __sk_buff *skb,
                               struct iphdr *ip,
                               const struct flow_key4 *key,
                               enum forwarding_target target,
                               __u32 egress_mtu,
                               __u32 miss_stat) {
	__u32 remote_pod = key->daddr;
	if (target == FORWARD_TO_LOCAL_POD) {
		remote_pod = key->saddr;
	}
	if (target != FORWARD_SERVICE_REPLY && !is_remote_pod_ip(remote_pod)) {
		increment_stat(STAT_PASS);
		return TC_ACT_OK;
	}

	__u8 ttl = ip->ttl;
	struct flow_value4 route = {};
	int fib_ret = lookup_route4(skb, key, 0, &route);
	switch (fib_ret) {
	case BPF_FIB_LKUP_RET_SUCCESS:
		break;
	case BPF_FIB_LKUP_RET_FRAG_NEEDED:
		increment_stat(STAT_TOO_BIG);
		return TC_ACT_OK;
	default:
		increment_stat(miss_stat);
		return TC_ACT_OK;
	}

	if (egress_mtu == 0 || route.mtu < egress_mtu) {
		egress_mtu = route.mtu;
	}
	if (check_mtu(skb, route.ifindex, egress_mtu) != BPF_MTU_CHK_RET_SUCCESS) {
		increment_stat(STAT_TOO_BIG);
		return TC_ACT_OK;
	}

	if (ttl <= 1) {
		increment_stat(STAT_TTL_EXPIRED);
		return TC_ACT_OK;
	}
	if (dec_ttl_fields(skb, ttl, key->protocol) < 0) {
		increment_stat(miss_stat);
		return TC_ACT_SHOT;
	}

	struct bpf_redir_neigh neighbor = {};
	neighbor.nh_family = AF_INET;
	neighbor.ipv4_nh = route.next_hop;
	int ret = bpf_redirect_neigh(route.ifindex, &neighbor, sizeof(neighbor), 0);
	if (ret != TC_ACT_REDIRECT) {
		increment_stat(miss_stat);
	}
	return ret;
}

// Steer packets into OVS through antrea-gw0 with the routing Ethernet header.
__attribute__((always_inline))
static inline int redirect_to_gateway(struct __sk_buff *skb, const struct node_config *config,
                                      __be16 protocol, __u32 ok_stat) {
	struct ethhdr eth = {};
	__builtin_memcpy(eth.h_source, config->gateway_mac, ETH_ALEN);
	const __u8 virtual_mac[ETH_ALEN] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
	__builtin_memcpy(eth.h_dest, virtual_mac, ETH_ALEN);
	eth.h_proto = protocol;
	if (bpf_skb_store_bytes(skb, 0, &eth, sizeof(eth), BPF_F_RECOMPUTE_CSUM) < 0) {
		increment_stat(STAT_RETURN_MISS);
		return TC_ACT_SHOT;
	}
	int ret = bpf_redirect(config->gateway_ifindex, 0);
	if (ret == TC_ACT_REDIRECT) {
		increment_stat(ok_stat);
	} else {
		increment_stat(STAT_RETURN_MISS);
	}
	return ret;
}

__attribute__((always_inline))
static inline int service_request4(struct __sk_buff *skb, struct iphdr *ip,
                                    const struct flow_key4 *key,
                                    const struct node_config *config) {
	if (check_mtu(skb, config->gateway_ifindex, config->gateway_mtu) != BPF_MTU_CHK_RET_SUCCESS) {
		increment_stat(STAT_TOO_BIG);
		return TC_ACT_OK;
	}
	__u8 ttl = ip->ttl;
	if (ttl <= 1) {
		increment_stat(STAT_TTL_EXPIRED);
		return TC_ACT_OK;
	}
	struct flow_key4 reply = {
		.saddr = key->daddr,
		.daddr = key->saddr,
		.sport = key->dport,
		.dport = key->sport,
		.protocol = key->protocol,
		.tos = key->tos,
	};
	struct flow_value4 route = {};
	if (lookup_route4(skb, &reply, skb->ifindex, &route) != BPF_FIB_LKUP_RET_SUCCESS) {
		increment_stat(STAT_RETURN_MISS);
		return TC_ACT_OK;
	}
	if (dec_ttl_fields(skb, ttl, key->protocol) < 0) {
		increment_stat(STAT_RETURN_MISS);
		return TC_ACT_SHOT;
	}
	return redirect_to_gateway(skb, config, __builtin_bswap16(ETH_P_IP), STAT_SERVICE_REQUEST);
}

// Forward remote-backend OVS virtual-IP SNAT packets directly using the local gateway IP,
// avoiding host masquerade on this Node and enabling Pod-CIDR acceleration on the backend Node.
__attribute__((always_inline))
static inline int forward_vsvc4(struct __sk_buff *skb, struct iphdr *ip,
                                 const struct flow_key4 *key,
                                 const struct node_config *config) {
	if (!is_remote_pod_ip(key->daddr)) {
		increment_stat(STAT_PASS);
		return TC_ACT_OK;
	}
	__u8 ttl = ip->ttl;
	if (ttl <= 1) {
		increment_stat(STAT_TTL_EXPIRED);
		return TC_ACT_OK;
	}
	struct flow_key4 out_key = {
		.saddr = config->ipv4.gateway_ip,
		.daddr = key->daddr,
		.sport = key->sport,
		.dport = key->dport,
		.protocol = key->protocol,
		.tos = key->tos,
	};
	struct flow_value4 route = {};
	int fib_ret = lookup_route4(skb, &out_key, 0, &route);
	switch (fib_ret) {
	case BPF_FIB_LKUP_RET_SUCCESS:
		break;
	case BPF_FIB_LKUP_RET_FRAG_NEEDED:
		increment_stat(STAT_TOO_BIG);
		return TC_ACT_OK;
	default:
		increment_stat(STAT_FWD_MISS);
		return TC_ACT_OK;
	}
	if (check_mtu(skb, route.ifindex, route.mtu) != BPF_MTU_CHK_RET_SUCCESS) {
		increment_stat(STAT_TOO_BIG);
		return TC_ACT_OK;
	}

	__u64 now = bpf_ktime_get_coarse_ns();
	struct nat_key4 rev = {
		.saddr = key->daddr,
		.daddr = config->ipv4.gateway_ip,
		.sport = key->dport,
		.dport = key->sport,
		.protocol = key->protocol,
	};
	__u64 *exp = bpf_map_lookup_elem(&vsvc_nat4, &rev);
	if (exp) {
		if (now + VSVC_NAT_REFRESH_NS >= *exp) {
			*exp = now + VSVC_NAT_TTL_NS;
		}
	} else {
		__u64 new_exp = now + VSVC_NAT_TTL_NS;
		if (bpf_map_update_elem(&vsvc_nat4, &rev, &new_exp, BPF_ANY) < 0) {
			increment_stat(STAT_FWD_MISS);
			return TC_ACT_OK;
		}
	}

	if (rewrite_ipv4_addr(skb, IP_SADDR_OFF, key->saddr, config->ipv4.gateway_ip, key->protocol) < 0 ||
	    dec_ttl_fields(skb, ttl, key->protocol) < 0) {
		increment_stat(STAT_FWD_MISS);
		return TC_ACT_SHOT;
	}

	struct bpf_redir_neigh neighbor = {};
	neighbor.nh_family = AF_INET;
	neighbor.ipv4_nh = route.next_hop;
	int ret = bpf_redirect_neigh(route.ifindex, &neighbor, sizeof(neighbor), 0);
	if (ret == TC_ACT_REDIRECT) {
		increment_stat(STAT_FWD);
	} else {
		increment_stat(STAT_FWD_MISS);
	}
	return ret;
}

__attribute__((always_inline))
static inline int return_vsvc4(struct __sk_buff *skb, struct iphdr *ip,
                                const struct flow_key4 *key,
                                const struct node_config *config) {
	struct nat_key4 rev = {
		.saddr = key->saddr,
		.daddr = key->daddr,
		.sport = key->sport,
		.dport = key->dport,
		.protocol = key->protocol,
	};
	__u64 *exp = bpf_map_lookup_elem(&vsvc_nat4, &rev);
	if (exp == 0) {
		increment_stat(STAT_PASS);
		return TC_ACT_OK;
	}
	__u64 now = bpf_ktime_get_coarse_ns();
	if (now >= *exp) {
		increment_stat(STAT_PASS);
		return TC_ACT_OK;
	}
	if (now + VSVC_NAT_REFRESH_NS >= *exp) {
		*exp = now + VSVC_NAT_TTL_NS;
	}

	if (check_mtu(skb, config->gateway_ifindex, config->gateway_mtu) != BPF_MTU_CHK_RET_SUCCESS) {
		increment_stat(STAT_TOO_BIG);
		return TC_ACT_OK;
	}
	__u8 ttl = ip->ttl;
	if (ttl <= 1) {
		increment_stat(STAT_TTL_EXPIRED);
		return TC_ACT_OK;
	}
	if (rewrite_ipv4_addr(skb, IP_DADDR_OFF, key->daddr, config->ipv4.virtual_service_ip, key->protocol) < 0 ||
	    dec_ttl_fields(skb, ttl, key->protocol) < 0) {
		increment_stat(STAT_RETURN_MISS);
		return TC_ACT_SHOT;
	}
	return redirect_to_gateway(skb, config, __builtin_bswap16(ETH_P_IP), STAT_RETURN);
}

// Gateway ingress: forward local Pod traffic, virtual-IP SNAT traffic, and Service replies.
__attribute__((always_inline))
static inline int forward_ipv4(struct __sk_buff *skb, struct iphdr *ip) {
	struct node_config *config = load_config();
	if (config == 0) {
		increment_stat(STAT_PASS);
		return TC_ACT_OK;
	}
	struct flow_key4 key = {};
	if (flow_key4_of(skb, ip, &key) < 0) {
		increment_stat(STAT_PASS);
		return TC_ACT_OK;
	}

	// Check local Pod CIDR first with cheap bitwise arithmetic before Service hash lookups.
	if (is_local_pod_ip(config, key.saddr)) {
		int ret = redirect_via(skb, ip, &key, FORWARD_TO_REMOTE_NODE, 0, STAT_FWD_MISS);
		if (ret == TC_ACT_REDIRECT) {
			increment_stat(STAT_FWD);
		}
		return ret;
	}

	if (config->ipv4.virtual_service_ip != 0 &&
	    key.saddr == config->ipv4.virtual_service_ip &&
	    config->ipv4.gateway_ip != 0) {
		return forward_vsvc4(skb, ip, &key, config);
	}

	// Leave locally originated Service replies destined to the gateway IP on the host stack.
	if (config->ipv4.gateway_ip != 0 && key.daddr == config->ipv4.gateway_ip) {
		increment_stat(STAT_PASS);
		return TC_ACT_OK;
	}

	if (is_service4(key.saddr, key.sport, key.protocol)) {
		int ret = redirect_via(skb, ip, &key, FORWARD_SERVICE_REPLY, 0, STAT_FWD_MISS);
		if (ret == TC_ACT_REDIRECT) {
			increment_stat(STAT_SERVICE_REPLY);
		}
		return ret;
	}

	increment_stat(STAT_PASS);
	return TC_ACT_OK;
}

// Host ingress: steer Service requests, restore virtual-IP replies, and deliver remote Pod traffic.
__attribute__((always_inline))
static inline int return_ipv4(struct __sk_buff *skb, struct iphdr *ip) {
	struct node_config *config = load_config();
	if (config == 0) {
		increment_stat(STAT_PASS);
		return TC_ACT_OK;
	}
	struct flow_key4 key = {};
	if (flow_key4_of(skb, ip, &key) < 0) {
		increment_stat(STAT_PASS);
		return TC_ACT_OK;
	}

	// Fast path for local Pod destinations (Pod-to-Pod) avoids svc_front lookup.
	if (is_local_pod_ip(config, key.daddr)) {
		int ret = redirect_via(skb, ip, &key, FORWARD_TO_LOCAL_POD, config->gateway_mtu, STAT_RETURN_MISS);
		if (ret == TC_ACT_REDIRECT) {
			increment_stat(STAT_RETURN);
		}
		return ret;
	}

	if (config->ipv4.gateway_ip != 0 &&
	    key.daddr == config->ipv4.gateway_ip &&
	    config->ipv4.virtual_service_ip != 0) {
		return return_vsvc4(skb, ip, &key, config);
	}

	if (is_service4(key.daddr, key.dport, key.protocol)) {
		return service_request4(skb, ip, &key, config);
	}

	increment_stat(STAT_PASS);
	return TC_ACT_OK;
}

// Accept TCP/UDP without extension headers. ICMPv6, fragments and jumbograms stay with the stack.
__attribute__((always_inline))
static inline int parse_ipv6(struct __sk_buff *skb, struct ipv6hdr **ip_out) {
	// Direct access covers only the linear headers; GRO payload may be non-linear.
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end || eth->h_proto != __builtin_bswap16(ETH_P_IPV6)) {
		return -1;
	}

	struct ipv6hdr *ip = (void *)(eth + 1);

	// Zero payload length also covers BIG TCP aggregates using a Jumbo Payload option.
	if ((void *)(ip + 1) > data_end || ip->version != 6 || ip->payload_len == 0) {
		return -1;
	}
	if (ip->nexthdr != IPPROTO_TCP && ip->nexthdr != IPPROTO_UDP) {
		return -1;
	}

	*ip_out = ip;
	return 0;
}

// Match the local Pod CIDR, excluding the gateway as in the IPv4 path.
__attribute__((always_inline))
static inline int is_local_pod_ipv6(const struct node_config *config,
                                   const struct in6_addr *addr) {
	if (config->ipv6.prefixlen == 0 || config->ipv6.prefixlen > 128) {
		return 0;
	}

	if (ipv6_equal_words(addr, config->ipv6.gateway_ip)) {
		return 0;
	}

	// Unroll for kernels without bounded-loop support.
#pragma unroll
	for (int i = 0; i < 4; i++) {
		if (config->ipv6.prefixlen <= i * 32) {
			break;
		}

		__u32 bits = config->ipv6.prefixlen - i * 32;

		// Avoid a shift by 32 and match partial words in network byte order.
		__u32 mask;
		if (bits >= 32) {
			mask = (__u32)0xffffffff;
		} else {
			mask = __builtin_bswap32((__u32)0xffffffff << (32 - bits));
		}
		if ((addr->s6_addr32[i] & mask) != (config->ipv6.local_pod_net[i] & mask)) {
			return 0;
		}
	}

	return 1;
}

// Match remote IPv6 Pod CIDRs that use the accelerated direct-routing path.
__attribute__((always_inline))
static inline int is_remote_pod_ipv6(const struct in6_addr *addr) {
	struct pod_route_key6 key = {.prefixlen = 128};
	__builtin_memcpy(key.addr, addr, sizeof(key.addr));

	return bpf_map_lookup_elem(&pod_routes6, &key) != 0;
}

// IPv6 counterpart of redirect_via; Hop Limit changes require no header checksum update.
__attribute__((always_inline))
static inline int redirect_via6(struct __sk_buff *skb,
                                struct ipv6hdr *ip,
                                const struct flow_key6 *key,
                                enum forwarding_target target,
                                __u32 egress_mtu,
                                __u32 miss_stat) {
	const struct in6_addr *remote_pod = &key->daddr;
	if (target == FORWARD_TO_LOCAL_POD) {
		remote_pod = &key->saddr;
	}
	if (target != FORWARD_SERVICE_REPLY && !is_remote_pod_ipv6(remote_pod)) {
		increment_stat(STAT_PASS);
		return TC_ACT_OK;
	}

	__u8 hop_limit = ip->hop_limit;
	struct flow_value6 route = {};
	int fib_ret = lookup_route6(skb, key, 0, &route);
	switch (fib_ret) {
	case BPF_FIB_LKUP_RET_SUCCESS:
		break;
	case BPF_FIB_LKUP_RET_FRAG_NEEDED:
		increment_stat(STAT_TOO_BIG);
		return TC_ACT_OK;
	default:
		increment_stat(miss_stat);
		return TC_ACT_OK;
	}

	if (egress_mtu == 0 || route.mtu < egress_mtu) {
		egress_mtu = route.mtu;
	}
	if (check_mtu(skb, route.ifindex, egress_mtu) != BPF_MTU_CHK_RET_SUCCESS) {
		increment_stat(STAT_TOO_BIG);
		return TC_ACT_OK;
	}

	if (hop_limit <= 1) {
		increment_stat(STAT_TTL_EXPIRED);
		return TC_ACT_OK;
	}

	__u8 new_hl = hop_limit - 1;
	if (bpf_skb_store_bytes(skb, IPV6_HOP_LIMIT_OFF, &new_hl, 1, BPF_F_RECOMPUTE_CSUM) < 0) {
		increment_stat(miss_stat);
		return TC_ACT_SHOT;
	}

	struct bpf_redir_neigh neighbor = {};
	neighbor.nh_family = AF_INET6;
	__builtin_memcpy(neighbor.ipv6_nh, &route.next_hop, sizeof(neighbor.ipv6_nh));
	int ret = bpf_redirect_neigh(route.ifindex, &neighbor, sizeof(neighbor), 0);
	if (ret != TC_ACT_REDIRECT) {
		increment_stat(miss_stat);
	}
	return ret;
}

__attribute__((always_inline))
static inline int service_request6(struct __sk_buff *skb, struct ipv6hdr *ip,
                                    const struct flow_key6 *key,
                                    const struct node_config *config) {
	if (check_mtu(skb, config->gateway_ifindex, config->gateway_mtu) != BPF_MTU_CHK_RET_SUCCESS) {
		increment_stat(STAT_TOO_BIG);
		return TC_ACT_OK;
	}
	__u8 hop_limit = ip->hop_limit;
	if (hop_limit <= 1) {
		increment_stat(STAT_TTL_EXPIRED);
		return TC_ACT_OK;
	}
	struct flow_key6 reply = {
		.saddr = key->daddr,
		.daddr = key->saddr,
		.sport = key->dport,
		.dport = key->sport,
		.protocol = key->protocol,
		.tos = key->tos,
	};
	struct flow_value6 route = {};
	if (lookup_route6(skb, &reply, skb->ifindex, &route) != BPF_FIB_LKUP_RET_SUCCESS) {
		increment_stat(STAT_RETURN_MISS);
		return TC_ACT_OK;
	}
	__u8 new_hl = hop_limit - 1;
	if (bpf_skb_store_bytes(skb, IPV6_HOP_LIMIT_OFF, &new_hl, 1, BPF_F_RECOMPUTE_CSUM) < 0) {
		increment_stat(STAT_RETURN_MISS);
		return TC_ACT_SHOT;
	}
	return redirect_to_gateway(skb, config, __builtin_bswap16(ETH_P_IPV6), STAT_SERVICE_REQUEST);
}

__attribute__((always_inline))
static inline int forward_vsvc6(struct __sk_buff *skb, struct ipv6hdr *ip,
                                 const struct flow_key6 *key,
                                 const struct node_config *config) {
	if (!is_remote_pod_ipv6(&key->daddr)) {
		increment_stat(STAT_PASS);
		return TC_ACT_OK;
	}
	__u8 hop_limit = ip->hop_limit;
	if (hop_limit <= 1) {
		increment_stat(STAT_TTL_EXPIRED);
		return TC_ACT_OK;
	}
	struct flow_key6 out_key = {};
	__builtin_memcpy(&out_key.saddr, config->ipv6.gateway_ip, sizeof(out_key.saddr));
	out_key.daddr = key->daddr;
	out_key.sport = key->sport;
	out_key.dport = key->dport;
	out_key.protocol = key->protocol;
	out_key.tos = key->tos;

	struct flow_value6 route = {};
	int fib_ret = lookup_route6(skb, &out_key, 0, &route);
	switch (fib_ret) {
	case BPF_FIB_LKUP_RET_SUCCESS:
		break;
	case BPF_FIB_LKUP_RET_FRAG_NEEDED:
		increment_stat(STAT_TOO_BIG);
		return TC_ACT_OK;
	default:
		increment_stat(STAT_FWD_MISS);
		return TC_ACT_OK;
	}
	if (check_mtu(skb, route.ifindex, route.mtu) != BPF_MTU_CHK_RET_SUCCESS) {
		increment_stat(STAT_TOO_BIG);
		return TC_ACT_OK;
	}

	__u64 now = bpf_ktime_get_coarse_ns();
	struct nat_key6 rev = {};
	rev.saddr = key->daddr;
	__builtin_memcpy(&rev.daddr, config->ipv6.gateway_ip, sizeof(rev.daddr));
	rev.sport = key->dport;
	rev.dport = key->sport;
	rev.protocol = key->protocol;

	__u64 *exp = bpf_map_lookup_elem(&vsvc_nat6, &rev);
	if (exp) {
		if (now + VSVC_NAT_REFRESH_NS >= *exp) {
			*exp = now + VSVC_NAT_TTL_NS;
		}
	} else {
		__u64 new_exp = now + VSVC_NAT_TTL_NS;
		if (bpf_map_update_elem(&vsvc_nat6, &rev, &new_exp, BPF_ANY) < 0) {
			increment_stat(STAT_FWD_MISS);
			return TC_ACT_OK;
		}
	}

	__u8 new_hl = hop_limit - 1;
	if (rewrite_ipv6_addr(skb, IPV6_SADDR_OFF, &key->saddr, config->ipv6.gateway_ip, key->protocol) < 0 ||
	    bpf_skb_store_bytes(skb, IPV6_HOP_LIMIT_OFF, &new_hl, 1, BPF_F_RECOMPUTE_CSUM) < 0) {
		increment_stat(STAT_FWD_MISS);
		return TC_ACT_SHOT;
	}

	struct bpf_redir_neigh neighbor = {};
	neighbor.nh_family = AF_INET6;
	__builtin_memcpy(neighbor.ipv6_nh, &route.next_hop, sizeof(neighbor.ipv6_nh));
	int ret = bpf_redirect_neigh(route.ifindex, &neighbor, sizeof(neighbor), 0);
	if (ret == TC_ACT_REDIRECT) {
		increment_stat(STAT_FWD);
	} else {
		increment_stat(STAT_FWD_MISS);
	}
	return ret;
}

__attribute__((always_inline))
static inline int return_vsvc6(struct __sk_buff *skb, struct ipv6hdr *ip,
                                const struct flow_key6 *key,
                                const struct node_config *config) {
	struct nat_key6 rev = {
		.saddr = key->saddr,
		.daddr = key->daddr,
		.sport = key->sport,
		.dport = key->dport,
		.protocol = key->protocol,
	};
	__u64 *exp = bpf_map_lookup_elem(&vsvc_nat6, &rev);
	if (exp == 0) {
		increment_stat(STAT_PASS);
		return TC_ACT_OK;
	}
	__u64 now = bpf_ktime_get_coarse_ns();
	if (now >= *exp) {
		increment_stat(STAT_PASS);
		return TC_ACT_OK;
	}
	if (now + VSVC_NAT_REFRESH_NS >= *exp) {
		*exp = now + VSVC_NAT_TTL_NS;
	}

	if (check_mtu(skb, config->gateway_ifindex, config->gateway_mtu) != BPF_MTU_CHK_RET_SUCCESS) {
		increment_stat(STAT_TOO_BIG);
		return TC_ACT_OK;
	}
	__u8 hop_limit = ip->hop_limit;
	if (hop_limit <= 1) {
		increment_stat(STAT_TTL_EXPIRED);
		return TC_ACT_OK;
	}
	__u8 new_hl = hop_limit - 1;
	if (rewrite_ipv6_addr(skb, IPV6_DADDR_OFF, &key->daddr, config->ipv6.virtual_service_ip, key->protocol) < 0 ||
	    bpf_skb_store_bytes(skb, IPV6_HOP_LIMIT_OFF, &new_hl, 1, BPF_F_RECOMPUTE_CSUM) < 0) {
		increment_stat(STAT_RETURN_MISS);
		return TC_ACT_SHOT;
	}
	return redirect_to_gateway(skb, config, __builtin_bswap16(ETH_P_IPV6), STAT_RETURN);
}

// Gateway ingress: forward local Pod traffic, virtual-IP SNAT traffic, and Service replies.
__attribute__((always_inline))
static inline int forward_ipv6(struct __sk_buff *skb, struct ipv6hdr *ip) {
	struct node_config *config = load_config();
	if (config == 0) {
		increment_stat(STAT_PASS);
		return TC_ACT_OK;
	}
	struct flow_key6 key = {};
	if (flow_key6_of(skb, ip, &key) < 0) {
		increment_stat(STAT_PASS);
		return TC_ACT_OK;
	}

	if (is_local_pod_ipv6(config, &key.saddr)) {
		int ret = redirect_via6(skb, ip, &key, FORWARD_TO_REMOTE_NODE, 0, STAT_FWD_MISS);
		if (ret == TC_ACT_REDIRECT) {
			increment_stat(STAT_FWD);
		}
		return ret;
	}

	if (ipv6_nonzero_words(config->ipv6.virtual_service_ip) &&
	    ipv6_equal_words(&key.saddr, config->ipv6.virtual_service_ip) &&
	    ipv6_nonzero_words(config->ipv6.gateway_ip)) {
		return forward_vsvc6(skb, ip, &key, config);
	}

	if (ipv6_nonzero_words(config->ipv6.gateway_ip) &&
	    ipv6_equal_words(&key.daddr, config->ipv6.gateway_ip)) {
		increment_stat(STAT_PASS);
		return TC_ACT_OK;
	}

	if (is_service6(&key.saddr, key.sport, key.protocol)) {
		int ret = redirect_via6(skb, ip, &key, FORWARD_SERVICE_REPLY, 0, STAT_FWD_MISS);
		if (ret == TC_ACT_REDIRECT) {
			increment_stat(STAT_SERVICE_REPLY);
		}
		return ret;
	}

	increment_stat(STAT_PASS);
	return TC_ACT_OK;
}

// Host ingress: steer Service requests, restore virtual-IP replies, and deliver remote Pod traffic.
__attribute__((always_inline))
static inline int return_ipv6(struct __sk_buff *skb, struct ipv6hdr *ip) {
	struct node_config *config = load_config();
	if (config == 0) {
		increment_stat(STAT_PASS);
		return TC_ACT_OK;
	}
	struct flow_key6 key = {};
	if (flow_key6_of(skb, ip, &key) < 0) {
		increment_stat(STAT_PASS);
		return TC_ACT_OK;
	}

	if (is_local_pod_ipv6(config, &key.daddr)) {
		int ret = redirect_via6(skb, ip, &key, FORWARD_TO_LOCAL_POD, config->gateway_mtu, STAT_RETURN_MISS);
		if (ret == TC_ACT_REDIRECT) {
			increment_stat(STAT_RETURN);
		}
		return ret;
	}

	if (ipv6_nonzero_words(config->ipv6.gateway_ip) &&
	    ipv6_equal_words(&key.daddr, config->ipv6.gateway_ip) &&
	    ipv6_nonzero_words(config->ipv6.virtual_service_ip)) {
		return return_vsvc6(skb, ip, &key, config);
	}

	if (is_service6(&key.daddr, key.dport, key.protocol)) {
		return service_request6(skb, ip, &key, config);
	}

	increment_stat(STAT_PASS);
	return TC_ACT_OK;
}

// TC entry points retained in the ELF object for the Go client.
__attribute__((section("tc"), used))
int hostdp_fwd(struct __sk_buff *skb) {
	struct iphdr *ip4;
	if (parse_ipv4(skb, &ip4) == 0) {
		return forward_ipv4(skb, ip4);
	}

	struct ipv6hdr *ip6;
	if (parse_ipv6(skb, &ip6) == 0) {
		return forward_ipv6(skb, ip6);
	}

	increment_stat(STAT_PASS);
	return TC_ACT_OK;
}

__attribute__((section("tc"), used))
int hostdp_return(struct __sk_buff *skb) {
	struct iphdr *ip4;
	if (parse_ipv4(skb, &ip4) == 0) {
		return return_ipv4(skb, ip4);
	}

	struct ipv6hdr *ip6;
	if (parse_ipv6(skb, &ip6) == 0) {
		return return_ipv6(skb, ip6);
	}

	increment_stat(STAT_PASS);
	return TC_ACT_OK;
}

// Required by the GPL-only bpf_fib_lookup helper.
__attribute__((section("license"), used))
char LICENSE[] = "GPL";
