// SPDX-License-Identifier: GPL-2.0
/*
 * XDPGuard - filtre anti-DDoS XDP pour Proxmox VE (et tout Linux >= 5.10)
 *
 * S'attache sur la carte reseau physique (mode natif / driver) et filtre
 * les paquets AVANT la pile reseau du noyau : l'hote ET les VMs/CT derriere
 * les bridges vmbrX sont proteges.
 *
 * Fonctions :
 *   - whitelist / blacklist CIDR (IPv4 + IPv6, LPM trie)
 *   - limite de paquets/s par IP source (IPv4) ou par /64 (IPv6)
 *   - limite SYN/s, UDP/s, ICMP/s, reflexion UDP (DNS, NTP, memcached...)
 *   - drapeaux TCP invalides (NULL, XMAS, SYN+FIN, SYN+RST, FIN+RST)
 *   - paquets malformes, fragments IP (optionnel)
 *   - bannissement automatique temporaire des sources abusives
 *   - mode "monitor" : compte sans bloquer (test sans risque)
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#ifndef ETH_P_8021AD
#define ETH_P_8021AD 0x88A8
#endif

struct vlan_hdr {
	__be16 tci;
	__be16 proto;
};

/* ---- Configuration (index de la map "cfg") ---- */
enum {
	CFG_MODE = 0,      /* 0 = off, 1 = enforce, 2 = monitor */
	CFG_PPS,           /* paquets/s max par source */
	CFG_SYN,           /* SYN/s max par source */
	CFG_UDP,           /* UDP/s max par source */
	CFG_ICMP,          /* ICMP/s max par source */
	CFG_AMP,           /* paquets/s max depuis un port de reflexion UDP */
	CFG_BAN_SEC,       /* duree du ban auto (0 = pas de ban) */
	CFG_DROP_FRAG,     /* 1 = jeter les fragments IP */
	CFG_MAX
};

/* ---- Statistiques (index de la map "stats") ---- */
enum {
	ST_PASS = 0,
	ST_WHITELIST,
	ST_BLACKLIST,
	ST_BANNED,
	ST_RATE,
	ST_SYN,
	ST_UDP,
	ST_ICMP,
	ST_AMP,
	ST_TCPFLAGS,
	ST_FRAG,
	ST_MALFORMED,
	ST_PORT_BLOCK,
	ST_PORT_LIMIT,
	ST_MAX
};

/* ---- Regles par port de DESTINATION ---- */
enum {
	PORT_ALLOW = 1,    /* exempte des limites par source (pps, syn, udp) */
	PORT_BLOCK = 2,    /* tout jeter */
	PORT_LIMIT = 3,    /* limite pps par IP source vers ce port */
};

struct port_key {
	__u16 port;        /* ordre hote */
	__u8 proto;        /* 6 = TCP, 17 = UDP */
	__u8 pad;
};

struct port_val {
	__u8 action;
	__u8 pad[3];
	__u32 pps;
};

struct prl_key {
	__u64 src;         /* IPv4 (32 bits) ou prefixe /64 IPv6 */
	__u16 port;
	__u8 proto;
	__u8 fam;
	__u32 pad;
};

struct prl_val {
	__u64 window;
	__u32 cnt;
	__u32 pad;
};

struct lpm_v4 {
	__u32 prefixlen;
	__u32 addr;
};

struct lpm_v6 {
	__u32 prefixlen;
	__u8 addr[16];
};

struct rl_entry {
	__u64 window;
	__u32 pkts;
	__u32 syn;
	__u32 udp;
	__u32 icmp;
	__u32 amp;
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, CFG_MAX);
	__type(key, __u32);
	__type(value, __u64);
} cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, ST_MAX);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_v4);
	__type(value, __u8);
} whitelist_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_v6);
	__type(value, __u8);
} whitelist_v6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 262144);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_v4);
	__type(value, __u8);
} blacklist_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_v6);
	__type(value, __u8);
} blacklist_v6 SEC(".maps");

/* Compteurs par source (LRU : les sources les plus anciennes sont evincees) */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 524288);
	__type(key, __u32);
	__type(value, struct rl_entry);
} rl_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 262144);
	__type(key, __u64);
	__type(value, struct rl_entry);
} rl_v6 SEC(".maps");

/* Bans temporaires : valeur = expiration (ns, CLOCK_MONOTONIC) */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 131072);
	__type(key, __u32);
	__type(value, __u64);
} ban_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, __u64);
} ban_v6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 131072);
	__type(key, struct port_key);
	__type(value, struct port_val);
} ports SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 262144);
	__type(key, struct prl_key);
	__type(value, struct prl_val);
} port_rl SEC(".maps");

static __always_inline __u64 cfg_get(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&cfg, &idx);
	return v ? *v : 0;
}

static __always_inline void stat_inc(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&stats, &idx);
	if (v)
		*v += 1;
}

/* Compte la raison du drop ; en mode monitor on laisse passer */
static __always_inline int verdict_drop(__u64 mode, __u32 reason)
{
	stat_inc(reason);
	return mode == 2 ? XDP_PASS : XDP_DROP;
}

static __always_inline int verdict_pass(void)
{
	stat_inc(ST_PASS);
	return XDP_PASS;
}

/* Ports source typiques des attaques par reflexion/amplification UDP */
static __always_inline int is_amp_port(__u16 p)
{
	switch (p) {
	case 19:    /* chargen */
	case 53:    /* DNS */
	case 111:   /* portmap */
	case 123:   /* NTP */
	case 137:   /* NetBIOS */
	case 161:   /* SNMP */
	case 389:   /* CLDAP */
	case 520:   /* RIP */
	case 1900:  /* SSDP */
	case 3283:  /* Apple Remote Desktop */
	case 3702:  /* WS-Discovery */
	case 5683:  /* CoAP */
	case 10001: /* Ubiquiti */
	case 11211: /* memcached */
	case 37810: /* DVR */
		return 1;
	}
	return 0;
}

static __always_inline struct rl_entry *rl_get(void *map, void *key, __u64 now)
{
	__u64 win = now >> 30; /* fenetre ~1,07 s */
	struct rl_entry *e = bpf_map_lookup_elem(map, key);

	if (!e) {
		struct rl_entry n = {};
		n.window = win;
		bpf_map_update_elem(map, key, &n, BPF_ANY);
		e = bpf_map_lookup_elem(map, key);
		if (!e)
			return 0;
	}
	if (e->window != win) {
		e->window = win;
		e->pkts = 0;
		e->syn = 0;
		e->udp = 0;
		e->icmp = 0;
		e->amp = 0;
	}
	return e;
}

static __always_inline void ban(void *map, void *key, __u64 now, __u64 mode)
{
	__u64 sec = cfg_get(CFG_BAN_SEC);

	if (!sec || mode != 1)
		return;
	__u64 exp = now + sec * 1000000000ULL;
	bpf_map_update_elem(map, key, &exp, BPF_ANY);
}

/* Verifie une limite ; renvoie 1 si depassee (et bannit) */
static __always_inline int over(__u32 *cnt, __u32 limit_idx, void *banmap,
				void *key, __u64 now, __u64 mode)
{
	__u64 limit = cfg_get(limit_idx);

	__sync_fetch_and_add(cnt, 1);
	if (limit && *cnt > limit) {
		ban(banmap, key, now, mode);
		return 1;
	}
	return 0;
}

/*
 * Regle par port de destination.
 * Renvoie -1 pour continuer le traitement, sinon un verdict XDP.
 * *allow = 1 si le port est exempte des limites par source.
 */
static __always_inline int port_check(__u8 proto, __u16 dport, __u64 src,
				      __u8 fam, __u64 now, __u64 mode,
				      void *banmap, void *bankey, int *allow)
{
	struct port_key pk = { .port = dport, .proto = proto, .pad = 0 };
	struct port_val *pv = bpf_map_lookup_elem(&ports, &pk);

	if (!pv)
		return -1;
	if (pv->action == PORT_BLOCK)
		return verdict_drop(mode, ST_PORT_BLOCK);
	if (pv->action == PORT_ALLOW) {
		*allow = 1;
		return -1;
	}
	if (pv->action == PORT_LIMIT) {
		struct prl_key k = { .src = src, .port = dport, .proto = proto,
				     .fam = fam, .pad = 0 };
		__u64 win = now >> 30;
		struct prl_val *v = bpf_map_lookup_elem(&port_rl, &k);

		if (!v) {
			struct prl_val n = { .window = win, .cnt = 0, .pad = 0 };

			bpf_map_update_elem(&port_rl, &k, &n, BPF_ANY);
			v = bpf_map_lookup_elem(&port_rl, &k);
			if (!v)
				return -1;
		}
		if (v->window != win) {
			v->window = win;
			v->cnt = 0;
		}
		__sync_fetch_and_add(&v->cnt, 1);
		if (v->cnt > pv->pps) {
			ban(banmap, bankey, now, mode);
			return verdict_drop(mode, ST_PORT_LIMIT);
		}
	}
	return -1;
}

static __always_inline int check_tcp_flags(struct tcphdr *th)
{
	__u8 syn = th->syn, ack = th->ack, fin = th->fin, rst = th->rst;
	__u8 psh = th->psh, urg = th->urg;

	if (!(syn | ack | fin | rst | psh | urg))
		return 1;               /* NULL scan */
	if (syn && fin)
		return 1;
	if (syn && rst)
		return 1;
	if (fin && rst)
		return 1;
	if (fin && psh && urg && !ack)
		return 1;               /* XMAS */
	if (th->doff < 5)
		return 1;
	return 0;
}

static __always_inline int handle_l4(void *l4, void *data_end, __u8 proto,
				     struct rl_entry *e, void *banmap, void *key,
				     __u64 now, __u64 mode, int icmp_proto,
				     int allow)
{
	if (proto == IPPROTO_TCP) {
		struct tcphdr *th = l4;

		if ((void *)(th + 1) > data_end)
			return verdict_drop(mode, ST_MALFORMED);
		if (check_tcp_flags(th)) {
			ban(banmap, key, now, mode);
			return verdict_drop(mode, ST_TCPFLAGS);
		}
		if (!allow && th->syn && !th->ack) {
			if (over(&e->syn, CFG_SYN, banmap, key, now, mode))
				return verdict_drop(mode, ST_SYN);
		}
		return verdict_pass();
	}

	if (proto == IPPROTO_UDP) {
		struct udphdr *uh = l4;

		if ((void *)(uh + 1) > data_end)
			return verdict_drop(mode, ST_MALFORMED);
		if (uh->source == 0 || uh->dest == 0)
			return verdict_drop(mode, ST_MALFORMED);
		if (!allow && over(&e->udp, CFG_UDP, banmap, key, now, mode))
			return verdict_drop(mode, ST_UDP);
		if (is_amp_port(bpf_ntohs(uh->source))) {
			if (over(&e->amp, CFG_AMP, banmap, key, now, mode))
				return verdict_drop(mode, ST_AMP);
		}
		return verdict_pass();
	}

	if (proto == icmp_proto) {
		if (icmp_proto == IPPROTO_ICMPV6) {
			__u8 *type = l4;

			if ((void *)(type + 1) > data_end)
				return verdict_drop(mode, ST_MALFORMED);
			/* Ne jamais limiter NDP (133-137) : vital pour IPv6 */
			if (*type >= 133 && *type <= 137)
				return verdict_pass();
		}
		if (over(&e->icmp, CFG_ICMP, banmap, key, now, mode))
			return verdict_drop(mode, ST_ICMP);
		return verdict_pass();
	}

	return verdict_pass();
}

static __always_inline int handle_v4(void *l3, void *data_end, __u64 mode)
{
	struct iphdr *iph = l3;

	if ((void *)(iph + 1) > data_end)
		return verdict_drop(mode, ST_MALFORMED);
	if (iph->version != 4 || iph->ihl < 5)
		return verdict_drop(mode, ST_MALFORMED);

	__u32 ihl = iph->ihl * 4;
	void *l4 = l3 + ihl;

	if (l4 > data_end)
		return verdict_drop(mode, ST_MALFORMED);

	__u32 src = iph->saddr;
	struct lpm_v4 k = { .prefixlen = 32, .addr = src };

	if (bpf_map_lookup_elem(&whitelist_v4, &k)) {
		stat_inc(ST_WHITELIST);
		return XDP_PASS;
	}
	if (bpf_map_lookup_elem(&blacklist_v4, &k))
		return verdict_drop(mode, ST_BLACKLIST);

	__u64 now = bpf_ktime_get_ns();
	__u64 *exp = bpf_map_lookup_elem(&ban_v4, &src);

	if (exp) {
		if (*exp > now)
			return verdict_drop(mode, ST_BANNED);
		bpf_map_delete_elem(&ban_v4, &src);
	}

	/* Regles par port (paquet non fragmente ou premier fragment) */
	int allow = 0;
	__u8 l4proto = iph->protocol;

	if (!(iph->frag_off & bpf_htons(0x1FFF)) &&
	    (l4proto == IPPROTO_TCP || l4proto == IPPROTO_UDP)) {
		struct udphdr *ph = l4; /* ports a la meme place en TCP/UDP */

		if ((void *)(ph + 1) <= data_end) {
			int r = port_check(l4proto, bpf_ntohs(ph->dest), src, 4,
					   now, mode, &ban_v4, &src, &allow);
			if (r >= 0)
				return r;
		}
	}

	struct rl_entry *e = rl_get(&rl_v4, &src, now);

	if (!e)
		return verdict_pass();
	if (!allow && over(&e->pkts, CFG_PPS, &ban_v4, &src, now, mode))
		return verdict_drop(mode, ST_RATE);

	/* Fragments : MF ou offset != 0 */
	if (iph->frag_off & bpf_htons(0x3FFF)) {
		if (cfg_get(CFG_DROP_FRAG))
			return verdict_drop(mode, ST_FRAG);
		/* fragment non-initial : pas d'en-tete L4 */
		if (iph->frag_off & bpf_htons(0x1FFF)) {
			if (over(&e->udp, CFG_UDP, &ban_v4, &src, now, mode))
				return verdict_drop(mode, ST_FRAG);
			return verdict_pass();
		}
	}

	return handle_l4(l4, data_end, l4proto, e, &ban_v4, &src, now,
			 mode, IPPROTO_ICMP, allow);
}

static __always_inline int handle_v6(void *l3, void *data_end, __u64 mode)
{
	struct ipv6hdr *ip6 = l3;

	if ((void *)(ip6 + 1) > data_end)
		return verdict_drop(mode, ST_MALFORMED);
	if (ip6->version != 6)
		return verdict_drop(mode, ST_MALFORMED);

	struct lpm_v6 k = { .prefixlen = 128 };

	__builtin_memcpy(k.addr, &ip6->saddr, 16);
	if (bpf_map_lookup_elem(&whitelist_v6, &k)) {
		stat_inc(ST_WHITELIST);
		return XDP_PASS;
	}
	if (bpf_map_lookup_elem(&blacklist_v6, &k))
		return verdict_drop(mode, ST_BLACKLIST);

	/* Cle de limitation = prefixe /64 de la source */
	__u64 src64;

	__builtin_memcpy(&src64, &ip6->saddr, 8);

	__u64 now = bpf_ktime_get_ns();
	__u64 *exp = bpf_map_lookup_elem(&ban_v6, &src64);

	if (exp) {
		if (*exp > now)
			return verdict_drop(mode, ST_BANNED);
		bpf_map_delete_elem(&ban_v6, &src64);
	}

	__u8 nh = ip6->nexthdr;
	int allow = 0;

	if (nh == IPPROTO_TCP || nh == IPPROTO_UDP) {
		struct udphdr *ph = (void *)(ip6 + 1);

		if ((void *)(ph + 1) <= data_end) {
			int r = port_check(nh, bpf_ntohs(ph->dest), src64, 6,
					   now, mode, &ban_v6, &src64, &allow);
			if (r >= 0)
				return r;
		}
	}

	struct rl_entry *e = rl_get(&rl_v6, &src64, now);

	if (!e)
		return verdict_pass();
	if (!allow && over(&e->pkts, CFG_PPS, &ban_v6, &src64, now, mode))
		return verdict_drop(mode, ST_RATE);

	if (nh == 44) { /* en-tete de fragment IPv6 */
		if (cfg_get(CFG_DROP_FRAG))
			return verdict_drop(mode, ST_FRAG);
		return verdict_pass();
	}

	return handle_l4((void *)(ip6 + 1), data_end, nh, e, &ban_v6, &src64,
			 now, mode, IPPROTO_ICMPV6, allow);
}

SEC("xdp")
int xdpguard(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	__u64 mode = cfg_get(CFG_MODE);

	if (mode == 0)
		return XDP_PASS;
	if ((void *)(eth + 1) > data_end)
		return XDP_PASS;

	__u16 proto = eth->h_proto;
	void *l3 = (void *)(eth + 1);

	/* Jusqu'a 2 tags VLAN (802.1Q / QinQ) */
#pragma unroll
	for (int i = 0; i < 2; i++) {
		if (proto == bpf_htons(ETH_P_8021Q) ||
		    proto == bpf_htons(ETH_P_8021AD)) {
			struct vlan_hdr *vh = l3;

			if ((void *)(vh + 1) > data_end)
				return XDP_PASS;
			proto = vh->proto;
			l3 = (void *)(vh + 1);
		}
	}

	if (proto == bpf_htons(ETH_P_IP))
		return handle_v4(l3, data_end, mode);
	if (proto == bpf_htons(ETH_P_IPV6))
		return handle_v6(l3, data_end, mode);

	return XDP_PASS; /* ARP, LLDP, corosync L2, etc. */
}

char _license[] SEC("license") = "GPL";
