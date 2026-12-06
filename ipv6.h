/* ipv6.h
 */
#ifndef _SENDIP_IPV6_H
#define _SENDIP_IPV6_H

/* Header taken from glibc 2.2
 */
typedef struct SENDIP_PACKED {
	union  {
		struct SENDIP_PACKED ip6_hdrctl {
			uint32_t ip6_un1_flow;   /* 24 bits of flow-ID */
			uint16_t ip6_un1_plen;   /* payload length */
			uint8_t  ip6_un1_nxt;    /* next header */
			uint8_t  ip6_un1_hlim;   /* hop limit */
		} ip6_un1;
		struct ip6_hdr_vfc {
#if __BYTE_ORDER == __LITTLE_ENDIAN
			uint8_t priority:4;
			uint8_t version:4;
#elif __BYTE_ORDER == __BIG_ENDIAN
			uint8_t version:4;
			uint8_t priority:4;
#else
#  error "Please fix <bits/endian.h>"
#endif
		} ip6_un2_vfc;
	} ip6_ctlun;
	struct in6_addr ip6_src;      /* source address */
	struct in6_addr ip6_dst;      /* destination address */
} ipv6_header;

#define ip6_vfc   ip6_ctlun.ip6_un2_vfc
#define ip6_flow  ip6_ctlun.ip6_un1.ip6_un1_flow
#define ip6_plen  ip6_ctlun.ip6_un1.ip6_un1_plen
#define ip6_nxt   ip6_ctlun.ip6_un1.ip6_un1_nxt
#define ip6_hlim  ip6_ctlun.ip6_un1.ip6_un1_hlim
#define ip6_hops  ip6_ctlun.ip6_un1.ip6_un1_hlim

/* Defines for which parts have been modified
 */
#define IPV6_MOD_FLOW     1
#define IPV6_MOD_VERSION  (1<<1)
#define IPV6_MOD_PRIORITY (1<<2)
#define IPV6_MOD_PLEN     (1<<3)
#define IPV6_MOD_HLIM     (1<<4)
#define IPV6_MOD_NXT      (1<<5)
#define IPV6_MOD_SRC      (1<<6)
#define IPV6_MOD_DST      (1<<7)

/* Options
 */
sendip_option ipv6_opts[] = {
	{"f",1,"IPv6 flow label","0"},
	{"t",1,"IPv6 traffic class","0"},	/* also in flow label*/
	{"v",1,"IPv6 version field","6"},
	{"p",1,"IPv6 priority","0"},
	{"l",1,"IPv6 payload length in bytes","Calculated payload length, or 0 for a jumbogram"},
	{"h",1,"IPv6 hop limit","32"},
	{"n",1,"IPv6 Next Header by protocol name or number","Protocol of the following header"},
	{"s",1,"IPv6 source address (literal)","::1"},
	{"d",1,"IPv6 destination address (literal)",
	 "Positional host or ::1 for the outer header, :: for inner headers"}
};

#endif  /* _SENDIP_IPV6_H */
