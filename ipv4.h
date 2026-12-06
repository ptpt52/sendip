/* ip.h
 */
#ifndef _SENDIP_IP_H
#define _SENDIP_IP_H

/* IP HEADER
 * Taken from glibc 2.2, and modified
 */
typedef struct SENDIP_PACKED {
#if __BYTE_ORDER == __LITTLE_ENDIAN
	unsigned int header_len:4;
	unsigned int version:4;
#elif __BYTE_ORDER == __BIG_ENDIAN
	unsigned int version:4;
	unsigned int header_len:4;
#else
#  error "Please fix <bits/endian.h>"
#endif
	u_int8_t tos;
	u_int16_t tot_len;
	u_int16_t id;
	/* Fragment flags and offset are serialized in network byte order. */
#if __BYTE_ORDER == __LITTLE_ENDIAN
	u_int16_t frag_off1:5;
	u_int16_t mf:1;
	u_int16_t df:1;
	u_int16_t res:1;
	u_int16_t frag_off2:8;
#define IP_SET_FRAGOFF(ip,v) {(ip)->frag_off1=((v)&0x1F00)>>8;(ip)->frag_off2=(v)&0x00FF;}
#elif __BYTE_ORDER == __BIG_ENDIAN
	u_int16_t res:1;
	u_int16_t df:1;
	u_int16_t mf:1;
	u_int16_t frag_off:13;
#define IP_SET_FRAGOFF(ip,v) (ip)->frag_off=(v)
#else
#  error "Please fix <bits/endian.h>"
#endif
	u_int8_t ttl;
	u_int8_t protocol;
	u_int16_t check;
	u_int32_t saddr;
	u_int32_t daddr;
} ip_header;

/* Defines for which parts have been modified
 */
#define IP_MOD_HEADERLEN  (1)
#define IP_MOD_VERSION    (1<<1)
#define IP_MOD_TOS        (1<<2)
#define IP_MOD_TOTLEN     (1<<3)
#define IP_MOD_ID         (1<<4)
#define IP_MOD_RES        (1<<5)
#define IP_MOD_DF         (1<<6)
#define IP_MOD_MF         (1<<7)
#define IP_MOD_FRAGOFF    (1<<8)
#define IP_MOD_TTL        (1<<9)
#define IP_MOD_PROTOCOL   (1<<10)
#define IP_MOD_CHECK      (1<<11)
#define IP_MOD_SADDR      (1<<12)
#define IP_MOD_DADDR      (1<<13)
#define IP_MOD_ROUTE_DADDR      (1<<14)

/* Options
 */
sendip_option ip_opts[] = {
	{"s",1,"IPv4 source address","127.0.0.1"},
	{"d",1,"IPv4 destination address",
	 "Positional host or 127.0.0.1 for the outer header, 0.0.0.0 for inner headers"},
	{"h",1,"IPv4 header length in 32-bit words","Length of the padded header in words"},
	{"v",1,"IPv4 version field","4"},
	{"y",1,"IPv4 type of service","0"},
	{"l",1,"IPv4 total length in bytes","Header and payload length"},
	{"i",1,"IPv4 identification","Random"},
	{"fr",1,"IPv4 reserved flag (0 or 1)","0"},
	{"fd",1,"IPv4 don't fragment flag (0 or 1)","0"},
	{"fm",1,"IPv4 more fragments flag (0 or 1)","0"},
	{"f",1,"IPv4 fragment offset in 8-byte units","0"},
	{"t",1,"IPv4 time to live","255"},
	{"p",1,"IPv4 protocol number","Protocol of the following header"},
	{"c",1,"IPv4 header checksum","Calculated from the header"},

	{"onum",1,"IP option as string of hex bytes (length is always correct)","(no options)"},
	{"oeol",0,"IP option: end of list",NULL},
	{"onop",0,"IP option: no-op",NULL},
	{"orr",1,"IP option: record route. Format: pointer:addr1:addr2:...",NULL},
	{"ots",1,"IP option: timestamp. Format: pointer:overflow:flag:(ip1:)ts1:(ip2:)ts2:...",NULL},
	{"olsr",1,"IP option: loose source route. Format: pointer:addr1:addr2:...",NULL},
	{"osid",1,"IP option: stream identifier",NULL},
	{"ossr",1,"IP option: strict source route. Format: pointer:addr1:addr2:...",NULL}
};

#endif  /* _SENDIP_IP_H */
