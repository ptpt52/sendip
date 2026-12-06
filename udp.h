/* udp.h
 */
#ifndef _SENDIP_UDP_H
#define _SENDIP_UDP_H

/* UDP HEADER
 */
typedef struct SENDIP_PACKED {
	u_int16_t     source;
	u_int16_t     dest;
	u_int16_t     len;
	u_int16_t     check;
} udp_header;

/* Defines for which parts have been modified
 */
#define UDP_MOD_SOURCE  1
#define UDP_MOD_DEST    1<<1
#define UDP_MOD_LEN     1<<2
#define UDP_MOD_CHECK   1<<3

/* Options
 */
sendip_option udp_opts[] = {
	{"s",1,"UDP source port","0"},
	{"d",1,"UDP destination port","0"},
	{"l",1,"UDP datagram length in bytes","Header and payload length, or 0 for a UDP jumbogram"},
	{"c",1,"UDP checksum","Calculated from the datagram and IP pseudo-header"}
};

#endif  /* _SENDIP_UDP_H */
