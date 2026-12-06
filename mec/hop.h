/* hop.h
 *
 * Hop-by-hop and destination options header
 *
 * see hop.c for more information
 */
#ifndef _SENDIP_HOP_H
#define _SENDIP_HOP_H

/* hop header
 */

typedef struct ipv6_opt_hdr hop_header;	/* defined in ipv6ext.h */

/* Generic ipv6 hop-by-hop option structure */
struct ipv6_hopopt {
	u_int8_t	hopt_type;	/* top three bits are "special" */
	u_int8_t	hopt_len;	/* length-2 */
	u_int8_t	hopt_data[0];
};

/* Header allocation unit ... */
#define HDR_ALLOC	8


/* Hop option types. I don't know offhand a "standard" place for these. */
#define IPV6_TLV_PAD0           0	/* Actually, pads with 1 byte */
#define IPV6_TLV_PADN           1	/* Pad with N bytes (len=N-2) */
#define IPV6_TLV_ROUTERALERT    5	/* Router alert (len=2) */
#define IPV6_TLV_JUMBO          194	/* Jumbo (len=4, data is jumbo len) */
/* 194 is 110 00010 - option 2 with flags:
 * 	discard if don't understand
 * 	send ICMP parameter problem if not multicast
 * 	cannot change enroute
 */
#define IPV6_TLV_HAO            201     /* home address option (for destination
					 *  options header) */
/* 201 is 110 01001 - option 9 with flags:
 * 	discard if don't understand
 * 	send ICMP parameter problem if not multicast
 * 	cannot change enroute
 */


/* Defined router alerts
 */
#define IPV6_RA_MLD		0	/* multicast listener discovery */
#define IPV6_RA_RSVP		1	/* RSVP */
#define IPV6_RA_AN		2	/* active networks */


/* Defines for which parts have been modified
 */
/* Hop-by-hop options we have defined. The flags don't serve
 * much purpose here, but we'll include them for the sake
 * of reference.
 */
#define HOP_MOD_NEXTHDR (1<<3)
#define HOP_MOD_PAD0  	(1<<4)
#define HOP_MOD_PADN  	(1<<5)
#define HOP_MOD_RA    	(1<<6)
#define HOP_MOD_JUMBO 	(1<<7)
#define HOP_MOD_HAO   	(1<<8)
#define HOP_MOD_TLV   	(1<<9)

/* Options
 */
sendip_option hop_opts[] = {
	{"n",1,"Next Header by protocol name or number","Protocol of the following header"},
	{"0",0,"Add a one-byte Pad1 option",NULL},
	{"p",1,"Add a PadN option of 2 to 257 bytes, including type and length",NULL},
	{"r",1,"Add a Router Alert option with a 16-bit value",NULL},
	{	"j",1,"Add a Jumbo Payload option giving the IPv6 payload size in bytes. "
		"Use the Hop-by-Hop header immediately after IPv6 and include its length "
		"in the payload size.",NULL
	},
	{"h",1,"Add a Home Address option with a literal IPv6 address",NULL},
	{	"t",1,"Add a custom option using type.length.value. Type and length are "
		"integers from 0 to 255. The decoded value is padded with zeros or "
		"truncated to length.",NULL
	},
};

#endif  /* _SENDIP_HOP_H */
