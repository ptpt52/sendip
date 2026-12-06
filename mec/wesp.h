/* wesp.h - wrapped ESP header
 */
#ifndef _SENDIP_WESP_H
#define _SENDIP_WESP_H

/*
 * wrapped esp header
 *
 * The WESP header is still an ietf draft
 * (draft-ietf-ipsecme-traffic-visibility-12 as I write this),
 * and has not yet been finalized or had any real Linux
 * implementations that I'm aware of. So we just put everything
 * in here.
 */
#define WESP_VERSION_MASK	0xc0
#define	WESP_ENCRYPTED		0x20
#define	WESP_PADDED		0x10
#define WESP_RESERVED_MASK	0x0f

typedef struct SENDIP_PACKED ip_wesp_phdr {
	u_int8_t nexthdr;
	u_int8_t hdrlen;	/* either 0 (encrypted ESP) or WESP+ESP len */
	u_int8_t trlrlen;	/* either 0 (encrypted ESP) or ICV len */
	/* flags: version (2 bits), encrypted, padded */
	/* I did have this as a union, for debugging purposes, but
	 * the Linux standard now seems to be going straight to
	 * the bitfields.
	 */
#if __BYTE_ORDER == __LITTLE_ENDIAN
	u_int8_t	reserved:4,
	            padded:1,
	            encrypted:1,
	            version:2;
#elif __BYTE_ORDER == __BIG_ENDIAN
	u_int8_t 	version:2,
	            encrypted:1,
	            padded:1,
	            reserved:4;
#else
#error "Unsupported byte order"
#endif
	u_int32_t padding[0];
} wesp_header;

#define WESP_MOD_VERSION	(1)
#define WESP_MOD_ENCRYPTED	(1<<1)
#define WESP_MOD_PADDED		(1<<2)
#define WESP_MOD_RESERVED	(1<<3)
#define WESP_MOD_HDRLEN		(1<<4)
#define WESP_MOD_TRLRLEN	(1<<5)
#define WESP_MOD_NEXTHDR	(1<<6)

/* Options
 */
sendip_option wesp_opts[] = {
	{"v",1,"WESP Version","0"},
	{"e",1,"WESP Encrypted Payload flag","0"},
	{"p",1,"WESP Padded flag (0 omits padding, 1 adds four bytes)","Based on enclosing IP alignment"},
	{"r",1,"WESP Reserved field","0"},
	{"h",1,"WESP header length in bytes","Offset to the ESP payload, or 0 when encrypted"},
	{"t",1,"WESP trailer length in bytes","ESP integrity check value length, or 0 when encrypted"},
	{"n",1,"WESP Next Header by protocol name or number","ESP trailer value when present and unencrypted, 0 otherwise"},
};

#endif  /* _SENDIP_WESP_H */
