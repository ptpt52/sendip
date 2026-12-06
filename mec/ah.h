/* ah.h
 */
#ifndef _SENDIP_AH_H
#define _SENDIP_AH_H

/* AH header is defined in ipv6ext.h
 */
typedef struct ip_auth_hdr ah_header;

#define AH_MAX_HEADER_LEN ((UINT8_MAX+2U)*4U)

/* Defines for which parts have been modified
 */
#define AH_MOD_SPI	(1)
#define AH_MOD_SEQUENCE	(1<<1)
#define AH_MOD_AUTHDATA	(1<<2)
#define AH_MOD_NEXTHDR	(1<<3)
#define AH_MOD_KEY	(1<<4)

/* We include provisions for a stored key for future use, when we allow
 * "real" AH implementations.
 */
typedef struct ip_ah_private {         /* keep track of things privately */
	u_int32_t type;		/* type = IPPROTO_AH */
	u_int32_t keylen;       /* length of "key" (not transmitted data) */
	struct crypto_module *crypto;
	u_int32_t key[0];       /* key itself */
} ah_private;

/* The key is passed on to the authentication module, if any. */


#ifdef _AH_MAIN
/* Options
 */
sendip_option ah_opts[] = {
	{"s",1,"AH Security Parameters Index","1"},
	{"q",1,"AH Sequence Number","1"},
	{"d",1,"AH authentication data in the byte argument format","Empty before padding"},
	{"n",1,"AH Next Header by protocol name or number","Protocol of the following header"},
	{"k",1,"Key bytes passed to the AH authentication module","none"},
	{"m",1,"AH Authentication Module","none"},
};
#endif


#endif  /* _SENDIP_AH_H */
