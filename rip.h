/* rip.h
 */
#ifndef _SENDIP_RIP_H
#define _SENDIP_RIP_H

/* RIP PACKET STRUCTURES
 */
typedef struct SENDIP_PACKED {
	u_int8_t command;
	u_int8_t version;
	u_int16_t res;
} rip_header;

typedef struct SENDIP_PACKED {
	u_int16_t addressFamily;
	u_int16_t routeTagOrAuthenticationType;
	u_int32_t address;
	u_int32_t subnetMask;
	u_int32_t nextHop;
	u_int32_t metric;
} rip_options;

/* Defines for which parts have been modified
 */
#define RIP_MOD_COMMAND   1
#define RIP_MOD_VERSION   1<<1
#define RIP_MOD_ADDRFAM   1<<2
#define RIP_MOD_ROUTETAG  1<<3
#define RIP_IS_AUTH       1<<4

/* Options
 */
sendip_option rip_opts[] = {
	{"v",1,"RIP version","2"},
	{	"c",1,
		"RIP command (1 for request, 2 for response)","1"
	},
	{
		"e",1,"Add a RIP entry using family:tag:address:mask:next-hop:metric. "
		"Keep all separators and leave any field empty to use its default.",
		"2:0:0.0.0.0:255.255.255.0:0.0.0.0:16"
	},
	{"a",1,"Add a RIP v2 simple-password entry first (up to 16 bytes)",NULL},
	{"d",0,"Set the command to request and add a full-table request entry",NULL}
};

/* Helpful macros */
#define RIP_NUM_ENTRIES(d) (((d)->alloc_len-sizeof(rip_header))/sizeof(rip_options))
#define RIP_OPTION(d) ((rip_options *)((u_int32_t *)((d)->data)+((d)->alloc_len>>2)-(sizeof(rip_options)>>2)))
#endif  /* _SENDIP_RIP_H */
