#ifndef __VADDR_FAST_PROTO_H__
#define __VADDR_FAST_PROTO_H__

#include <stdint.h>

#define VFP_MAGIC 0x56465031u /* VFP1 */
#define VFP_VERSION 1u
#define VFP_PAYLOAD 1024u
#define VFP_HDR 64u
#define VFP_PKT_SIZE (VFP_HDR + VFP_PAYLOAD)

enum vfp_type {
    VFP_DATA = 1,
    VFP_NACK = 2,
    VFP_FIN = 3,
    VFP_FINACK = 4
};

struct vfp_range {
    uint32_t start;
    uint32_t end;
} __attribute__((packed));

#define VFP_MAX_RANGES 2u

struct vfp_hdr {
    uint32_t magic;
    uint8_t version;
    uint8_t type;
    uint16_t flags;
    uint32_t session_id;
    uint32_t seq;
    uint32_t total_pkts;
    uint32_t total_bytes;
    uint64_t vaddr_base;
    uint64_t vaddr;
    uint16_t range_nr;
    uint16_t reserved16;
    struct vfp_range ranges[VFP_MAX_RANGES];
    uint32_t reserved32;
} __attribute__((packed));

_Static_assert(sizeof(struct vfp_hdr) == VFP_HDR, "vfp header must be 64B");

#endif
