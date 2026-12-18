#ifndef RR_DRV_PROTO_H
#define RR_DRV_PROTO_H

/* Shared usermode/kernel protocol for CoreDrv.sys.
 * Pure C-compatible fixed layout; no CRT or C++ STL dependencies. */
#include <stdint.h>

#define DRV_VERSION     33u
#define DRV_MAX_XFER    0x40000u    /* 256 KiB transfer payload */
#define DRV_MAX_BATCH   64u
#define DRV_CR3_FORCE_RESCAN 0x52455343u /* 'RESC' passed in DRV_PROC_REQ.cr3_src to rotate away from stale CR3 */
#define DRV_CR3_SET_PROBES   0x50524F42u /* 'PROB' passed in DRV_PROC_REQ.cr3_src to push live probes & validate CR3 */

typedef enum _DRV_OP {
    DRV_OP_PING           = 0x101u,
    DRV_OP_PROC_INFO      = 0x102u,
    DRV_OP_READ           = 0x103u,
    DRV_OP_READ_BATCH     = 0x104u,
    DRV_OP_WRITE          = 0x105u,
    DRV_OP_MODULE         = 0x106u,
    DRV_OP_MOUSE          = 0x107u,
    DRV_OP_QUERY_REGION   = 0x108u,
    DRV_OP_CLEAN_UNLOADED = 0x109u,
    DRV_OP_VM_OP          = 0x10Au,
    DRV_OP_HIJACK_CALL    = 0x10Bu,
    DRV_OP_UNLOAD         = 0x10Cu,
    DRV_OP_SCAN           = 0x10Du
} DRV_OP;

#pragma pack(push, 1)

typedef struct _DRV_PROC_REQ {
    uint32_t pid;
    uint32_t cr3_src;      /* IN: 0=normal, DRV_CR3_FORCE_RESCAN='RESC'; OUT: 1=0x28, 2=0x388, 3=scan */
    uint64_t image_base;
    uint64_t peb;
    uint64_t cr3;
    uint64_t probe_tm_va;  /* Optional UnityPlayer+TagManager VA for live CR3 scoring */
    uint64_t probe_ce_va;  /* Optional GameAssembly+ClientEntities_TI VA for live CR3 scoring */
} DRV_PROC_REQ;

typedef struct _DRV_RW_REQ {
    uint32_t pid;
    uint32_t size;
    uint64_t address;
} DRV_RW_REQ;

typedef struct _DRV_BATCH_ITEM {
    uint64_t address;
    uint32_t size;
    uint32_t data_offset;
} DRV_BATCH_ITEM;

typedef struct _DRV_BATCH_REQ {
    uint32_t pid;
    uint32_t count;
    uint64_t ok_mask;
    DRV_BATCH_ITEM items[DRV_MAX_BATCH];
} DRV_BATCH_REQ;

typedef struct _DRV_MODULE_REQ {
    uint32_t pid;
    uint32_t image_size;
    uint64_t base_address;
    uint16_t name[64];
} DRV_MODULE_REQ;

typedef struct _DRV_MOUSE_REQ {
    int32_t  dx;
    int32_t  dy;
    uint16_t button_flags;
    uint16_t reserved;
} DRV_MOUSE_REQ;

typedef struct _DRV_REGION_REQ {
    uint32_t pid;
    uint32_t state;
    uint64_t address;
    uint64_t base;
    uint64_t size;
    uint32_t protect;
    uint32_t type;
} DRV_REGION_REQ;

typedef struct _DRV_CLEAN_UNLOADED_REQ {
    uint64_t mm_unloaded_ptr;
    uint64_t mm_last_ptr;
    uint64_t start_addr;
    uint64_t end_addr;
    uint16_t name[64];
} DRV_CLEAN_UNLOADED_REQ;

typedef struct _DRV_VM_REQ {
    uint32_t pid;
    uint32_t op;      /* 0=alloc, 1=protect, 2=free */
    uint64_t address;
    uint64_t size;
    uint32_t protect;
    uint32_t old_protect;
    int32_t  status;
    uint32_t reserved;
} DRV_VM_REQ;

typedef struct _DRV_HIJACK_REQ {
    uint32_t pid;
    uint32_t tid;
    uint32_t op;       /* 0=hijack, 1=check+restore, 2=query cur_rip */
    uint32_t untouched;
    uint64_t user_ctx_orig;
    uint64_t user_ctx_new;
    uint64_t stub_rip;
    uint64_t remote_saved_rip;
    uint64_t out_orig_rip;
    uint64_t out_orig_rsp;
    int32_t  status;
    uint32_t reserved;
} DRV_HIJACK_REQ;

typedef struct _DRV_SCAN_REQ {
    uint32_t pid;
    uint32_t pat_len;
    uint64_t start;
    uint64_t length;
    uint64_t out_addr;
    uint8_t  pattern[256];
    char     mask[256];
} DRV_SCAN_REQ;

typedef struct _DRV_SHM {
    volatile int32_t magic;
    volatile int32_t seq;
    volatile int32_t seq_out;
    uint32_t version;
    uint32_t op;
    uint32_t in_len;
    uint32_t out_len;
    uint32_t handled;
    int32_t  status;
    uint32_t reserved;
    uint8_t  data[DRV_MAX_XFER];
} DRV_SHM;

#pragma pack(pop)

/* Per-boot randomized section name, magic, and header mask derived from
 * KUSER_SHARED_DATA.Cookie (+0x330), identical across usermode and kernelmode. */
static __inline uint64_t drv_boot_mix(int is_kernel, uint64_t salt) {
    const volatile uint32_t* cookie_ptr = (const volatile uint32_t*)(uintptr_t)(
        is_kernel ? 0xFFFFF78000000330ULL : 0x7FFE0330ULL);
    uint64_t x = ((uint64_t)(*cookie_ptr) * 0xD6E8FEB86659FD93ULL) ^ salt ^
                 ((uint64_t)DRV_VERSION * 0xA0761D6478BD642FULL);
    x = (x ^ (x >> 30)) * 0xFF51AFD7ED558CCDULL;
    x = (x ^ (x >> 27)) * 0xC4CEB9FE1A85EC53ULL;
    x ^= (x >> 31);
    return x;
}

static __inline uint32_t drv_session_magic(int is_kernel) {
    uint32_t m = (uint32_t)(drv_boot_mix(is_kernel, 0x4F1BBCDC8B29A31FULL) & 0xFFFFFFFFu);
    return m ? m : 0x7A91C35Du;
}

static __inline uint32_t drv_session_xor(int is_kernel) {
    return (uint32_t)(drv_boot_mix(is_kernel, 0x94D049BB133111E3ULL) & 0xFFFFFFFFu);
}

static __inline void drv_xor_payload(void* buf, uint32_t len, uint32_t xmask, uint32_t tweak) {
    if (!buf || !len) return;
    uint8_t* p = (uint8_t*)buf;
    uint64_t k = (((uint64_t)xmask << 32) | (uint64_t)tweak) ^ 0xD6E8FEB86659FD93ULL;
    uint64_t z = 0;
    for (uint32_t i = 0; i < len; ++i) {
        if ((i & 7u) == 0u) {
            k += 0x9E3779B97F4A7C15ULL;
            z = (k ^ (k >> 30)) * 0xBF58476D1CE4E5B9ULL;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
            z ^= (z >> 31);
        }
        p[i] ^= (uint8_t)((z >> ((i & 7u) * 8u)) & 0xFFu);
    }
}

static __inline void drv_put_hex(uint16_t* dst, uint64_t val, int digits) {
    for (int i = digits - 1; i >= 0; --i) {
        unsigned nib = (unsigned)(val & 0xFu);
        dst[i] = (uint16_t)(nib < 10 ? ('0' + nib) : ('A' + nib - 10));
        val >>= 4;
    }
}

static __inline void drv_decode_section_name(uint16_t* out, int is_kernel) {
    /* OS-blending boot-seeded section name (computed at runtime, zero literals in .rdata). */
    static const uint8_t k_pfx[] = { '\\','B','a','s','e','N','a','m','e','d','O','b','j','e','c','t','s','\\' };
    static const uint8_t u_pfx[] = { 'G','l','o','b','a','l','\\' };
    static const uint8_t k_stem[] = { 'D','w','m','C','a','c','h','e','_' };
    const uint64_t hi = drv_boot_mix(is_kernel, 0x7F4A7C159E3779B1ULL);
    const uint64_t lo = drv_boot_mix(is_kernel, 0x517CC1B727220A97ULL);

    int pos = 0;
    if (is_kernel) {
        for (int i = 0; i < (int)sizeof(k_pfx); ++i) out[pos++] = (uint16_t)k_pfx[i];
    } else {
        for (int i = 0; i < (int)sizeof(u_pfx); ++i) out[pos++] = (uint16_t)u_pfx[i];
    }
    for (int i = 0; i < (int)sizeof(k_stem); ++i) out[pos++] = (uint16_t)k_stem[i];
    drv_put_hex(out + pos, hi ^ lo, 12);
    pos += 12;
    out[pos] = 0;
}

#endif /* RR_DRV_PROTO_H */
