#include <ntifs.h>
#include <intrin.h>
#include "drv_proto.h"

/* Dynamic kernel API resolution leaves zero sensitive IAT symbols in PE metadata. */
typedef struct _MOUSE_INPUT_DATA {
    USHORT UnitId;
    USHORT Flags;
    union {
        ULONG Buttons;
        struct {
            USHORT ButtonFlags;
            USHORT ButtonData;
        };
    };
    ULONG RawButtons;
    LONG  LastX;
    LONG  LastY;
    ULONG ExtraInformation;
} MOUSE_INPUT_DATA, *PMOUSE_INPUT_DATA;

typedef VOID (*MOUSE_CLASS_SERVICE_CALLBACK)(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PMOUSE_INPUT_DATA InputDataStart,
    _In_ PMOUSE_INPUT_DATA InputDataEnd,
    _Inout_ PULONG InputDataConsumed
);

typedef NTSTATUS (NTAPI* FN_MM_COPY_MEM)(PVOID, MM_COPY_ADDRESS, SIZE_T, ULONG, PSIZE_T);
typedef PPHYSICAL_MEMORY_RANGE (NTAPI* FN_MM_PHYS_RANGES)(VOID);
typedef PVOID    (NTAPI* FN_EX_ALLOC2)(POOL_FLAGS, SIZE_T, ULONG);
typedef VOID     (NTAPI* FN_EX_FREE_TAG)(PVOID, ULONG);
typedef NTSTATUS (NTAPI* FN_PS_LOOKUP_PROC)(HANDLE, PEPROCESS*);
typedef PVOID    (NTAPI* FN_PS_PROC_BASE)(PEPROCESS);
typedef PPEB     (NTAPI* FN_PS_PROC_PEB)(PEPROCESS);
typedef NTSTATUS (NTAPI* FN_PS_PROC_EXIT)(PEPROCESS);
typedef NTSTATUS (NTAPI* FN_OB_REF_NAME)(PUNICODE_STRING, ULONG, PACCESS_STATE, ACCESS_MASK, POBJECT_TYPE, KPROCESSOR_MODE, PVOID, PVOID*);
typedef NTSTATUS (NTAPI* FN_ZW_CREATE_SEC)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS (NTAPI* FN_ZW_MAP_SEC)(HANDLE, HANDLE, PVOID*, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, SECTION_INHERIT, ULONG, ULONG);
typedef NTSTATUS (NTAPI* FN_ZW_UNMAP_SEC)(HANDLE, PVOID);
typedef NTSTATUS (NTAPI* FN_ZW_CLOSE)(HANDLE);
typedef NTSTATUS (NTAPI* FN_KE_DELAY)(KPROCESSOR_MODE, BOOLEAN, PLARGE_INTEGER);
typedef PMDL     (NTAPI* FN_IO_ALLOC_MDL)(PVOID, ULONG, BOOLEAN, BOOLEAN, PIRP);
typedef VOID     (NTAPI* FN_IO_FREE_MDL)(PMDL);
typedef VOID     (NTAPI* FN_MM_PROBE_LOCK)(PMDL, KPROCESSOR_MODE, LOCK_OPERATION);
typedef VOID     (NTAPI* FN_MM_UNLOCK)(PMDL);
typedef PVOID    (NTAPI* FN_MM_MAP_MDL)(PMDL, KPROCESSOR_MODE, MEMORY_CACHING_TYPE, PVOID, ULONG, ULONG);
typedef VOID     (NTAPI* FN_MM_UNMAP_MDL)(PVOID, PMDL);

typedef struct _DRV_CORE_APIS {
    LONG              init_tried;
    LONG              ready;
    FN_MM_COPY_MEM    MmCopyMem;
    FN_MM_PHYS_RANGES MmPhysRanges;
    FN_EX_ALLOC2      ExAlloc2;
    FN_EX_FREE_TAG    ExFreeTag;
    FN_PS_LOOKUP_PROC PsLookupProc;
    FN_PS_PROC_BASE   PsProcBase;
    FN_PS_PROC_PEB    PsProcPeb;
    FN_PS_PROC_EXIT   PsProcExit;
    FN_OB_REF_NAME    ObRefByName;
    POBJECT_TYPE*     pIoDriverObjectType;
    PEPROCESS*        pPsInitialSystemProcess;
    FN_ZW_CREATE_SEC  ZwCreateSec;
    FN_ZW_MAP_SEC     ZwMapSec;
    FN_ZW_UNMAP_SEC   ZwUnmapSec;
    FN_ZW_CLOSE       ZwCloseFn;
    FN_KE_DELAY       KeDelayFn;
    FN_IO_ALLOC_MDL   IoAllocMdl;
    FN_IO_FREE_MDL    IoFreeMdlFn;
    FN_MM_PROBE_LOCK  MmProbeLock;
    FN_MM_UNLOCK      MmUnlockFn;
    FN_MM_MAP_MDL     MmMapMdl;
    FN_MM_UNMAP_MDL   MmUnmapMdl;
} DRV_CORE_APIS;

/* Standard OS-aligned pool tags (never unique cheat signatures). */
#define DRV_TAG_PROC 0x636F7250u
#define DRV_TAG_MM   0x74536D4Du
#define DRV_TAG_FILE 0x656C6946u

#ifndef DRV_EXT_ONLY
/* Lazy-resolved kernel functions (only resolved if Internal mode uses VM/Hijack). */
typedef NTSTATUS (NTAPI* FN_ZW_ALLOC)(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
typedef NTSTATUS (NTAPI* FN_ZW_PROTECT)(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
typedef NTSTATUS (NTAPI* FN_ZW_FREE)(HANDLE, PVOID*, PSIZE_T, ULONG);
typedef VOID     (NTAPI* FN_KE_ATTACH)(PEPROCESS, PRKAPC_STATE);
typedef VOID     (NTAPI* FN_KE_DETACH)(PRKAPC_STATE);
typedef NTSTATUS (NTAPI* FN_PS_LOOKUP_THREAD)(HANDLE, PETHREAD*);
typedef NTSTATUS (NTAPI* FN_PS_SUSPEND)(PEPROCESS);
typedef NTSTATUS (NTAPI* FN_PS_RESUME)(PEPROCESS);
typedef NTSTATUS (NTAPI* FN_PS_GET_CTX)(PETHREAD, PVOID, KPROCESSOR_MODE);
typedef NTSTATUS (NTAPI* FN_PS_SET_CTX)(PETHREAD, PVOID, KPROCESSOR_MODE);
typedef NTSTATUS (NTAPI* FN_MM_COPY_VM)(PEPROCESS, PVOID, PEPROCESS, PVOID, SIZE_T, KPROCESSOR_MODE, PSIZE_T);

typedef struct _DRV_KMAP_APIS {
    LONG               init_tried;
    LONG               ready;
    FN_ZW_ALLOC        ZwAlloc;
    FN_ZW_PROTECT      ZwProtect;
    FN_ZW_FREE         ZwFree;
    FN_KE_ATTACH       KeAttach;
    FN_KE_DETACH       KeDetach;
    FN_PS_LOOKUP_THREAD PsLookupThread;
    FN_PS_SUSPEND      PsSuspend;
    FN_PS_RESUME       PsResume;
    FN_PS_GET_CTX      PsGetCtx;
    FN_PS_SET_CTX      PsSetCtx;
    FN_MM_COPY_VM      MmCopyVm;
    uint8_t*           ctx_buf;
} DRV_KMAP_APIS;
#endif

typedef VOID     (NTAPI* FN_MM_FREE_INDEP)(PVOID BaseAddress, SIZE_T NumberOfBytes);

/* ---- Globals in .data ---- */
static PVOID           g_self_base = NULL;
static SIZE_T          g_self_size = 0;
static FN_MM_FREE_INDEP g_mm_free_fn = NULL;
static PVOID           g_unload_base = NULL;
static SIZE_T          g_unload_size = 0;

static HANDLE          g_sec_handle = NULL;
static PVOID           g_sec_view = NULL;
static PMDL            g_sec_mdl = NULL;
static DRV_SHM*        g_shm = NULL;
static PMDL            g_write_mdl = NULL;

static WORK_QUEUE_ITEM g_init_work;
static WORK_QUEUE_ITEM g_work;
static volatile LONG   g_idle_polls = 0;
static volatile LONG   g_unloading = 0;

/* Cached target binding */
static uint32_t        g_cached_pid = 0;
static PEPROCESS       g_cached_proc = NULL;
static uint64_t        g_cached_base = 0;
static uint64_t        g_cached_peb = 0;
static uint64_t        g_cached_cr3 = 0;
static uint32_t        g_cached_cr3_src = 0;
static uint32_t        g_hint_pid = 0;
static uint64_t        g_hint_cr3 = 0;
static LONG            g_consec_fails = 0;
static ULONGLONG       g_last_scan_100ns = 0;
static ULONGLONG       g_last_live_chk_100ns = 0;
static ULONG           g_cr3_scan_r = 0;
static ULONG           g_last_found_r = 0;
static uint64_t        g_cr3_scan_off = 0;
static uint64_t        g_last_good_cr3 = 0;
static uint64_t        g_known_cr3s[64] = { 0 };
static ULONG           g_known_cr3_count = 0;
static uint64_t        g_bad_cr3s[32] = { 0 };
static ULONG           g_bad_cr3_count = 0;
static uint64_t        g_probe_tm_va = 0;
static uint64_t        g_probe_ce_va = 0;
static int             g_scan_incomplete = 0;
static uint32_t        g_diag_n_ranges = 0;
static uint32_t        g_diag_scan_mb  = 0;
static uint32_t        g_diag_cands    = 0;
static uint32_t        g_diag_wfail    = 0;

/* Cached mouse class callback */
static PDEVICE_OBJECT                g_mouse_dev = NULL;
static MOUSE_CLASS_SERVICE_CALLBACK  g_mouse_cb = NULL;
static ULONGLONG                     g_mouse_retry_at = 0;

static DRV_CORE_APIS                 g_core = {0};
#ifndef DRV_EXT_ONLY
static DRV_KMAP_APIS                 g_kmap = {0};
#endif

static PVOID drv_resolve_enc(const uint8_t* enc, size_t len, uint8_t key);
static int drv_ensure_core_apis(void);

/* ---- Intrinsics helpers (zero CRT imports) ---- */
static __forceinline void drv_zero(void* dst, size_t n) {
    __stosb((PUCHAR)dst, 0, n);
}

static __forceinline void drv_copy(void* dst, const void* src, size_t n) {
    __movsb((PUCHAR)dst, (const UCHAR*)src, n);
}

static uint16_t drv_towlower(uint16_t c) {
    if (c >= L'A' && c <= L'Z') return (uint16_t)(c + (L'a' - L'A'));
    return c;
}

static int drv_wcsicmp_n(const uint16_t* a, size_t a_chars, const uint16_t* b, size_t b_max) {
    size_t i = 0;
    for (; i < a_chars && i < b_max && b[i] != 0; ++i) {
        if (drv_towlower(a[i]) != drv_towlower(b[i]))
            return 0;
    }
    return (i == a_chars) && (i == b_max || b[i] == 0);
}

static int drv_wcsicmp_ends(const uint16_t* full, size_t full_chars, const uint16_t* suffix, size_t suf_max) {
    size_t slen = 0;
    while (slen < suf_max && suffix[slen] != 0) ++slen;
    if (!slen || full_chars < slen) return 0;
    const uint16_t* tail = full + (full_chars - slen);
    for (size_t i = 0; i < slen; ++i) {
        if (drv_towlower(tail[i]) != drv_towlower(suffix[i]))
            return 0;
    }
    return 1;
}

/* ---- Physical memory reads & writes (zero KeStackAttachProcess) ---- */
static int drv_read_phys(uint64_t phys_addr, void* out, size_t size) {
    if (!phys_addr || !out || size == 0 || !g_core.MmCopyMem) return 0;
    MM_COPY_ADDRESS src;
    SIZE_T copied = 0;
    src.PhysicalAddress.QuadPart = (LONGLONG)phys_addr;
    NTSTATUS st = g_core.MmCopyMem(out, src, size, MM_COPY_MEMORY_PHYSICAL, &copied);
    return NT_SUCCESS(st) && copied == size;
}

static uint64_t drv_read_phys64(uint64_t phys_addr) {
    uint64_t val = 0;
    if (!drv_read_phys(phys_addr, &val, sizeof(val))) return 0;
    return val;
}

/* Per-request page-table walk cache (stack allocated, zero stale risk across requests). */
typedef struct _DRV_XLAT_CACHE {
    uint64_t cr3;
    uint64_t pml4_idx;
    uint64_t pml4e;
    int      pml4_valid;
    uint64_t pdpt_tag;
    uint64_t pdpte;
    int      pdpt_valid;
    uint64_t pd_tag;
    uint64_t pde;
    int      pd_valid;
    uint64_t leaf_va[8];
    uint64_t leaf_phys[8];
    uint8_t  leaf_w[8];
    uint8_t  leaf_ok[8];
} DRV_XLAT_CACHE;

static __forceinline void drv_xlat_init(DRV_XLAT_CACHE* c, uint64_t cr3) {
    drv_zero(c, sizeof(*c));
    c->cr3 = cr3 & 0x000FFFFFFFFFF000ULL;
}

static uint64_t drv_translate_va_cached(DRV_XLAT_CACHE* c, uint64_t va, int* out_writable, uint64_t* out_span) {
    if (out_writable) *out_writable = 0;
    if (out_span) *out_span = 0;
    if (!c || !c->cr3 || !va) return 0;

    const uint64_t va_page = va & ~0xFFFULL;
    const uint32_t slot = (uint32_t)((va_page >> 12) & 7u);
    if (c->leaf_ok[slot] && c->leaf_va[slot] == va_page) {
        if (out_writable) *out_writable = (int)c->leaf_w[slot];
        if (out_span) *out_span = 0x1000ULL - (va & 0xFFFULL);
        return c->leaf_phys[slot] + (va & 0xFFFULL);
    }

    const uint64_t pml4_i = (va >> 39) & 0x1FFULL;
    const uint64_t pdpt_i = (va >> 30) & 0x1FFULL;
    const uint64_t pd_i   = (va >> 21) & 0x1FFULL;
    const uint64_t pt_i   = (va >> 12) & 0x1FFULL;
    const uint64_t off    = va & 0xFFFULL;

    if (!c->pml4_valid || c->pml4_idx != pml4_i) {
        const uint64_t e = drv_read_phys64(c->cr3 + pml4_i * 8ULL);
        if (!(e & 1ULL)) return 0;
        c->pml4_idx = pml4_i;
        c->pml4e = e;
        c->pml4_valid = 1;
    }
    const uint64_t pml4e = c->pml4e;

    const uint64_t pdpt_tag = va >> 30;
    if (!c->pdpt_valid || c->pdpt_tag != pdpt_tag) {
        const uint64_t e = drv_read_phys64((pml4e & 0x000FFFFFFFFFF000ULL) + pdpt_i * 8ULL);
        if (!(e & 1ULL)) return 0;
        c->pdpt_tag = pdpt_tag;
        c->pdpte = e;
        c->pdpt_valid = 1;
    }
    const uint64_t pdpte = c->pdpte;

    if (pdpte & 0x80ULL) {
        if (out_writable && (pml4e & 2ULL) && (pdpte & 2ULL)) *out_writable = 1;
        if (out_span) *out_span = 0x40000000ULL - (va & 0x3FFFFFFFULL);
        return (pdpte & 0x000FFFFFC0000000ULL) + (va & 0x3FFFFFFFULL);
    }

    const uint64_t pd_tag = va >> 21;
    if (!c->pd_valid || c->pd_tag != pd_tag) {
        const uint64_t e = drv_read_phys64((pdpte & 0x000FFFFFFFFFF000ULL) + pd_i * 8ULL);
        if (!(e & 1ULL)) return 0;
        c->pd_tag = pd_tag;
        c->pde = e;
        c->pd_valid = 1;
    }
    const uint64_t pde = c->pde;

    if (pde & 0x80ULL) {
        if (out_writable && (pml4e & 2ULL) && (pdpte & 2ULL) && (pde & 2ULL)) *out_writable = 1;
        if (out_span) *out_span = 0x200000ULL - (va & 0x1FFFFFULL);
        return (pde & 0x000FFFFFFFE00000ULL) + (va & 0x1FFFFFULL);
    }

    const uint64_t pte = drv_read_phys64((pde & 0x000FFFFFFFFFF000ULL) + pt_i * 8ULL);
    if (!(pte & 1ULL)) return 0;

    const int w = ((pml4e & 2ULL) && (pdpte & 2ULL) && (pde & 2ULL) && (pte & 2ULL) &&
                   !(pte & 0x800ULL)) ? 1 : 0;
    const uint64_t phys_base = pte & 0x000FFFFFFFFFF000ULL;
    c->leaf_va[slot] = va_page;
    c->leaf_phys[slot] = phys_base;
    c->leaf_w[slot] = (uint8_t)w;
    c->leaf_ok[slot] = 1;

    if (out_writable) *out_writable = w;
    if (out_span) *out_span = 0x1000ULL - off;
    return phys_base + off;
}

static uint64_t drv_translate_va_ex(uint64_t cr3, uint64_t va, int* out_writable) {
    DRV_XLAT_CACHE cache;
    drv_xlat_init(&cache, cr3);
    return drv_translate_va_cached(&cache, va, out_writable, NULL);
}

static void drv_query_va_pte(uint64_t cr3, uint64_t va, DRV_REGION_REQ* out) {
    out->base = va & ~0xFFFULL;
    out->size = 0x1000ULL;
    out->state = 0x10000u;  /* MEM_FREE */
    out->protect = 0x01u;   /* PAGE_NOACCESS */
    out->type = 0u;

    cr3 &= 0x000FFFFFFFFFF000ULL;
    if (!cr3 || !va) return;

    const uint64_t pml4e = drv_read_phys64(cr3 + ((va >> 39) & 0x1FFULL) * 8ULL);
    if (!(pml4e & 1ULL)) return;

    const uint64_t pdpte = drv_read_phys64((pml4e & 0x000FFFFFFFFFF000ULL) + ((va >> 30) & 0x1FFULL) * 8ULL);
    if (!(pdpte & 1ULL)) return;

    uint64_t leaf = 0;
    uint64_t w_chain = (pml4e & 2ULL) && (pdpte & 2ULL);
    uint64_t span = 0x1000ULL;

    if (pdpte & 0x80ULL) {
        leaf = pdpte;
        span = 0x40000000ULL;
    } else {
        const uint64_t pde = drv_read_phys64((pdpte & 0x000FFFFFFFFFF000ULL) + ((va >> 21) & 0x1FFULL) * 8ULL);
        if (!(pde & 1ULL)) return;
        w_chain = w_chain && (pde & 2ULL);
        if (pde & 0x80ULL) {
            leaf = pde;
            span = 0x200000ULL;
        } else {
            const uint64_t pte = drv_read_phys64((pde & 0x000FFFFFFFFFF000ULL) + ((va >> 12) & 0x1FFULL) * 8ULL);
            if (!(pte & 1ULL)) return;
            leaf = pte;
            w_chain = w_chain && (pte & 2ULL);
        }
    }

    const int nx = (leaf & (1ULL << 63)) != 0;
    const int cow = (leaf & 0x800ULL) != 0;
    out->base = va & ~(span - 1ULL);
    out->size = span;
    out->state = 0x1000u;   /* MEM_COMMIT */
    out->type = 0x20000u;   /* MEM_PRIVATE */
    if (!nx) {
        out->protect = cow ? 0x80u : (w_chain ? 0x40u : 0x20u);
    } else {
        out->protect = cow ? 0x08u : (w_chain ? 0x04u : 0x02u);
    }
}

static int drv_read_target_va_cached(DRV_XLAT_CACHE* cache, uint64_t va, void* dst, size_t size) {
    if (!cache || !cache->cr3 || !va || !dst || size == 0 || size > DRV_MAX_XFER) return 0;
    PUCHAR out = (PUCHAR)dst;
    size_t done = 0;
    while (done < size) {
        const uint64_t cur = va + done;
        uint64_t span = 0;
        const uint64_t phys = drv_translate_va_cached(cache, cur, NULL, &span);
        if (!phys || !span)
            return 0;
        const size_t max_step = (span > 0x10000ULL) ? 0x10000u : (size_t)span;
        const size_t chunk = (size - done) < max_step ? (size - done) : max_step;
        if (!drv_read_phys(phys, out + done, chunk))
            return 0;
        done += chunk;
    }
    return 1;
}

static int drv_read_target_va(uint64_t cr3, uint64_t va, void* dst, size_t size) {
    DRV_XLAT_CACHE cache;
    drv_xlat_init(&cache, cr3);
    return drv_read_target_va_cached(&cache, va, dst, size);
}

static int drv_write_phys(uint64_t phys_addr, const void* src, size_t size) {
    if (!g_write_mdl || !phys_addr || !src || size == 0 || size > PAGE_SIZE)
        return 0;

    uint8_t probe = 0;
    if (!drv_read_phys(phys_addr, &probe, 1))
        return 0;

    MmInitializeMdl(g_write_mdl, NULL, PAGE_SIZE);
    g_write_mdl->MdlFlags = MDL_PAGES_LOCKED;
    MmGetMdlPfnArray(g_write_mdl)[0] = (PFN_NUMBER)(phys_addr >> 12);

    PVOID kva = g_core.MmMapMdl(
        g_write_mdl,
        KernelMode,
        MmCached,
        NULL,
        FALSE,
        NormalPagePriority | MdlMappingNoExecute);
    if (!kva) {
        MmGetMdlPfnArray(g_write_mdl)[0] = 0;
        return 0;
    }

    drv_copy((PUCHAR)kva + (phys_addr & 0xFFFULL), src, size);
    g_core.MmUnmapMdl(kva, g_write_mdl);
    MmGetMdlPfnArray(g_write_mdl)[0] = 0;
    return 1;
}

static int drv_write_target_va(uint64_t cr3, uint64_t va, const void* src, size_t size) {
    if (!cr3 || !va || !src || size == 0 || size > DRV_MAX_XFER) return 0;
    const UCHAR* in = (const UCHAR*)src;
    size_t done = 0;
    while (done < size) {
        const uint64_t cur = va + done;
        const size_t page_rem = (size_t)(0x1000ULL - (cur & 0xFFFULL));
        const size_t chunk = (size - done) < page_rem ? (size - done) : page_rem;
        int writable = 0;
        const uint64_t phys = drv_translate_va_ex(cr3, cur, &writable);
        if (!phys || !writable || !drv_write_phys(phys, in + done, chunk))
            return 0;
        done += chunk;
    }
    return 1;
}

/* ---- Process resolution & caching ---- */
static int drv_is_bad_cr3(uint64_t cr3) {
    if (!cr3) return 1;
    const ULONG n = (g_bad_cr3_count < RTL_NUMBER_OF(g_bad_cr3s)) ? g_bad_cr3_count : (ULONG)RTL_NUMBER_OF(g_bad_cr3s);
    for (ULONG i = 0; i < n; ++i) {
        if (g_bad_cr3s[i] == cr3) return 1;
    }
    return 0;
}

static void drv_mark_bad_cr3(uint64_t cr3) {
    if (!cr3 || drv_is_bad_cr3(cr3)) return;
    g_bad_cr3s[g_bad_cr3_count % RTL_NUMBER_OF(g_bad_cr3s)] = cr3;
    ++g_bad_cr3_count;
}

static void drv_clear_bad_cr3s(void) {
    drv_zero(g_bad_cr3s, sizeof(g_bad_cr3s));
    g_bad_cr3_count = 0;
}

static void drv_record_known_cr3(uint64_t cr3) {
    if (!cr3) return;
    const ULONG lim = (g_known_cr3_count < RTL_NUMBER_OF(g_known_cr3s))
                    ? g_known_cr3_count : (ULONG)RTL_NUMBER_OF(g_known_cr3s);
    for (ULONG i = 0; i < lim; ++i) {
        if (g_known_cr3s[i] == cr3) return;
    }
    g_known_cr3s[g_known_cr3_count % RTL_NUMBER_OF(g_known_cr3s)] = cr3;
    ++g_known_cr3_count;
}

static void drv_clear_known_cr3s(void) {
    drv_zero(g_known_cr3s, sizeof(g_known_cr3s));
    g_known_cr3_count = 0;
}

static void drv_clear_proc_cache(void) {
    if (g_cached_proc) {
        ObDereferenceObject(g_cached_proc);
        g_cached_proc = NULL;
    }
    g_cached_pid = 0;
    g_cached_base = 0;
    g_cached_peb = 0;
    g_cached_cr3 = 0;
    g_cached_cr3_src = 0;
    g_consec_fails = 0;
}

static int drv_is_user_va(uint64_t va) {
    return (va >= 0x10000ULL && va < 0x00007FFFFFFFFFFFULL) ? 1 : 0;
}

static int drv_min_live_score(void) {
    return drv_is_user_va(g_probe_tm_va) ? 2 : 1;
}

static int drv_verify_proc_cr3_ex(uint64_t cr3, uint64_t base, uint64_t peb, int* out_peb_ok, int* out_mz_ok) {
    if (out_peb_ok) *out_peb_ok = 0;
    if (out_mz_ok)  *out_mz_ok  = 0;
    if (!cr3 || !base) return 0;

    int peb_ok = 0;
    if (peb >= 0x10000ULL) {
        uint64_t peb_base = 0;
        if (drv_read_target_va(cr3, peb + 0x10ULL, &peb_base, sizeof(peb_base))) {
            if (peb_base != base) return 0;
            peb_ok = 1;
        }
    }

    uint8_t dos[64];
    int mz_ok = 0;
    if (drv_read_target_va(cr3, base, dos, sizeof(dos))) {
        const uint16_t mz = *(const uint16_t*)(dos + 0x00);
        const int32_t lfanew = *(const int32_t*)(dos + 0x3C);
        if (mz == 0x5A4Du && lfanew >= 0x40 && lfanew <= 0x1000) {
            uint32_t pe_sig = 0;
            if (drv_read_target_va(cr3, base + (uint32_t)lfanew, &pe_sig, sizeof(pe_sig)) &&
                pe_sig == 0x00004550u) {
                mz_ok = 1;
            }
        }
    }
    drv_zero(dos, sizeof(dos));

    if (out_peb_ok) *out_peb_ok = peb_ok;
    if (out_mz_ok)  *out_mz_ok  = mz_ok;
    return (peb_ok || mz_ok) ? 1 : 0;
}

static int drv_verify_proc_cr3(uint64_t cr3, uint64_t base, uint64_t peb) {
    return drv_verify_proc_cr3_ex(cr3, base, peb, NULL, NULL);
}

static int drv_has_live_ldr(uint64_t cr3, uint64_t peb) {
    if (!cr3 || peb < 0x10000ULL) return 0;
    uint64_t ldr = 0;
    if (!drv_read_target_va(cr3, peb + 0x18ULL, &ldr, sizeof(ldr)) || !drv_is_user_va(ldr)) return 0;
    const uint64_t list_head = ldr + 0x10ULL;
    uint64_t cur = 0;
    if (!drv_read_target_va(cr3, list_head, &cur, sizeof(cur)) ||
        !drv_is_user_va(cur) || cur == list_head) return 0;
    /* Verify at least 4 valid module entries so partial/decoy CR3s mapping only the exe fail early */
    int valid_cnt = 0;
    for (int i = 0; i < 8 && cur != list_head; ++i) {
        uint64_t next = 0, mod_base = 0;
        if (!drv_read_target_va(cr3, cur + 0x00ULL, &next, sizeof(next))) break;
        if (!drv_read_target_va(cr3, cur + 0x30ULL, &mod_base, sizeof(mod_base))) break;
        if (mod_base >= 0x10000ULL && ++valid_cnt >= 4) return 1;
        if (!drv_is_user_va(next) || next == cur) break;
        cur = next;
    }
    return 0;
}

/* Score CR3 validity: 0=invalid/decoy, 1=PEB or MZ, 2=PEB+MZ or TagLookup, 3=+Ldr (pre-probe) or +CE statics */
static int drv_score_live_cr3(uint64_t cr3, uint64_t base, uint64_t peb, uint64_t tm_va, uint64_t ce_va) {
    int peb_ok = 0, mz_ok = 0;
    if (!drv_verify_proc_cr3_ex(cr3, base, peb, &peb_ok, &mz_ok)) return 0;
    if (!drv_is_user_va(tm_va)) {
        if (peb_ok && mz_ok && drv_has_live_ldr(cr3, peb)) return 3;
        return (peb_ok && mz_ok) ? 2 : 1;
    }

    uint64_t tag_mgr = 0;
    if (!drv_read_target_va(cr3, tm_va, &tag_mgr, sizeof(tag_mgr)) || !drv_is_user_va(tag_mgr))
        return 0;

    uint64_t table = 0;
    uint32_t mask = 0;
    if (!drv_read_target_va(cr3, tag_mgr + 0x00ULL, &table, sizeof(table)) || !drv_is_user_va(table))
        return 0;
    if (!drv_read_target_va(cr3, tag_mgr + 0x08ULL, &mask, sizeof(mask)) ||
        mask == 0 || (mask & 7u) != 0 || mask > 0x100000u)
        return 0;

    /* Exact UnityPlayer FindMainCamera(tag=5) hash lookup to filter stale TAG_MISS PML4s */
    uint32_t a  = 5u * 0x1001u + 0x7ED55D16u;
    uint32_t r8 = (a >> 19) ^ a ^ 0xC761C23Cu;
    uint32_t r9 = r8 * 0x21u + 0x165667B1u;
    a = (r9 + 0xD3A2646Cu) ^ (r9 << 9);
    a = (a * 9u) + 0xFD7046C5u;
    const uint32_t h        = (a >> 16) ^ a ^ 0xB55A4F09u;
    const uint32_t hash_top = h & ~3u;
    uint32_t idx_b          = h & mask;
    uint32_t step           = 8u;
    uint64_t sentinel       = 0;

#pragma pack(push, 1)
    struct { uint32_t key; uint32_t pad0; uint32_t tag; uint32_t pad1; uint64_t list; } entry;
#pragma pack(pop)
    for (int p = 0; p < 128; ++p) {
        if (!drv_read_target_va(cr3, table + (uint64_t)idx_b * 3ULL, &entry, sizeof(entry))) break;
        if (entry.key == hash_top && entry.tag == 5u) {
            sentinel = entry.list;
            break;
        }
        if (entry.key == 0xFFFFFFFFu) break;
        idx_b = (idx_b + step) & mask;
        step += 8u;
    }

    int score = 1;
    if (drv_is_user_va(sentinel)) {
        uint64_t node = 0;
        if (drv_read_target_va(cr3, sentinel + 0x08ULL, &node, sizeof(node))) {
            for (int hop = 0; hop < 8 && drv_is_user_va(node) && node != sentinel; ++hop) {
                uint64_t go = 0, comp_arr = 0, comp_cnt = 0;
                if (drv_read_target_va(cr3, node + 0x10ULL, &go, sizeof(go)) && drv_is_user_va(go) &&
                    drv_read_target_va(cr3, go + 0x20ULL, &comp_arr, sizeof(comp_arr)) && drv_is_user_va(comp_arr) &&
                    drv_read_target_va(cr3, go + 0x30ULL, &comp_cnt, sizeof(comp_cnt)) &&
                    comp_cnt >= 2 && comp_cnt <= 128) {
                    const uint64_t max_c = (comp_cnt < 8ULL) ? comp_cnt : 8ULL;
                    for (uint64_t ci = 1; ci < max_c; ++ci) {
                        uint64_t cand_c = 0;
                        uint32_t probe_dw = 0;
                        if (drv_read_target_va(cr3, comp_arr + ci * 16ULL + 8ULL, &cand_c, sizeof(cand_c)) &&
                            drv_is_user_va(cand_c) &&
                            drv_read_target_va(cr3, cand_c, &probe_dw, sizeof(probe_dw))) {
                            score = 2;
                            break;
                        }
                    }
                    if (score >= 2) break;
                }
                if (!drv_read_target_va(cr3, node + 0x08ULL, &node, sizeof(node))) break;
            }
        }
    }

    if (score >= 2 && drv_is_user_va(ce_va)) {
        uint64_t ce_cls = 0, ce_st = 0, ce_val = 0;
        if (drv_read_target_va(cr3, ce_va, &ce_cls, sizeof(ce_cls)) && drv_is_user_va(ce_cls) &&
            drv_read_target_va(cr3, ce_cls + 0xB8ULL, &ce_st, sizeof(ce_st)) && drv_is_user_va(ce_st) &&
            (drv_read_target_va(cr3, ce_st + 0x08ULL, &ce_val, sizeof(ce_val)) ||
             drv_read_target_va(cr3, ce_st + 0x10ULL, &ce_val, sizeof(ce_val))) &&
            ce_val != 0 && (ce_val >> 32) != 0x180u) {
            score = 3;
        }
    }
    return score;
}

static uint64_t drv_scan_phys_span(uint64_t start_pa, uint64_t len, uint64_t sys_cr3,
                                     int nt_idx, uint64_t val_nt_pfn,
                                     uint64_t user_idx, uint64_t peb_idx,
                                     uint64_t base, uint64_t peb,
                                     uint8_t* chunk, uint64_t chunk_sz,
                                     ULONGLONG t_start, ULONGLONG budget_100ns, int* timed_out,
                                     int min_score, int want_score,
                                     uint64_t* best_cr3, int* best_score) {
    enum { SUB_CHUNK = 0x10000u };
    uint64_t off = 0;
    while (off + PAGE_SIZE <= len) {
        if (budget_100ns && (KeQueryInterruptTime() - t_start >= budget_100ns)) {
            if (timed_out) *timed_out = 1;
            return 0;
        }
        uint64_t take = len - off;
        if (take > chunk_sz) take = chunk_sz;
        take &= ~(uint64_t)(PAGE_SIZE - 1ULL);
        if (!take) break;

        const int whole_ok = drv_read_phys(start_pa + off, chunk, (size_t)take);
        if (whole_ok) {
            g_diag_scan_mb += (uint32_t)(take >> 20);
            for (uint64_t p_off = 0; p_off < take; p_off += PAGE_SIZE) {
                const uint64_t cand = start_pa + off + p_off;
                if (cand == sys_cr3 || (!drv_is_user_va(g_probe_tm_va) && drv_is_bad_cr3(cand))) continue;
                const uint64_t* pml4 = (const uint64_t*)(chunk + p_off);
                if ((pml4[nt_idx] & 0x000FFFFFFFFFF001ULL) != val_nt_pfn) continue;
                if (((pml4[user_idx] & 0x81ULL) != 1ULL) && (peb_idx >= 256ULL || (pml4[peb_idx] & 0x81ULL) != 1ULL)) continue;
                ++g_diag_cands;
                const int sc = drv_score_live_cr3(cand, base, peb, g_probe_tm_va, g_probe_ce_va);
                if (sc >= want_score) {
                    if (best_cr3) *best_cr3 = cand;
                    if (best_score) *best_score = sc;
                    return cand;
                }
                if (sc >= min_score && best_cr3 && best_score && sc > *best_score) {
                    *best_cr3 = cand;
                    *best_score = sc;
                }
            }
        } else {
            ++g_diag_wfail;
            for (uint64_t s_off = 0; s_off < take; s_off += SUB_CHUNK) {
                if (budget_100ns && (KeQueryInterruptTime() - t_start >= budget_100ns)) {
                    if (timed_out) *timed_out = 1;
                    return 0;
                }
                uint64_t stake = take - s_off;
                if (stake > SUB_CHUNK) stake = SUB_CHUNK;
                if (!drv_read_phys(start_pa + off + s_off, chunk, (size_t)stake)) continue;
                if (s_off == 0) g_diag_scan_mb += (uint32_t)(take >> 20);
                for (uint64_t p_off = 0; p_off < stake; p_off += PAGE_SIZE) {
                    const uint64_t cand = start_pa + off + s_off + p_off;
                    if (cand == sys_cr3 || (!drv_is_user_va(g_probe_tm_va) && drv_is_bad_cr3(cand))) continue;
                    const uint64_t* pml4 = (const uint64_t*)(chunk + p_off);
                    if ((pml4[nt_idx] & 0x000FFFFFFFFFF001ULL) != val_nt_pfn) continue;
                    if (((pml4[user_idx] & 0x81ULL) != 1ULL) && (peb_idx >= 256ULL || (pml4[peb_idx] & 0x81ULL) != 1ULL)) continue;
                    ++g_diag_cands;
                    const int sc = drv_score_live_cr3(cand, base, peb, g_probe_tm_va, g_probe_ce_va);
                    if (sc >= want_score) {
                        if (best_cr3) *best_cr3 = cand;
                        if (best_score) *best_score = sc;
                        return cand;
                    }
                    if (sc >= min_score && best_cr3 && best_score && sc > *best_score) {
                        *best_cr3 = cand;
                        *best_score = sc;
                    }
                }
            }
        }
        off += take;
    }
    return 0;
}

static uint64_t drv_find_cr3_by_scan(uint64_t base, uint64_t peb, int full_sweep,
                                     int* out_score, int* out_timed_out) {
    if (out_score) *out_score = 0;
    if (out_timed_out) *out_timed_out = 0;
    if (!base || !g_core.ready || !g_core.pPsInitialSystemProcess ||
        !*g_core.pPsInitialSystemProcess) return 0;

    const PEPROCESS sys_proc = *g_core.pPsInitialSystemProcess;
    const uint64_t sys_cr3 = (*(const volatile ULONG64*)((const UCHAR*)sys_proc + 0x28)) & 0x000FFFFFFFFFF000ULL;
    if (!sys_cr3) return 0;

    enum { SCAN_CHUNK = 0x400000u };
    uint64_t* sys_pml4 = (uint64_t*)g_core.ExAlloc2(POOL_FLAG_NON_PAGED, PAGE_SIZE, DRV_TAG_MM);
    uint8_t* chunk = (uint8_t*)g_core.ExAlloc2(POOL_FLAG_NON_PAGED, SCAN_CHUNK, DRV_TAG_PROC);
    PPHYSICAL_MEMORY_RANGE ranges = g_core.MmPhysRanges();
    if (!sys_pml4 || !chunk || !ranges) {
        if (sys_pml4) { drv_zero(sys_pml4, PAGE_SIZE); g_core.ExFreeTag(sys_pml4, DRV_TAG_MM); }
        if (chunk) { drv_zero(chunk, SCAN_CHUNK); g_core.ExFreeTag(chunk, DRV_TAG_PROC); }
        if (ranges) g_core.ExFreeTag(ranges, 0);
        if (out_timed_out) *out_timed_out = 9;
        return 0;
    }

    ULONG n_ranges = 0;
    while (n_ranges < 256u && ranges[n_ranges].NumberOfBytes.QuadPart > 0) ++n_ranges;
    g_diag_n_ranges = n_ranges;
    g_diag_scan_mb  = 0;
    g_diag_cands    = 0;
    g_diag_wfail    = 0;

    uint64_t found = 0;
    uint64_t best_cr3 = 0;
    int best_score = 0;
    const int min_score = drv_min_live_score();
    const int want_score = (min_score >= 2) ? 2 : 3;
    const ULONGLONG t_start = KeQueryInterruptTime();
    const ULONGLONG budget_100ns = (full_sweep == 1) ? 30000000ULL : ((full_sweep == 2) ? 1500000ULL : 1000000ULL);
    int any_timeout = 0;

    if (n_ranges > 0 && drv_read_phys(sys_cr3, sys_pml4, PAGE_SIZE)) {
        const uint64_t user_idx = (base >> 39) & 0x1FFULL;
        const uint64_t peb_idx  = (peb >= 0x10000ULL) ? ((peb >> 39) & 0x1FFULL) : 512ULL;
        const int nt_idx = (int)(((uint64_t)(ULONG_PTR)g_core.MmCopyMem >> 39) & 0x1FFULL);
        const uint64_t val_nt = (nt_idx >= 256 && nt_idx < 512) ? sys_pml4[nt_idx] : 0;

        if (!(val_nt & 1ULL)) {
            any_timeout = 8;
        }
        if (val_nt & 1ULL) {
            const uint64_t val_nt_pfn = val_nt & 0x000FFFFFFFFFF001ULL;

            /* Fast neighborhood sweep (+/-1 GiB around primary CR3, +/-256 MiB around recent anchors); mode 2 skips duplicate anchors */
            if (full_sweep != 2) {
                uint64_t anchors[8] = { g_last_good_cr3, 0, 0, 0, 0, 0, 0, 0 };
                ULONG n_anchors = g_last_good_cr3 ? 1u : 0u;
                const ULONG k_lim = (g_known_cr3_count < RTL_NUMBER_OF(g_known_cr3s))
                                  ? g_known_cr3_count : (ULONG)RTL_NUMBER_OF(g_known_cr3s);
                for (ULONG ki = 0; ki < k_lim && n_anchors < RTL_NUMBER_OF(anchors); ++ki) {
                    const uint64_t a_cr3 = g_known_cr3s[(g_known_cr3_count - 1u - ki) % RTL_NUMBER_OF(g_known_cr3s)];
                    if (!a_cr3) continue;
                    int near_dup = 0;
                    for (ULONG ai = 0; ai < n_anchors; ++ai) {
                        const uint64_t diff = (a_cr3 > anchors[ai]) ? (a_cr3 - anchors[ai]) : (anchors[ai] - a_cr3);
                        if (diff < 0x2000000ULL) { near_dup = 1; break; }
                    }
                    if (!near_dup) anchors[n_anchors++] = a_cr3;
                }
                const ULONGLONG anchor_budget = full_sweep ? 1000000ULL : 500000ULL;
                for (ULONG ai = 0; ai < n_anchors && !found; ++ai) {
                    const uint64_t win_rad = (ai == 0) ? 0x40000000ULL : 0x10000000ULL;
                    const uint64_t w_lo = (anchors[ai] > win_rad) ? (anchors[ai] - win_rad) : 0x100000ULL;
                    const uint64_t w_hi = anchors[ai] + win_rad;
                    for (ULONG r = 0; r < n_ranges && !found; ++r) {
                        const uint64_t r_base = (uint64_t)ranges[r].BaseAddress.QuadPart;
                        const uint64_t r_end  = r_base + (uint64_t)ranges[r].NumberOfBytes.QuadPart;
                        if (r_end <= w_lo || r_base >= w_hi) continue;
                        const uint64_t s_pa = (r_base > w_lo ? r_base : w_lo) & ~(uint64_t)(PAGE_SIZE - 1ULL);
                        const uint64_t e_pa = (r_end  < w_hi ? r_end  : w_hi) & ~(uint64_t)(PAGE_SIZE - 1ULL);
                        if (e_pa > s_pa) {
                            int dummy_to = 0;
                            found = drv_scan_phys_span(s_pa, e_pa - s_pa, sys_cr3, nt_idx, val_nt_pfn,
                                                       user_idx, peb_idx, base, peb, chunk, SCAN_CHUNK,
                                                       t_start, anchor_budget, &dummy_to, min_score, want_score,
                                                       &best_cr3, &best_score);
                            if (found) g_last_found_r = r;
                            if (dummy_to) break;
                        }
                    }
                }
            }

            if (!found && best_cr3) {
                found = best_cr3;
            }

            if (!found && full_sweep) {
                if (!g_scan_incomplete && g_last_found_r == 0 && n_ranges > 1) {
                    g_last_found_r = n_ranges - 1u;
                    g_cr3_scan_r   = g_last_found_r;
                    g_cr3_scan_off = 0;
                }
                if (g_cr3_scan_r >= n_ranges) {
                    g_cr3_scan_r = (g_last_found_r < n_ranges) ? g_last_found_r : (n_ranges - 1u);
                    g_cr3_scan_off = 0;
                }
                /* Top-down sweep: high PFNs first so page tables near top of RAM resolve immediately */
                const ULONG start_r = g_scan_incomplete ? g_cr3_scan_r : ((g_last_found_r < n_ranges) ? g_last_found_r : (n_ranges - 1u));
                const uint64_t start_hi = g_scan_incomplete ? (g_cr3_scan_off & ~(uint64_t)(PAGE_SIZE - 1ULL)) : 0ULL;
                for (ULONG pass = 0; pass <= n_ranges && !found; ++pass) {
                    if (pass == n_ranges && start_hi == 0ULL) break;
                    const ULONG r = (start_r + n_ranges - (pass % n_ranges)) % n_ranges;
                    const uint64_t r_base = (uint64_t)ranges[r].BaseAddress.QuadPart;
                    const uint64_t r_raw_len = (uint64_t)ranges[r].NumberOfBytes.QuadPart & ~(uint64_t)(PAGE_SIZE - 1ULL);
                    if (r_base + r_raw_len <= 0x100000ULL) continue;

                    uint64_t lo_off = (r_base < 0x100000ULL) ? (0x100000ULL - r_base) : 0ULL;
                    lo_off = (lo_off + PAGE_SIZE - 1ULL) & ~(uint64_t)(PAGE_SIZE - 1ULL);
                    uint64_t cur_hi = r_raw_len;
                    if (pass == 0 && start_hi > lo_off && start_hi < r_raw_len) {
                        cur_hi = start_hi;
                    } else if (pass == n_ranges) {
                        if (start_hi <= lo_off || start_hi >= r_raw_len) break;
                        lo_off = start_hi;
                    }

                    while (cur_hi > lo_off && !found) {
                        uint64_t slice = cur_hi - lo_off;
                        if (slice > SCAN_CHUNK) slice = SCAN_CHUNK;
                        slice &= ~(uint64_t)(PAGE_SIZE - 1ULL);
                        if (!slice) break;
                        const uint64_t cur_pos = cur_hi - slice;
                        int timed_out = 0;
                        found = drv_scan_phys_span(r_base + cur_pos, slice, sys_cr3, nt_idx, val_nt_pfn,
                                                   user_idx, peb_idx, base, peb, chunk, SCAN_CHUNK,
                                                   t_start, budget_100ns, &timed_out,
                                                   min_score, want_score, &best_cr3, &best_score);
                        if (found) {
                            g_last_found_r = r;
                            g_cr3_scan_r   = r;
                            g_cr3_scan_off = cur_pos;
                            break;
                        }
                        if (timed_out) {
                            g_cr3_scan_r   = r;
                            g_cr3_scan_off = cur_hi;
                            any_timeout    = 1;
                            goto scan_done;
                        }
                        cur_hi = cur_pos;
                    }
                }
            }
            if (!found && !any_timeout) {
                g_cr3_scan_r   = (g_last_found_r < n_ranges) ? g_last_found_r : 0;
                g_cr3_scan_off = 0;
            }
        }
    }
scan_done:
    if (!found && best_cr3) {
        found = best_cr3;
    }
    if (out_score) *out_score = best_score;
    if (out_timed_out) *out_timed_out = any_timeout;
    g_core.ExFreeTag(ranges, 0);
    drv_zero(chunk, SCAN_CHUNK);
    g_core.ExFreeTag(chunk, DRV_TAG_PROC);
    drv_zero(sys_pml4, PAGE_SIZE);
    g_core.ExFreeTag(sys_pml4, DRV_TAG_MM);
    return found;
}

static uint64_t drv_resolve_cr3_from_eproc(PEPROCESS proc, uint64_t base, uint64_t peb, uint32_t* out_src,
                                           int* out_score) {
    static const ULONG k_offs[] = { 0x28u, 0x388u, 0x390u, 0x158u };
    uint64_t tried[4] = { 0, 0, 0, 0 };
    const int min_score = drv_min_live_score();
    const int want_score = (min_score >= 2 && drv_is_user_va(g_probe_ce_va)) ? 3 : ((min_score >= 2) ? 2 : 3);
    uint64_t best = 0;
    uint32_t best_src = 1;
    int best_sc = 0;
    for (ULONG i = 0; i < RTL_NUMBER_OF(k_offs); ++i) {
        const uint64_t raw = *(const volatile ULONG64*)((const UCHAR*)proc + k_offs[i]);
        const uint64_t cand = raw & 0x000FFFFFFFFFF000ULL;
        if (!cand) continue;
        int dup = 0;
        for (ULONG j = 0; j < i; ++j) {
            if (tried[j] == cand) { dup = 1; break; }
        }
        tried[i] = cand;
        if (dup || (!drv_is_user_va(g_probe_tm_va) && drv_is_bad_cr3(cand))) continue;
        const int sc = drv_score_live_cr3(cand, base, peb, g_probe_tm_va, g_probe_ce_va);
        if (sc >= min_score && sc > best_sc) {
            best = cand;
            best_src = (i == 0) ? 1u : 2u;
            best_sc = sc;
            if (sc >= want_score) break;
        }
    }
    /* Adaptive scan across EPROCESS DTB/shadow slots in case OS build shifted UserDirectoryTableBase */
    if (!best) {
        for (ULONG off = 0x20u; off <= 0x700u; off += 8u) {
            const uint64_t raw = *(const volatile ULONG64*)((const UCHAR*)proc + off);
            if ((raw & 0xFFFF000000000000ULL) != 0ULL) continue;
            const uint64_t cand = raw & 0x000FFFFFFFFFF000ULL;
            if (cand < 0x100000ULL || cand > 0x100000000000ULL || (!drv_is_user_va(g_probe_tm_va) && drv_is_bad_cr3(cand))) continue;
            if ((raw & 0xFF0ULL) != 0ULL) continue;
            const int sc = drv_score_live_cr3(cand, base, peb, g_probe_tm_va, g_probe_ce_va);
            if (sc >= min_score && sc > best_sc) {
                best = cand;
                best_src = 2u;
                best_sc = sc;
                if (sc >= want_score) break;
            }
        }
    }
    if (best) {
        if (out_src) *out_src = best_src;
        if (out_score) *out_score = best_sc;
    }
    return best;
}

static uint64_t drv_find_best_known_cr3(uint64_t base, uint64_t peb, uint64_t avoid_cr3, int* out_score) {
    const int min_score = drv_min_live_score();
    const int want_score = (min_score >= 2 && drv_is_user_va(g_probe_ce_va)) ? 3 : ((min_score >= 2) ? 2 : 3);
    const ULONG k_lim = (g_known_cr3_count < RTL_NUMBER_OF(g_known_cr3s))
                      ? g_known_cr3_count : (ULONG)RTL_NUMBER_OF(g_known_cr3s);
    uint64_t best = 0;
    int best_sc = 0;
    for (ULONG ki = 0; ki < k_lim; ++ki) {
        const uint64_t cand = g_known_cr3s[(g_known_cr3_count - 1u - ki) % RTL_NUMBER_OF(g_known_cr3s)];
        if (!cand || cand == avoid_cr3) continue;
        if (!drv_is_user_va(g_probe_tm_va) && drv_is_bad_cr3(cand)) continue;
        const int ksc = drv_score_live_cr3(cand, base, peb, g_probe_tm_va, g_probe_ce_va);
        if (ksc >= min_score && ksc > best_sc) {
            best = cand;
            best_sc = ksc;
            if (ksc >= want_score) break;
        }
    }
    if (out_score) *out_score = best_sc;
    return best;
}

static int drv_recover_cr3(uint32_t pid, int allow_full_scan);

static int drv_ensure_proc_diag(uint32_t pid, uint64_t* out_base, uint64_t* out_peb, uint32_t* out_src) {
    if (out_base) *out_base = 0;
    if (out_peb) *out_peb = 0;
    if (out_src) *out_src = 0;
    if (!pid || !g_core.ready) return 0;
    const int min_score = drv_min_live_score();
    if (g_cached_proc && g_cached_pid == pid) {
        const int want_diag = (out_base != NULL || out_peb != NULL || out_src != NULL);
        if (g_core.PsProcExit(g_cached_proc) != STATUS_PENDING || g_cached_cr3 == 0) {
            drv_clear_proc_cache();
        } else if (!want_diag || drv_score_live_cr3(g_cached_cr3, g_cached_base, g_cached_peb, g_probe_tm_va, g_probe_ce_va) >= min_score) {
            if (out_base) *out_base = g_cached_base;
            if (out_peb) *out_peb = g_cached_peb;
            if (out_src) *out_src = g_cached_cr3_src;
            return 1;
        } else {
            /* Keep cached process & CR3 intact while upgrading against newly supplied probes */
            if (g_cached_cr3) drv_mark_bad_cr3(g_cached_cr3);
            if (drv_recover_cr3(pid, 1)) {
                if (out_base) *out_base = g_cached_base;
                if (out_peb) *out_peb = g_cached_peb;
                if (out_src) *out_src = g_cached_cr3_src;
                return 1;
            }
            if (out_base) *out_base = g_cached_base;
            if (out_peb) *out_peb = g_cached_peb;
            if (out_src) *out_src = 4u;
            return 0;
        }
    } else if (g_cached_proc) {
        drv_clear_proc_cache();
    }

    PEPROCESS proc = NULL;
    if (!NT_SUCCESS(g_core.PsLookupProc((HANDLE)(ULONG_PTR)pid, &proc)) || !proc) {
        if (out_src) *out_src = 7;
        return 0;
    }

    if (g_core.PsProcExit(proc) != STATUS_PENDING) {
        ObDereferenceObject(proc);
        if (out_src) *out_src = 7;
        return 0;
    }

    const uint64_t base = (uint64_t)(ULONG_PTR)g_core.PsProcBase(proc);
    const uint64_t peb  = (uint64_t)(ULONG_PTR)g_core.PsProcPeb(proc);
    if (out_base) *out_base = base;
    if (out_peb) *out_peb = peb;

    if (!base) {
        ObDereferenceObject(proc);
        if (out_src) *out_src = 6;
        return 0;
    }

    if (g_hint_pid != pid) {
        drv_clear_bad_cr3s();
        drv_clear_known_cr3s();
        g_hint_pid        = pid;
        g_hint_cr3        = 0;
        g_last_good_cr3   = 0;
        g_probe_tm_va     = 0;
        g_probe_ce_va     = 0;
        g_scan_incomplete = 0;
        g_last_found_r    = 0;
    }

    uint32_t src = 1;
    int cr3_score = 0;
    int scan_to = 0;
    uint64_t cr3 = drv_resolve_cr3_from_eproc(proc, base, peb, &src, &cr3_score);
    if (!cr3) {
        if (g_hint_pid == pid && g_hint_cr3 && !drv_is_bad_cr3(g_hint_cr3)) {
            const int hsc = drv_score_live_cr3(g_hint_cr3, base, peb, g_probe_tm_va, g_probe_ce_va);
            if (hsc >= min_score) {
                cr3 = g_hint_cr3;
                cr3_score = hsc;
                src = 3;
            }
        }
        /* Fast check over cached live PML4 pool before physical scan */
        if (!cr3 && g_known_cr3_count > 0) {
            cr3 = drv_find_best_known_cr3(base, peb, g_hint_cr3, &cr3_score);
            if (cr3) src = 3u;
        }
        if (!cr3) {
            const ULONGLONG now = KeQueryInterruptTime();
            const int want_diag = (out_base != NULL || out_peb != NULL || out_src != NULL);
            if (want_diag || (now - g_last_scan_100ns >= 12000000ULL)) {
                g_last_scan_100ns = now;
                cr3 = drv_find_cr3_by_scan(base, peb, 1, &cr3_score, &scan_to);
                g_scan_incomplete = scan_to ? 1 : 0;
                if (cr3) {
                    src = 3u;
                } else if (!scan_to && g_bad_cr3_count > 0) {
                    drv_clear_bad_cr3s();
                    cr3 = drv_resolve_cr3_from_eproc(proc, base, peb, &src, &cr3_score);
                    if (!cr3 && g_known_cr3_count > 0) {
                        cr3 = drv_find_best_known_cr3(base, peb, 0, &cr3_score);
                        if (cr3) src = 3u;
                    }
                }
            }
            if (!cr3) src = (scan_to == 8 || scan_to == 9) ? (uint32_t)scan_to : (scan_to ? 4u : 5u);
        }
    }

    if (!cr3) {
        ObDereferenceObject(proc);
        if (out_src) *out_src = src;
        return 0;
    }

    g_cached_pid = pid;
    g_cached_proc = proc;
    g_cached_base = base;
    g_cached_peb = peb;
    g_cached_cr3 = cr3;
    g_cached_cr3_src = src;
    g_hint_pid = pid;
    g_hint_cr3 = cr3;
    if (cr3_score >= min_score) {
        g_last_good_cr3 = cr3;
        drv_record_known_cr3(cr3);
    }
    g_last_live_chk_100ns = KeQueryInterruptTime();
    g_scan_incomplete = (!drv_is_user_va(g_probe_tm_va) && scan_to && cr3_score < 3) ? 1 : 0;
    g_consec_fails = 0;
    if (out_src) *out_src = src;
    return 1;
}

static int drv_recover_cr3(uint32_t pid, int allow_full_scan) {
    if (!pid || !g_cached_proc || g_cached_pid != pid || !g_core.ready) return 0;
    if (g_core.PsProcExit(g_cached_proc) != STATUS_PENDING) {
        drv_clear_proc_cache();
        return 0;
    }
    const uint64_t old_cr3 = g_cached_cr3;
    uint32_t src = 1;
    int cr3_score = 0;
    int scan_to = 0;
    const int min_score = drv_min_live_score();
    uint64_t cr3 = drv_resolve_cr3_from_eproc(g_cached_proc, g_cached_base, g_cached_peb, &src, &cr3_score);
    if (!cr3 && g_known_cr3_count > 0) {
        cr3 = drv_find_best_known_cr3(g_cached_base, g_cached_peb, old_cr3, &cr3_score);
        if (cr3) src = 3u;
    }
    if (!cr3) {
        const ULONGLONG now = KeQueryInterruptTime();
        if (allow_full_scan || (now - g_last_scan_100ns >= 2500000ULL)) {
            g_last_scan_100ns = now;
            cr3 = drv_find_cr3_by_scan(g_cached_base, g_cached_peb, allow_full_scan, &cr3_score, &scan_to);
            g_scan_incomplete = scan_to ? 1 : 0;
            if (cr3) src = 3u;
        }
    }
    if (!cr3) return 0;
    g_cached_cr3 = cr3;
    g_cached_cr3_src = src;
    g_hint_cr3 = cr3;
    if (cr3_score >= min_score) {
        g_last_good_cr3 = cr3;
        drv_record_known_cr3(cr3);
    }
    g_last_live_chk_100ns = KeQueryInterruptTime();
    g_scan_incomplete = (!drv_is_user_va(g_probe_tm_va) && scan_to && cr3_score < 3) ? 1 : 0;
    g_consec_fails = 0;
    return 1;
}

static int drv_maybe_heal_cached_cr3(uint32_t pid, int force_check) {
    if (!drv_is_user_va(g_probe_tm_va) || !g_cached_cr3 || !g_cached_proc || g_cached_pid != pid) return 0;
    const ULONGLONG now = KeQueryInterruptTime();
    const ULONGLONG interval = force_check ? 50000ULL : 5000000ULL;
    if ((now - g_last_live_chk_100ns) < interval) return 0;
    g_last_live_chk_100ns = now;
    if (drv_score_live_cr3(g_cached_cr3, g_cached_base, g_cached_peb, g_probe_tm_va, g_probe_ce_va) < drv_min_live_score()) {
        const uint64_t prev = g_cached_cr3;
        if (!drv_verify_proc_cr3_ex(prev, g_cached_base, g_cached_peb, NULL, NULL)) {
            drv_mark_bad_cr3(prev);
        }
        /* Run one bounded recovery step per call: fast known-pool/anchor pass first, then incremental full-RAM slices */
        if (g_scan_incomplete) {
            if (drv_recover_cr3(pid, 2) && g_cached_cr3 != prev) return 1;
        } else {
            if (drv_recover_cr3(pid, 0) && g_cached_cr3 != prev) return 1;
            g_scan_incomplete = 1;
        }
    }
    return 0;
}

static int drv_ensure_proc(uint32_t pid) {
    return drv_ensure_proc_diag(pid, NULL, NULL, NULL);
}

/* ---- Lazy kernel helper resolution ---- */
static PVOID drv_resolve_enc(const uint8_t* enc, size_t len, uint8_t key) {
    WCHAR buf[48];
    if (len >= RTL_NUMBER_OF(buf)) return NULL;
    for (size_t i = 0; i < len; ++i) buf[i] = (WCHAR)(enc[i] ^ key);
    buf[len] = 0;
    UNICODE_STRING u;
    RtlInitUnicodeString(&u, buf);
    PVOID p = MmGetSystemRoutineAddress(&u);
    drv_zero(buf, sizeof(buf));
    return p;
}

static int drv_ensure_core_apis(void) {
    if (g_core.ready) return 1;
    if (g_core.init_tried) return 0;
    g_core.init_tried = 1;

    static const uint8_t e_mc[]  = { 'M'^0x41,'m'^0x41,'C'^0x41,'o'^0x41,'p'^0x41,'y'^0x41,'M'^0x41,'e'^0x41,'m'^0x41,'o'^0x41,'r'^0x41,'y'^0x41 };
    static const uint8_t e_mpr[] = { 'M'^0x42,'m'^0x42,'G'^0x42,'e'^0x42,'t'^0x42,'P'^0x42,'h'^0x42,'y'^0x42,'s'^0x42,'i'^0x42,'c'^0x42,'a'^0x42,'l'^0x42,'M'^0x42,'e'^0x42,'m'^0x42,'o'^0x42,'r'^0x42,'y'^0x42,'R'^0x42,'a'^0x42,'n'^0x42,'g'^0x42,'e'^0x42,'s'^0x42 };
    static const uint8_t e_ea2[] = { 'E'^0x43,'x'^0x43,'A'^0x43,'l'^0x43,'l'^0x43,'o'^0x43,'c'^0x43,'a'^0x43,'t'^0x43,'e'^0x43,'P'^0x43,'o'^0x43,'o'^0x43,'l'^0x43,'2'^0x43 };
    static const uint8_t e_eft[] = { 'E'^0x44,'x'^0x44,'F'^0x44,'r'^0x44,'e'^0x44,'e'^0x44,'P'^0x44,'o'^0x44,'o'^0x44,'l'^0x44,'W'^0x44,'i'^0x44,'t'^0x44,'h'^0x44,'T'^0x44,'a'^0x44,'g'^0x44 };
    static const uint8_t e_plp[] = { 'P'^0x45,'s'^0x45,'L'^0x45,'o'^0x45,'o'^0x45,'k'^0x45,'u'^0x45,'p'^0x45,'P'^0x45,'r'^0x45,'o'^0x45,'c'^0x45,'e'^0x45,'s'^0x45,'s'^0x45,'B'^0x45,'y'^0x45,'P'^0x45,'r'^0x45,'o'^0x45,'c'^0x45,'e'^0x45,'s'^0x45,'s'^0x45,'I'^0x45,'d'^0x45 };
    static const uint8_t e_psb[] = { 'P'^0x46,'s'^0x46,'G'^0x46,'e'^0x46,'t'^0x46,'P'^0x46,'r'^0x46,'o'^0x46,'c'^0x46,'e'^0x46,'s'^0x46,'s'^0x46,'S'^0x46,'e'^0x46,'c'^0x46,'t'^0x46,'i'^0x46,'o'^0x46,'n'^0x46,'B'^0x46,'a'^0x46,'s'^0x46,'e'^0x46,'A'^0x46,'d'^0x46,'d'^0x46,'r'^0x46,'e'^0x46,'s'^0x46,'s'^0x46 };
    static const uint8_t e_ppb[] = { 'P'^0x47,'s'^0x47,'G'^0x47,'e'^0x47,'t'^0x47,'P'^0x47,'r'^0x47,'o'^0x47,'c'^0x47,'e'^0x47,'s'^0x47,'s'^0x47,'P'^0x47,'e'^0x47,'b'^0x47 };
    static const uint8_t e_pex[] = { 'P'^0x48,'s'^0x48,'G'^0x48,'e'^0x48,'t'^0x48,'P'^0x48,'r'^0x48,'o'^0x48,'c'^0x48,'e'^0x48,'s'^0x48,'s'^0x48,'E'^0x48,'x'^0x48,'i'^0x48,'t'^0x48,'S'^0x48,'t'^0x48,'a'^0x48,'t'^0x48,'u'^0x48,'s'^0x48 };
    static const uint8_t e_obn[] = { 'O'^0x49,'b'^0x49,'R'^0x49,'e'^0x49,'f'^0x49,'e'^0x49,'r'^0x49,'e'^0x49,'n'^0x49,'c'^0x49,'e'^0x49,'O'^0x49,'b'^0x49,'j'^0x49,'e'^0x49,'c'^0x49,'t'^0x49,'B'^0x49,'y'^0x49,'N'^0x49,'a'^0x49,'m'^0x49,'e'^0x49 };
    static const uint8_t e_idt[] = { 'I'^0x4A,'o'^0x4A,'D'^0x4A,'r'^0x4A,'i'^0x4A,'v'^0x4A,'e'^0x4A,'r'^0x4A,'O'^0x4A,'b'^0x4A,'j'^0x4A,'e'^0x4A,'c'^0x4A,'t'^0x4A,'T'^0x4A,'y'^0x4A,'p'^0x4A,'e'^0x4A };
    static const uint8_t e_pis[] = { 'P'^0x4B,'s'^0x4B,'I'^0x4B,'n'^0x4B,'i'^0x4B,'t'^0x4B,'i'^0x4B,'a'^0x4B,'l'^0x4B,'S'^0x4B,'y'^0x4B,'s'^0x4B,'t'^0x4B,'e'^0x4B,'m'^0x4B,'P'^0x4B,'r'^0x4B,'o'^0x4B,'c'^0x4B,'e'^0x4B,'s'^0x4B,'s'^0x4B };
    static const uint8_t e_zcs[] = { 'Z'^0x4C,'w'^0x4C,'C'^0x4C,'r'^0x4C,'e'^0x4C,'a'^0x4C,'t'^0x4C,'e'^0x4C,'S'^0x4C,'e'^0x4C,'c'^0x4C,'t'^0x4C,'i'^0x4C,'o'^0x4C,'n'^0x4C };
    static const uint8_t e_zms[] = { 'Z'^0x4D,'w'^0x4D,'M'^0x4D,'a'^0x4D,'p'^0x4D,'V'^0x4D,'i'^0x4D,'e'^0x4D,'w'^0x4D,'O'^0x4D,'f'^0x4D,'S'^0x4D,'e'^0x4D,'c'^0x4D,'t'^0x4D,'i'^0x4D,'o'^0x4D,'n'^0x4D };
    static const uint8_t e_zus[] = { 'Z'^0x4E,'w'^0x4E,'U'^0x4E,'n'^0x4E,'m'^0x4E,'a'^0x4E,'p'^0x4E,'V'^0x4E,'i'^0x4E,'e'^0x4E,'w'^0x4E,'O'^0x4E,'f'^0x4E,'S'^0x4E,'e'^0x4E,'c'^0x4E,'t'^0x4E,'i'^0x4E,'o'^0x4E,'n'^0x4E };
    static const uint8_t e_zcl[] = { 'Z'^0x4F,'w'^0x4F,'C'^0x4F,'l'^0x4F,'o'^0x4F,'s'^0x4F,'e'^0x4F };
    static const uint8_t e_kdl[] = { 'K'^0x51,'e'^0x51,'D'^0x51,'e'^0x51,'l'^0x51,'a'^0x51,'y'^0x51,'E'^0x51,'x'^0x51,'e'^0x51,'c'^0x51,'u'^0x51,'t'^0x51,'i'^0x51,'o'^0x51,'n'^0x51,'T'^0x51,'h'^0x51,'r'^0x51,'e'^0x51,'a'^0x51,'d'^0x51 };
    static const uint8_t e_iam[] = { 'I'^0x52,'o'^0x52,'A'^0x52,'l'^0x52,'l'^0x52,'o'^0x52,'c'^0x52,'a'^0x52,'t'^0x52,'e'^0x52,'M'^0x52,'d'^0x52,'l'^0x52 };
    static const uint8_t e_ifm[] = { 'I'^0x53,'o'^0x53,'F'^0x53,'r'^0x53,'e'^0x53,'e'^0x53,'M'^0x53,'d'^0x53,'l'^0x53 };
    static const uint8_t e_mpl[] = { 'M'^0x54,'m'^0x54,'P'^0x54,'r'^0x54,'o'^0x54,'b'^0x54,'e'^0x54,'A'^0x54,'n'^0x54,'d'^0x54,'L'^0x54,'o'^0x54,'c'^0x54,'k'^0x54,'P'^0x54,'a'^0x54,'g'^0x54,'e'^0x54,'s'^0x54 };
    static const uint8_t e_mul[] = { 'M'^0x55,'m'^0x55,'U'^0x55,'n'^0x55,'l'^0x55,'o'^0x55,'c'^0x55,'k'^0x55,'P'^0x55,'a'^0x55,'g'^0x55,'e'^0x55,'s'^0x55 };
    static const uint8_t e_mmp[] = { 'M'^0x56,'m'^0x56,'M'^0x56,'a'^0x56,'p'^0x56,'L'^0x56,'o'^0x56,'c'^0x56,'k'^0x56,'e'^0x56,'d'^0x56,'P'^0x56,'a'^0x56,'g'^0x56,'e'^0x56,'s'^0x56,'S'^0x56,'p'^0x56,'e'^0x56,'c'^0x56,'i'^0x56,'f'^0x56,'y'^0x56,'C'^0x56,'a'^0x56,'c'^0x56,'h'^0x56,'e'^0x56 };
    static const uint8_t e_mum[] = { 'M'^0x57,'m'^0x57,'U'^0x57,'n'^0x57,'m'^0x57,'a'^0x57,'p'^0x57,'L'^0x57,'o'^0x57,'c'^0x57,'k'^0x57,'e'^0x57,'d'^0x57,'P'^0x57,'a'^0x57,'g'^0x57,'e'^0x57,'s'^0x57 };

    g_core.MmCopyMem               = (FN_MM_COPY_MEM)drv_resolve_enc(e_mc, sizeof(e_mc), 0x41);
    g_core.MmPhysRanges            = (FN_MM_PHYS_RANGES)drv_resolve_enc(e_mpr, sizeof(e_mpr), 0x42);
    g_core.ExAlloc2                = (FN_EX_ALLOC2)drv_resolve_enc(e_ea2, sizeof(e_ea2), 0x43);
    g_core.ExFreeTag               = (FN_EX_FREE_TAG)drv_resolve_enc(e_eft, sizeof(e_eft), 0x44);
    g_core.PsLookupProc            = (FN_PS_LOOKUP_PROC)drv_resolve_enc(e_plp, sizeof(e_plp), 0x45);
    g_core.PsProcBase              = (FN_PS_PROC_BASE)drv_resolve_enc(e_psb, sizeof(e_psb), 0x46);
    g_core.PsProcPeb               = (FN_PS_PROC_PEB)drv_resolve_enc(e_ppb, sizeof(e_ppb), 0x47);
    g_core.PsProcExit              = (FN_PS_PROC_EXIT)drv_resolve_enc(e_pex, sizeof(e_pex), 0x48);
    g_core.ObRefByName             = (FN_OB_REF_NAME)drv_resolve_enc(e_obn, sizeof(e_obn), 0x49);
    g_core.pIoDriverObjectType     = (POBJECT_TYPE*)drv_resolve_enc(e_idt, sizeof(e_idt), 0x4A);
    g_core.pPsInitialSystemProcess = (PEPROCESS*)drv_resolve_enc(e_pis, sizeof(e_pis), 0x4B);
    g_core.ZwCreateSec             = (FN_ZW_CREATE_SEC)drv_resolve_enc(e_zcs, sizeof(e_zcs), 0x4C);
    g_core.ZwMapSec                = (FN_ZW_MAP_SEC)drv_resolve_enc(e_zms, sizeof(e_zms), 0x4D);
    g_core.ZwUnmapSec              = (FN_ZW_UNMAP_SEC)drv_resolve_enc(e_zus, sizeof(e_zus), 0x4E);
    g_core.ZwCloseFn               = (FN_ZW_CLOSE)drv_resolve_enc(e_zcl, sizeof(e_zcl), 0x4F);
    g_core.KeDelayFn               = (FN_KE_DELAY)drv_resolve_enc(e_kdl, sizeof(e_kdl), 0x51);
    g_core.IoAllocMdl              = (FN_IO_ALLOC_MDL)drv_resolve_enc(e_iam, sizeof(e_iam), 0x52);
    g_core.IoFreeMdlFn             = (FN_IO_FREE_MDL)drv_resolve_enc(e_ifm, sizeof(e_ifm), 0x53);
    g_core.MmProbeLock             = (FN_MM_PROBE_LOCK)drv_resolve_enc(e_mpl, sizeof(e_mpl), 0x54);
    g_core.MmUnlockFn              = (FN_MM_UNLOCK)drv_resolve_enc(e_mul, sizeof(e_mul), 0x55);
    g_core.MmMapMdl                = (FN_MM_MAP_MDL)drv_resolve_enc(e_mmp, sizeof(e_mmp), 0x56);
    g_core.MmUnmapMdl              = (FN_MM_UNMAP_MDL)drv_resolve_enc(e_mum, sizeof(e_mum), 0x57);

    if (!g_core.MmCopyMem || !g_core.MmPhysRanges || !g_core.ExAlloc2 || !g_core.ExFreeTag ||
        !g_core.PsLookupProc || !g_core.PsProcBase || !g_core.PsProcPeb || !g_core.PsProcExit ||
        !g_core.ObRefByName || !g_core.pIoDriverObjectType || !g_core.pPsInitialSystemProcess ||
        !g_core.ZwCreateSec || !g_core.ZwMapSec || !g_core.ZwUnmapSec || !g_core.ZwCloseFn ||
        !g_core.KeDelayFn || !g_core.IoAllocMdl || !g_core.IoFreeMdlFn ||
        !g_core.MmProbeLock || !g_core.MmUnlockFn || !g_core.MmMapMdl || !g_core.MmUnmapMdl) {
        return 0;
    }
    g_core.ready = 1;
    return 1;
}

#ifndef DRV_EXT_ONLY
static int drv_ensure_kmap_apis(void) {
    if (g_kmap.ready) return 1;
    if (g_kmap.init_tried) return 0;
    g_kmap.init_tried = 1;

    static const uint8_t e_za[] = { 'Z'^0x31,'w'^0x31,'A'^0x31,'l'^0x31,'l'^0x31,'o'^0x31,'c'^0x31,'a'^0x31,'t'^0x31,'e'^0x31,'V'^0x31,'i'^0x31,'r'^0x31,'t'^0x31,'u'^0x31,'a'^0x31,'l'^0x31,'M'^0x31,'e'^0x31,'m'^0x31,'o'^0x31,'r'^0x31,'y'^0x31 };
    static const uint8_t e_zp[] = { 'Z'^0x32,'w'^0x32,'P'^0x32,'r'^0x32,'o'^0x32,'t'^0x32,'e'^0x32,'c'^0x32,'t'^0x32,'V'^0x32,'i'^0x32,'r'^0x32,'t'^0x32,'u'^0x32,'a'^0x32,'l'^0x32,'M'^0x32,'e'^0x32,'m'^0x32,'o'^0x32,'r'^0x32,'y'^0x32 };
    static const uint8_t e_zf[] = { 'Z'^0x33,'w'^0x33,'F'^0x33,'r'^0x33,'e'^0x33,'e'^0x33,'V'^0x33,'i'^0x33,'r'^0x33,'t'^0x33,'u'^0x33,'a'^0x33,'l'^0x33,'M'^0x33,'e'^0x33,'m'^0x33,'o'^0x33,'r'^0x33,'y'^0x33 };
    static const uint8_t e_ka[] = { 'K'^0x34,'e'^0x34,'S'^0x34,'t'^0x34,'a'^0x34,'c'^0x34,'k'^0x34,'A'^0x34,'t'^0x34,'t'^0x34,'a'^0x34,'c'^0x34,'h'^0x34,'P'^0x34,'r'^0x34,'o'^0x34,'c'^0x34,'e'^0x34,'s'^0x34,'s'^0x34 };
    static const uint8_t e_kd[] = { 'K'^0x35,'e'^0x35,'U'^0x35,'n'^0x35,'s'^0x35,'t'^0x35,'a'^0x35,'c'^0x35,'k'^0x35,'D'^0x35,'e'^0x35,'t'^0x35,'a'^0x35,'c'^0x35,'h'^0x35,'P'^0x35,'r'^0x35,'o'^0x35,'c'^0x35,'e'^0x35,'s'^0x35,'s'^0x35 };
    static const uint8_t e_pt[] = { 'P'^0x36,'s'^0x36,'L'^0x36,'o'^0x36,'o'^0x36,'k'^0x36,'u'^0x36,'p'^0x36,'T'^0x36,'h'^0x36,'r'^0x36,'e'^0x36,'a'^0x36,'d'^0x36,'B'^0x36,'y'^0x36,'T'^0x36,'h'^0x36,'r'^0x36,'e'^0x36,'a'^0x36,'d'^0x36,'I'^0x36,'d'^0x36 };
    static const uint8_t e_ps[] = { 'P'^0x37,'s'^0x37,'S'^0x37,'u'^0x37,'s'^0x37,'p'^0x37,'e'^0x37,'n'^0x37,'d'^0x37,'P'^0x37,'r'^0x37,'o'^0x37,'c'^0x37,'e'^0x37,'s'^0x37,'s'^0x37 };
    static const uint8_t e_pr[] = { 'P'^0x38,'s'^0x38,'R'^0x38,'e'^0x38,'s'^0x38,'u'^0x38,'m'^0x38,'e'^0x38,'P'^0x38,'r'^0x38,'o'^0x38,'c'^0x38,'e'^0x38,'s'^0x38,'s'^0x38 };
    static const uint8_t e_pg[] = { 'P'^0x39,'s'^0x39,'G'^0x39,'e'^0x39,'t'^0x39,'C'^0x39,'o'^0x39,'n'^0x39,'t'^0x39,'e'^0x39,'x'^0x39,'t'^0x39,'T'^0x39,'h'^0x39,'r'^0x39,'e'^0x39,'a'^0x39,'d'^0x39 };
    static const uint8_t e_px[] = { 'P'^0x3A,'s'^0x3A,'S'^0x3A,'e'^0x3A,'t'^0x3A,'C'^0x3A,'o'^0x3A,'n'^0x3A,'t'^0x3A,'e'^0x3A,'x'^0x3A,'t'^0x3A,'T'^0x3A,'h'^0x3A,'r'^0x3A,'e'^0x3A,'a'^0x3A,'d'^0x3A };
    static const uint8_t e_mc[] = { 'M'^0x3B,'m'^0x3B,'C'^0x3B,'o'^0x3B,'p'^0x3B,'y'^0x3B,'V'^0x3B,'i'^0x3B,'r'^0x3B,'t'^0x3B,'u'^0x3B,'a'^0x3B,'l'^0x3B,'M'^0x3B,'e'^0x3B,'m'^0x3B,'o'^0x3B,'r'^0x3B,'y'^0x3B };

    g_kmap.ZwAlloc        = (FN_ZW_ALLOC)drv_resolve_enc(e_za, sizeof(e_za), 0x31);
    g_kmap.ZwProtect      = (FN_ZW_PROTECT)drv_resolve_enc(e_zp, sizeof(e_zp), 0x32);
    g_kmap.ZwFree         = (FN_ZW_FREE)drv_resolve_enc(e_zf, sizeof(e_zf), 0x33);
    g_kmap.KeAttach       = (FN_KE_ATTACH)drv_resolve_enc(e_ka, sizeof(e_ka), 0x34);
    g_kmap.KeDetach       = (FN_KE_DETACH)drv_resolve_enc(e_kd, sizeof(e_kd), 0x35);
    g_kmap.PsLookupThread = (FN_PS_LOOKUP_THREAD)drv_resolve_enc(e_pt, sizeof(e_pt), 0x36);
    g_kmap.PsSuspend      = (FN_PS_SUSPEND)drv_resolve_enc(e_ps, sizeof(e_ps), 0x37);
    g_kmap.PsResume       = (FN_PS_RESUME)drv_resolve_enc(e_pr, sizeof(e_pr), 0x38);
    g_kmap.PsGetCtx       = (FN_PS_GET_CTX)drv_resolve_enc(e_pg, sizeof(e_pg), 0x39);
    g_kmap.PsSetCtx       = (FN_PS_SET_CTX)drv_resolve_enc(e_px, sizeof(e_px), 0x3A);
    g_kmap.MmCopyVm       = (FN_MM_COPY_VM)drv_resolve_enc(e_mc, sizeof(e_mc), 0x3B);
    g_kmap.ctx_buf        = g_core.ExAlloc2 ? (uint8_t*)g_core.ExAlloc2(POOL_FLAG_NON_PAGED, PAGE_SIZE, DRV_TAG_FILE) : NULL;

    if (!g_kmap.ZwAlloc || !g_kmap.ZwProtect || !g_kmap.ZwFree ||
        !g_kmap.KeAttach || !g_kmap.KeDetach ||
        !g_kmap.PsLookupThread || !g_kmap.PsSuspend || !g_kmap.PsResume ||
        !g_kmap.PsGetCtx || !g_kmap.PsSetCtx || !g_kmap.MmCopyVm || !g_kmap.ctx_buf) {
        return 0;
    }
    g_kmap.ready = 1;
    return 1;
}
#endif

/* ---- Mouse callback resolution & dispatch ---- */
static void drv_scan_dev_ext_for_mouse(PDEVICE_OBJECT hdev, PDRIVER_OBJECT cls_drv,
                                       ULONG_PTR cls_start, ULONG_PTR cls_end) {
    for (PDEVICE_OBJECT stack = hdev; stack && !g_mouse_cb; stack = stack->AttachedDevice) {
        const PUCHAR ext = (const PUCHAR)stack->DeviceExtension;
        if (!ext || !MmIsAddressValid((PVOID)ext)) continue;

        for (PDEVICE_OBJECT cdev = cls_drv->DeviceObject; cdev && !g_mouse_cb; cdev = cdev->NextDevice) {
            for (SIZE_T off = 0; off + 2 * sizeof(ULONG_PTR) <= 0x400; off += sizeof(ULONG_PTR)) {
                if (!MmIsAddressValid((PVOID)(ext + off + 2 * sizeof(ULONG_PTR) - 1))) break;
                const ULONG_PTR p0 = *(const ULONG_PTR*)(ext + off);
                const ULONG_PTR p1 = *(const ULONG_PTR*)(ext + off + sizeof(ULONG_PTR));
                if (p0 == (ULONG_PTR)cdev && p1 >= cls_start && p1 < cls_end) {
                    ObReferenceObject(cdev);
                    g_mouse_dev = cdev;
                    g_mouse_cb = (MOUSE_CLASS_SERVICE_CALLBACK)p1;
                    break;
                }
            }
        }
    }
}

static void drv_try_find_mouse_in_driver(const uint8_t* enc_hid, size_t enc_len, uint8_t key, PDRIVER_OBJECT cls_drv) {
    if (!g_core.ready || !g_core.pIoDriverObjectType || !*g_core.pIoDriverObjectType) return;
    WCHAR hid_buf[32];
    if (enc_len >= RTL_NUMBER_OF(hid_buf)) return;
    for (size_t i = 0; i < enc_len; ++i) hid_buf[i] = (WCHAR)(enc_hid[i] ^ key);
    hid_buf[enc_len] = 0;

    UNICODE_STRING u_hid;
    PDRIVER_OBJECT hid_drv = NULL;
    RtlInitUnicodeString(&u_hid, hid_buf);
    NTSTATUS st = g_core.ObRefByName(&u_hid, OBJ_CASE_INSENSITIVE, NULL, 0,
                                     *g_core.pIoDriverObjectType, KernelMode, NULL, (PVOID*)&hid_drv);
    drv_zero(hid_buf, sizeof(hid_buf));
    if (!NT_SUCCESS(st) || !hid_drv) {
        return;
    }

    const ULONG_PTR cls_start = (ULONG_PTR)cls_drv->DriverStart;
    const ULONG_PTR cls_end   = cls_start + (ULONG_PTR)cls_drv->DriverSize;

    for (PDEVICE_OBJECT hdev = hid_drv->DeviceObject; hdev && !g_mouse_cb; hdev = hdev->NextDevice) {
        drv_scan_dev_ext_for_mouse(hdev, cls_drv, cls_start, cls_end);
    }

    ObDereferenceObject(hid_drv);
}

static int drv_init_mouse(void) {
    if (g_mouse_dev && g_mouse_cb) {
        if (MmIsAddressValid(g_mouse_dev) && MmIsAddressValid((PVOID)g_mouse_cb))
            return 1;
        g_mouse_dev = NULL;
        g_mouse_cb = NULL;
    }
    const ULONGLONG now = KeQueryInterruptTime();
    if (now < g_mouse_retry_at) return 0;
    g_mouse_retry_at = now + 20000000ULL; /* 2.0s retry cooldown if mouse not present yet */
    if (!g_core.ready || !g_core.pIoDriverObjectType || !*g_core.pIoDriverObjectType) return 0;

    static const uint8_t e_cls[] = { '\\'^0x21,'D'^0x21,'r'^0x21,'i'^0x21,'v'^0x21,'e'^0x21,'r'^0x21,'\\'^0x21,'M'^0x21,'o'^0x21,'u'^0x21,'C'^0x21,'l'^0x21,'a'^0x21,'s'^0x21,'s'^0x21 };
    static const uint8_t e_hid[] = { '\\'^0x22,'D'^0x22,'r'^0x22,'i'^0x22,'v'^0x22,'e'^0x22,'r'^0x22,'\\'^0x22,'M'^0x22,'o'^0x22,'u'^0x22,'H'^0x22,'I'^0x22,'D'^0x22 };
    static const uint8_t e_i80[] = { '\\'^0x23,'D'^0x23,'r'^0x23,'i'^0x23,'v'^0x23,'e'^0x23,'r'^0x23,'\\'^0x23,'i'^0x23,'8'^0x23,'0'^0x23,'4'^0x23,'2'^0x23,'p'^0x23,'r'^0x23,'t'^0x23 };

    WCHAR cls_buf[32];
    for (size_t i = 0; i < sizeof(e_cls); ++i) cls_buf[i] = (WCHAR)(e_cls[i] ^ 0x21);
    cls_buf[sizeof(e_cls)] = 0;

    UNICODE_STRING u_cls;
    PDRIVER_OBJECT cls_drv = NULL;
    RtlInitUnicodeString(&u_cls, cls_buf);
    NTSTATUS st = g_core.ObRefByName(&u_cls, OBJ_CASE_INSENSITIVE, NULL, 0,
                                     *g_core.pIoDriverObjectType, KernelMode, NULL, (PVOID*)&cls_drv);
    drv_zero(cls_buf, sizeof(cls_buf));
    if (!NT_SUCCESS(st) || !cls_drv) {
        return 0;
    }

    drv_try_find_mouse_in_driver(e_hid, sizeof(e_hid), 0x22, cls_drv);
    if (!g_mouse_cb) drv_try_find_mouse_in_driver(e_i80, sizeof(e_i80), 0x23, cls_drv);
    if (!g_mouse_cb) {
        const ULONG_PTR cls_start = (ULONG_PTR)cls_drv->DriverStart;
        const ULONG_PTR cls_end   = cls_start + (ULONG_PTR)cls_drv->DriverSize;
        for (PDEVICE_OBJECT cdev = cls_drv->DeviceObject; cdev && !g_mouse_cb; cdev = cdev->NextDevice) {
            drv_scan_dev_ext_for_mouse(cdev, cls_drv, cls_start, cls_end);
        }
    }

    ObDereferenceObject(cls_drv);
    return (g_mouse_dev && g_mouse_cb) ? 1 : 0;
}

static int drv_move_mouse(LONG dx, LONG dy, USHORT button_flags) {
    if (!drv_init_mouse()) return 0;
    if (!MmIsAddressValid(g_mouse_dev) || !MmIsAddressValid((PVOID)g_mouse_cb)) {
        g_mouse_dev = NULL;
        g_mouse_cb = NULL;
        g_mouse_retry_at = 0;
        if (!drv_init_mouse()) return 0;
    }
    MOUSE_INPUT_DATA mid;
    drv_zero(&mid, sizeof(mid));
    mid.Flags = 0;
    mid.ButtonFlags = button_flags;
    mid.LastX = dx;
    mid.LastY = dy;
    ULONG consumed = 0;
    KIRQL old_irql;
    KeRaiseIrql(DISPATCH_LEVEL, &old_irql);
    g_mouse_cb(g_mouse_dev, &mid, &mid + 1, &consumed);
    KeLowerIrql(old_irql);
    return 1;
}

/* ---- Module walk in target PEB (zero attach) ---- */
static int drv_find_module(uint64_t cr3, uint64_t peb, const uint16_t* want_name,
                           uint64_t* out_base, uint32_t* out_size) {
    *out_base = 0;
    *out_size = 0;
    if (!cr3 || !peb || !want_name || want_name[0] == 0) return 0;

    uint64_t ldr = 0;
    if (!drv_read_target_va(cr3, peb + 0x18ULL, &ldr, sizeof(ldr)) || !drv_is_user_va(ldr))
        return 0;

    for (int mode = 0; mode < 4; ++mode) {
        const uint64_t head     = ldr + ((mode < 2) ? 0x10ULL : 0x20ULL); /* InLoadOrder (+0x10) then InMemoryOrder (+0x20) */
        const uint64_t adj      = (mode < 2) ? 0x00ULL : 0x10ULL;
        const uint64_t link_off = (mode & 1) ? 0x08ULL : 0x00ULL;
        uint64_t cur = 0;
        if (!drv_read_target_va(cr3, head + link_off, &cur, sizeof(cur)) || cur < 0x10000ULL)
            continue;
        for (uint32_t i = 0; i < 1024u; ++i) {
            if (cur == head || cur < 0x10000ULL) break;

            uint8_t entry[0x70];
            const uint64_t ldr_entry = cur - adj;
            if (!drv_read_target_va(cr3, ldr_entry, entry, sizeof(entry))) break;

            const uint64_t next = *(const uint64_t*)(ldr_entry ? (entry + adj + link_off) : entry);
            const uint64_t base = *(const uint64_t*)(entry + 0x30);
            const uint32_t sz   = *(const uint32_t*)(entry + 0x40);
            const uint16_t flen = *(const uint16_t*)(entry + 0x48);
            const uint64_t fbuf = *(const uint64_t*)(entry + 0x50);
            const uint16_t blen = *(const uint16_t*)(entry + 0x58);
            const uint64_t bbuf = *(const uint64_t*)(entry + 0x60);

            if (blen >= 2u && blen < 128u && bbuf >= 0x10000ULL) {
                uint16_t mod_chars[64];
                const size_t chars = (size_t)(blen / 2u);
                if (chars > 0 && chars < 64u &&
                    drv_read_target_va(cr3, bbuf, mod_chars, chars * sizeof(uint16_t))) {
                    if (drv_wcsicmp_n(mod_chars, chars, want_name, 64u)) {
                        *out_base = base;
                        *out_size = sz;
                        return 1;
                    }
                }
            }
            if (flen >= 2u && flen < 512u && fbuf >= 0x10000ULL) {
                uint16_t fchars[256];
                const size_t chars = (size_t)(flen / 2u);
                if (chars > 0 && chars < 256u &&
                    drv_read_target_va(cr3, fbuf, fchars, chars * sizeof(uint16_t))) {
                    if (drv_wcsicmp_ends(fchars, chars, want_name, 64u)) {
                        *out_base = base;
                        *out_size = sz;
                        return 1;
                    }
                }
            }
            cur = next;
        }
    }
    return 0;
}

typedef struct _DRV_UNLOADED_ENTRY {
    uint16_t Length;
    uint16_t MaximumLength;
    uint32_t Pad;
    uint64_t Buffer;
    uint64_t StartAddress;
    uint64_t EndAddress;
    uint64_t CurrentTime;
} DRV_UNLOADED_ENTRY;

static int drv_clean_unloaded(const DRV_CLEAN_UNLOADED_REQ* req) {
    if (!req || req->mm_unloaded_ptr < 0xFFFF800000000000ULL) return 0;
    if (!MmIsAddressValid((PVOID)(ULONG_PTR)req->mm_unloaded_ptr)) return 0;
    uint64_t arr_base = *(const volatile uint64_t*)(ULONG_PTR)req->mm_unloaded_ptr;
    if (arr_base < 0xFFFF800000000000ULL || !MmIsAddressValid((PVOID)(ULONG_PTR)arr_base)) return 0;

    DRV_UNLOADED_ENTRY* entries = (DRV_UNLOADED_ENTRY*)(ULONG_PTR)arr_base;
    if (!MmIsAddressValid(entries) || !MmIsAddressValid((PUCHAR)&entries[49] + sizeof(DRV_UNLOADED_ENTRY) - 1))
        return 0;

    volatile uint32_t* last_ptr = NULL;
    uint32_t last_idx = 0;
    int have_last = 0;
    if (req->mm_last_ptr >= 0xFFFF800000000000ULL && MmIsAddressValid((PVOID)(ULONG_PTR)req->mm_last_ptr)) {
        last_ptr = (volatile uint32_t*)(ULONG_PTR)req->mm_last_ptr;
        last_idx = *last_ptr;
        if (last_idx <= 50u) have_last = 1;
    }

    int wrapped = (entries[49].StartAddress != 0) ||
                  (have_last && entries[last_idx < 50u ? last_idx : 0].StartAddress != 0);
    uint32_t active_count = (have_last && !wrapped) ? last_idx : 50u;

    uint64_t free_bufs[8];
    uint16_t free_lens[8];
    uint32_t free_n = 0;

    for (uint32_t i = 0; i < active_count; ) {
        DRV_UNLOADED_ENTRY* e = &entries[i];

        int match = 0;
        if (req->start_addr && e->StartAddress) {
            uint64_t end = req->end_addr ? req->end_addr : (req->start_addr + 0x100000ULL);
            if (e->StartAddress >= req->start_addr && e->StartAddress < end)
                match = 1;
        }
        if (!match && e->Length >= 2 && e->Length <= 512 &&
            e->Buffer >= 0xFFFF800000000000ULL && MmIsAddressValid((PVOID)(ULONG_PTR)e->Buffer) &&
            MmIsAddressValid((PUCHAR)(ULONG_PTR)e->Buffer + e->Length - 1)) {
            if (drv_wcsicmp_ends((const uint16_t*)(ULONG_PTR)e->Buffer, e->Length / 2u, req->name, 64u))
                match = 1;
        }
        if (match) {
            if (free_n < 8u && e->Buffer >= 0xFFFF800000000000ULL &&
                MmIsAddressValid((PVOID)(ULONG_PTR)e->Buffer)) {
                free_bufs[free_n] = e->Buffer;
                free_lens[free_n] = e->Length;
                ++free_n;
            }
            if (!wrapped && i + 1u <= active_count) {
                for (uint32_t j = i; j + 1u < active_count; ++j) {
                    entries[j] = entries[j + 1u];
                }
                drv_zero(&entries[active_count - 1u], sizeof(entries[0]));
                --active_count;
                if (have_last && last_idx > 0u) --last_idx;
            } else {
                drv_zero(e, sizeof(*e));
                ++i;
            }
            continue;
        }
        ++i;
    }

    if (have_last && !wrapped && last_ptr) {
        *last_ptr = last_idx;
    }
    KeMemoryBarrier();

    for (uint32_t k = 0; k < free_n; ++k) {
        if (free_lens[k] > 0 && free_lens[k] <= 512 &&
            MmIsAddressValid((PUCHAR)(ULONG_PTR)free_bufs[k] + free_lens[k] - 1)) {
            drv_zero((PVOID)(ULONG_PTR)free_bufs[k], free_lens[k]);
        }
        if (g_core.ExFreeTag) g_core.ExFreeTag((PVOID)(ULONG_PTR)free_bufs[k], 0);
    }
    return 1;
}

#ifndef DRV_EXT_ONLY
static void drv_handle_vm_op(DRV_VM_REQ* req) {
    if (!drv_ensure_kmap_apis() || !drv_ensure_proc(req->pid)) {
        req->status = (int32_t)STATUS_UNSUCCESSFUL;
        return;
    }
    KAPC_STATE apc;
    drv_zero(&apc, sizeof(apc));
    g_kmap.KeAttach(g_cached_proc, &apc);

    PVOID base = (PVOID)(ULONG_PTR)req->address;
    SIZE_T sz = (SIZE_T)req->size;
    ULONG old_prot = 0;
    NTSTATUS st = STATUS_INVALID_PARAMETER;
    if (req->op == 0) {
        st = g_kmap.ZwAlloc((HANDLE)-1, &base, 0, &sz, MEM_COMMIT | MEM_RESERVE, req->protect);
    } else if (req->op == 1) {
        st = g_kmap.ZwProtect((HANDLE)-1, &base, &sz, req->protect, &old_prot);
    } else if (req->op == 2) {
        sz = 0;
        st = g_kmap.ZwFree((HANDLE)-1, &base, &sz, MEM_RELEASE);
    }
    g_kmap.KeDetach(&apc);

    req->address = (uint64_t)(ULONG_PTR)base;
    req->size = (uint64_t)sz;
    req->old_protect = old_prot;
    req->status = (int32_t)st;
}

static void drv_handle_hijack_call(DRV_HIJACK_REQ* req) {
    req->untouched = 0;
    req->status = (int32_t)STATUS_UNSUCCESSFUL;
    if (!drv_ensure_kmap_apis() || !drv_ensure_proc(req->pid)) return;

    PVOID target_ctx = (PVOID)(ULONG_PTR)(req->op == 0 ? req->user_ctx_orig : req->user_ctx_new);
    if (!target_ctx || (uint64_t)(ULONG_PTR)target_ctx < 0x10000ULL ||
        (uint64_t)(ULONG_PTR)target_ctx >= 0x00007FFFFFFFFFFFULL - 0x4D0ULL) {
        req->status = (int32_t)STATUS_INVALID_PARAMETER;
        return;
    }

    PETHREAD th = NULL;
    NTSTATUS st = g_kmap.PsLookupThread((HANDLE)(ULONG_PTR)req->tid, &th);
    if (!NT_SUCCESS(st) || !th) { req->status = (int32_t)st; return; }

    st = g_kmap.PsSuspend(g_cached_proc);
    if (!NT_SUCCESS(st)) {
        ObDereferenceObject(th);
        req->status = (int32_t)st;
        return;
    }

    PEPROCESS cur_proc = IoGetCurrentProcess();
    SIZE_T copied = 0;
    drv_zero(g_kmap.ctx_buf, 0x4D0u);
    *(uint32_t*)(g_kmap.ctx_buf + 0x30) = 0x00100001u; /* CONTEXT_AMD64 | CONTEXT_CONTROL */
    st = g_kmap.MmCopyVm(cur_proc, g_kmap.ctx_buf, g_cached_proc, target_ctx, 0x4D0u, KernelMode, &copied);
    if (NT_SUCCESS(st)) {
        KAPC_STATE apc;
        drv_zero(&apc, sizeof(apc));
        g_kmap.KeAttach(g_cached_proc, &apc);
        st = g_kmap.PsGetCtx(th, target_ctx, UserMode);
        g_kmap.KeDetach(&apc);
    }
    if (NT_SUCCESS(st)) {
        st = g_kmap.MmCopyVm(g_cached_proc, target_ctx, cur_proc, g_kmap.ctx_buf, 0x4D0u, KernelMode, &copied);
    }
    if (NT_SUCCESS(st)) {
        uint8_t* c = g_kmap.ctx_buf;
        if (req->op == 0) {
            uint16_t cs = *(uint16_t*)(c + 0x38);
            uint64_t orig_rsp = *(uint64_t*)(c + 0x98);
            uint64_t orig_rip = *(uint64_t*)(c + 0xF8);
            if (cs != 0x33 || orig_rsp < 0x10000ULL || orig_rsp >= 0x00007FFFFFFFFFFFULL ||
                orig_rip < 0x10000ULL || orig_rip >= 0x00007FFFFFFFFFFFULL) {
                st = STATUS_UNSUCCESSFUL;
            } else {
                req->out_orig_rip = orig_rip;
                req->out_orig_rsp = orig_rsp;
                st = g_kmap.MmCopyVm(cur_proc, &req->out_orig_rip, g_cached_proc,
                                     (PVOID)(ULONG_PTR)req->remote_saved_rip, 8, KernelMode, &copied);
                if (NT_SUCCESS(st)) {
                    *(uint64_t*)(c + 0xF8) = req->stub_rip;
                    st = g_kmap.MmCopyVm(cur_proc, c, g_cached_proc,
                                         (PVOID)(ULONG_PTR)req->user_ctx_new, 0x4D0u, KernelMode, &copied);
                    if (NT_SUCCESS(st)) {
                        KAPC_STATE apc;
                        drv_zero(&apc, sizeof(apc));
                        g_kmap.KeAttach(g_cached_proc, &apc);
                        st = g_kmap.PsSetCtx(th, (PVOID)(ULONG_PTR)req->user_ctx_new, UserMode);
                        g_kmap.KeDetach(&apc);
                    }
                }
            }
        } else if (req->op == 1) {
            uint64_t cur_rip = *(uint64_t*)(c + 0xF8);
            uint64_t cur_rsp = *(uint64_t*)(c + 0x98);
            uint64_t saved_orig_rip = 0, saved_orig_rsp = 0;
            g_kmap.MmCopyVm(g_cached_proc, (PVOID)(ULONG_PTR)(req->user_ctx_orig + 0xF8),
                            cur_proc, &saved_orig_rip, 8, KernelMode, &copied);
            g_kmap.MmCopyVm(g_cached_proc, (PVOID)(ULONG_PTR)(req->user_ctx_orig + 0x98),
                            cur_proc, &saved_orig_rsp, 8, KernelMode, &copied);
            req->out_orig_rip = cur_rip;
            req->out_orig_rsp = cur_rsp;
            if (cur_rip == req->stub_rip ||
                (saved_orig_rip != 0 && cur_rip == saved_orig_rip && cur_rsp == saved_orig_rsp)) {
                KAPC_STATE apc;
                drv_zero(&apc, sizeof(apc));
                g_kmap.KeAttach(g_cached_proc, &apc);
                st = g_kmap.PsSetCtx(th, (PVOID)(ULONG_PTR)req->user_ctx_orig, UserMode);
                g_kmap.KeDetach(&apc);
                req->untouched = NT_SUCCESS(st) ? 1u : 0u;
            } else {
                st = STATUS_SUCCESS;
            }
        } else {
            uint64_t cur_rip = *(uint64_t*)(c + 0xF8);
            uint64_t cur_rsp = *(uint64_t*)(c + 0x98);
            req->out_orig_rip = cur_rip;
            req->out_orig_rsp = cur_rsp;
            req->untouched = (cur_rip < req->stub_rip || cur_rip >= req->stub_rip + 0x1000ULL) ? 1u : 0u;
            st = STATUS_SUCCESS;
        }
    }

    g_kmap.PsResume(g_cached_proc);
    drv_zero(g_kmap.ctx_buf, 0x4D0u);
    ObDereferenceObject(th);
    req->status = (int32_t)st;
}
#endif

static int drv_scan_target_va(uint64_t cr3, DRV_SCAN_REQ* req) {
    if (!cr3 || !req || !req->pat_len || req->pat_len > 256u ||
        req->start < 0x10000ULL || req->length < req->pat_len ||
        req->length > 0x20000000ULL ||
        req->start > (0x00007FFFFFFFFFFFULL - req->length)) {
        return 0;
    }
    req->out_addr = 0;

    enum { SCAN_CHUNK = 0x10000u };
    const uint32_t plen = req->pat_len;
    const size_t overlap_cap = (plen > 1u) ? (size_t)(plen - 1u) : 0u;
    uint8_t* buf = (uint8_t*)g_core.ExAlloc2(POOL_FLAG_NON_PAGED, SCAN_CHUNK + 256u, DRV_TAG_MM);
    if (!buf) return 0;

    DRV_XLAT_CACHE cache;
    drv_xlat_init(&cache, cr3);

    uint64_t off = 0;
    size_t tail = 0;
    uint64_t tail_va = 0;
    int hit = 0;

    while (off < req->length && !hit) {
        const uint64_t cur = req->start + off;
        uint64_t span = 0;
        const uint64_t phys = drv_translate_va_cached(&cache, cur, NULL, &span);
        if (!phys || !span) {
            tail = 0;
            const uint64_t rem_page = 0x1000ULL - (cur & 0xFFFULL);
            const uint64_t rem_len = req->length - off;
            off += (rem_len < rem_page) ? rem_len : rem_page;
            continue;
        }

        uint64_t take64 = req->length - off;
        if (take64 > span) take64 = span;
        if (take64 > SCAN_CHUNK) take64 = SCAN_CHUNK;
        const size_t step = (size_t)take64;

        if (!drv_read_phys(phys, buf + tail, step)) {
            tail = 0;
            off += step;
            continue;
        }

        const uint64_t win_va = tail ? tail_va : cur;
        const size_t total = tail + step;
        if (total >= plen) {
            const uint8_t b0 = req->pattern[0];
            const int w0 = (req->mask[0] == '?');
            const size_t limit = total - plen;
            for (size_t i = 0; i <= limit; ++i) {
                if (!w0 && buf[i] != b0) continue;
                uint32_t k = 1;
                for (; k < plen; ++k) {
                    if (req->mask[k] != '?' && buf[i + k] != req->pattern[k]) break;
                }
                if (k == plen) {
                    req->out_addr = win_va + i;
                    hit = 1;
                    break;
                }
            }
        }

        if (!hit && overlap_cap > 0u) {
            const size_t keep = (total < overlap_cap) ? total : overlap_cap;
            if (keep > 0u) {
                drv_copy(buf, buf + (total - keep), keep);
                tail_va = win_va + (total - keep);
            }
            tail = keep;
        } else {
            tail = 0;
        }
        off += step;
    }

    drv_zero(buf, SCAN_CHUNK + 256u);
    g_core.ExFreeTag(buf, DRV_TAG_MM);
    return 1;
}

/* ---- Request Dispatcher (PASSIVE_LEVEL in System ExpWorkerThread) ---- */
static void drv_handle_request(void) {
    DRV_SHM* shm = g_shm;
    const uint32_t xmask = drv_session_xor(1);
    const LONG seq = shm->seq;
    const uint32_t op = shm->op ^ xmask;
    const uint32_t in_len = shm->in_len ^ xmask;

    int32_t status = (int32_t)STATUS_INVALID_PARAMETER;
    uint32_t handled = 0;

    if (in_len <= DRV_MAX_XFER) {
        if (in_len > 0) {
            drv_xor_payload(shm->data, in_len, xmask, (uint32_t)seq);
        }
        switch (op) {
        case DRV_OP_PING: {
            if (in_len >= sizeof(uint32_t)) {
                *(uint32_t*)shm->data = DRV_VERSION;
                handled = sizeof(uint32_t);
                status = (int32_t)STATUS_SUCCESS;
            }
            break;
        }
        case DRV_OP_PROC_INFO: {
            if (in_len >= sizeof(DRV_PROC_REQ)) {
                DRV_PROC_REQ req;
                drv_copy(&req, shm->data, sizeof(req));
                if (drv_is_user_va(req.probe_tm_va)) {
                    if (!drv_is_user_va(g_probe_tm_va)) drv_clear_bad_cr3s();
                    g_probe_tm_va = req.probe_tm_va;
                }
                if (drv_is_user_va(req.probe_ce_va)) g_probe_ce_va = req.probe_ce_va;
                uint64_t diag_base = 0, diag_peb = 0;
                uint32_t diag_src = 0;
                int ok_proc = 0;
                if (req.cr3_src == DRV_CR3_FORCE_RESCAN) {
                    const uint64_t prev_base = g_cached_base;
                    const uint64_t prev_peb  = g_cached_peb;
                    if (g_cached_proc && g_cached_pid == req.pid &&
                        g_core.PsProcExit(g_cached_proc) == STATUS_PENDING) {
                        const uint64_t prev_cr3 = g_cached_cr3;
                        const int min_score = drv_min_live_score();
                        if (prev_cr3 &&
                            drv_score_live_cr3(prev_cr3, g_cached_base, g_cached_peb, g_probe_tm_va, g_probe_ce_va) >= min_score) {
                            g_last_good_cr3 = prev_cr3;
                            g_last_live_chk_100ns = KeQueryInterruptTime();
                            g_consec_fails = 0;
                            g_scan_incomplete = 0;
                            ok_proc = 1;
                        } else {
                            int ksc = 0;
                            uint64_t fast_known = (g_known_cr3_count > 0)
                                ? drv_find_best_known_cr3(g_cached_base, g_cached_peb, prev_cr3, &ksc)
                                : 0;
                            if (fast_known) {
                                g_cached_cr3 = fast_known;
                                g_cached_cr3_src = 3u;
                                g_hint_cr3 = fast_known;
                                g_last_good_cr3 = fast_known;
                                g_last_live_chk_100ns = KeQueryInterruptTime();
                                g_consec_fails = 0;
                                g_scan_incomplete = 0;
                                ok_proc = 1;
                            } else {
                                if (!g_scan_incomplete) {
                                    g_cr3_scan_r = (g_last_found_r < 256u) ? g_last_found_r : 0u;
                                    g_cr3_scan_off = 0;
                                }
                                if (drv_recover_cr3(req.pid, 1)) {
                                    ok_proc = 1;
                                } else {
                                    diag_base = prev_base;
                                    diag_peb  = prev_peb;
                                    diag_src  = 4u;
                                }
                            }
                        }
                    } else {
                        drv_clear_proc_cache();
                        ok_proc = drv_ensure_proc_diag(req.pid, &diag_base, &diag_peb, &diag_src);
                    }
                } else {
                    ok_proc = drv_ensure_proc_diag(req.pid, &diag_base, &diag_peb, &diag_src);
                }
                if (ok_proc) {
                    req.image_base = g_cached_base;
                    req.peb = g_cached_peb;
                    req.cr3 = g_cached_cr3;
                    req.cr3_src = g_cached_cr3_src;
                } else {
                    req.image_base = diag_base;
                    req.peb = diag_peb;
                    req.cr3 = 0;
                    req.cr3_src = diag_src;
                    req.probe_tm_va = ((uint64_t)(g_diag_n_ranges & 0xFFu) << 48) |
                                      ((uint64_t)(g_cr3_scan_r & 0xFFu) << 40) |
                                      ((g_cr3_scan_off >> 20) & 0xFFFFFFFFFFULL);
                    req.probe_ce_va = ((uint64_t)g_diag_cands << 32) |
                                      ((uint64_t)(g_diag_wfail & 0xFFFFu) << 16) |
                                      ((uint64_t)(g_diag_scan_mb & 0xFFFFu));
                }
                drv_copy(shm->data, &req, sizeof(req));
                drv_zero(&req, sizeof(req));
                handled = sizeof(req);
                status = (int32_t)STATUS_SUCCESS;
            }
            break;
        }
        case DRV_OP_READ: {
            if (in_len >= sizeof(DRV_RW_REQ)) {
                DRV_RW_REQ req;
                drv_copy(&req, shm->data, sizeof(req));
                if (req.size > 0 && req.size <= DRV_MAX_XFER && drv_ensure_proc(req.pid)) {
                    if (g_cached_cr3 && drv_read_target_va(g_cached_cr3, req.address, shm->data, req.size)) {
                        g_consec_fails = 0;
                        handled = req.size;
                        status = (int32_t)STATUS_SUCCESS;
                    } else {
                        if (++g_consec_fails >= 4 &&
                            drv_maybe_heal_cached_cr3(req.pid, 1) &&
                            g_cached_cr3 &&
                            drv_read_target_va(g_cached_cr3, req.address, shm->data, req.size)) {
                            g_consec_fails = 0;
                            handled = req.size;
                            status = (int32_t)STATUS_SUCCESS;
                        } else if (g_consec_fails >= 8 &&
                                   drv_score_live_cr3(g_cached_cr3, g_cached_base, g_cached_peb, g_probe_tm_va, g_probe_ce_va) < drv_min_live_score() &&
                                   drv_recover_cr3(req.pid, 0) &&
                                   drv_read_target_va(g_cached_cr3, req.address, shm->data, req.size)) {
                            g_consec_fails = 0;
                            handled = req.size;
                            status = (int32_t)STATUS_SUCCESS;
                        } else {
                            status = (int32_t)STATUS_PARTIAL_COPY;
                        }
                    }
                } else {
                    status = (int32_t)STATUS_INVALID_ADDRESS;
                }
                drv_zero(&req, sizeof(req));
            }
            break;
        }
        case DRV_OP_READ_BATCH: {
            if (in_len >= sizeof(DRV_BATCH_REQ)) {
                DRV_BATCH_REQ req;
                drv_copy(&req, shm->data, sizeof(req));
                if (req.count > 0 && req.count <= DRV_MAX_BATCH && drv_ensure_proc(req.pid)) {
                    const uint32_t base_off = (uint32_t)sizeof(DRV_BATCH_REQ);
                    uint32_t cursor = base_off;
                    uint64_t ok_mask = 0;
                    DRV_XLAT_CACHE xlat;
                    drv_xlat_init(&xlat, g_cached_cr3);
                    for (uint32_t i = 0; i < req.count; ++i) {
                        const uint32_t sz = req.items[i].size;
                        if (!sz || sz > DRV_MAX_XFER || cursor > DRV_MAX_XFER || sz > (DRV_MAX_XFER - cursor)) {
                            req.items[i].data_offset = 0;
                            continue;
                        }
                        if (drv_read_target_va_cached(&xlat, req.items[i].address, shm->data + cursor, sz)) {
                            req.items[i].data_offset = cursor;
                            ok_mask |= (1ULL << i);
                            cursor += sz;
                        } else {
                            req.items[i].data_offset = 0;
                        }
                    }
                    if (ok_mask == 0ULL &&
                        ++g_consec_fails >= 4 &&
                        (drv_maybe_heal_cached_cr3(req.pid, 1) ||
                         (drv_score_live_cr3(g_cached_cr3, g_cached_base, g_cached_peb, g_probe_tm_va, g_probe_ce_va) < drv_min_live_score() &&
                          drv_recover_cr3(req.pid, 0)))) {
                        cursor = base_off;
                        drv_xlat_init(&xlat, g_cached_cr3);
                        for (uint32_t i = 0; i < req.count; ++i) {
                            const uint32_t sz = req.items[i].size;
                            if (!sz || sz > DRV_MAX_XFER || cursor > DRV_MAX_XFER || sz > (DRV_MAX_XFER - cursor)) {
                                req.items[i].data_offset = 0;
                                continue;
                            }
                            if (drv_read_target_va_cached(&xlat, req.items[i].address, shm->data + cursor, sz)) {
                                req.items[i].data_offset = cursor;
                                ok_mask |= (1ULL << i);
                                cursor += sz;
                            } else {
                                req.items[i].data_offset = 0;
                            }
                        }
                    }
                    if (ok_mask != 0ULL) g_consec_fails = 0;
                    req.ok_mask = ok_mask;
                    drv_copy(shm->data, &req, sizeof(req));
                    handled = cursor;
                    status = (int32_t)STATUS_SUCCESS;
                } else {
                    status = (int32_t)STATUS_INVALID_PARAMETER;
                }
                drv_zero(&req, sizeof(req));
            }
            break;
        }
        case DRV_OP_WRITE: {
            if (in_len > sizeof(DRV_RW_REQ)) {
                DRV_RW_REQ req;
                drv_copy(&req, shm->data, sizeof(req));
                if (req.size > 0 && req.size <= (in_len - (uint32_t)sizeof(DRV_RW_REQ)) &&
                    req.address >= 0x10000ULL && req.address < 0x00007FFFFFFFFFFFULL &&
                    drv_ensure_proc(req.pid)) {
                    if (drv_write_target_va(g_cached_cr3, req.address, shm->data + sizeof(DRV_RW_REQ), req.size)) {
                        g_consec_fails = 0;
                        handled = 0;
                        status = (int32_t)STATUS_SUCCESS;
                    } else if (!drv_verify_proc_cr3(g_cached_cr3, g_cached_base, g_cached_peb) &&
                               drv_recover_cr3(req.pid, 0) &&
                               drv_write_target_va(g_cached_cr3, req.address, shm->data + sizeof(DRV_RW_REQ), req.size)) {
                        g_consec_fails = 0;
                        handled = 0;
                        status = (int32_t)STATUS_SUCCESS;
#ifndef DRV_EXT_ONLY
                    } else if (drv_ensure_kmap_apis()) {
                        SIZE_T copied = 0;
                        NTSTATUS cp = g_kmap.MmCopyVm(IoGetCurrentProcess(), shm->data + sizeof(DRV_RW_REQ),
                                                     g_cached_proc, (PVOID)(ULONG_PTR)req.address,
                                                     req.size, KernelMode, &copied);
                        if (NT_SUCCESS(cp) && copied == req.size) {
                            handled = 0;
                            status = (int32_t)STATUS_SUCCESS;
                        } else {
                            status = (int32_t)(NT_SUCCESS(cp) ? STATUS_PARTIAL_COPY : cp);
                        }
#endif
                    } else {
                        status = (int32_t)STATUS_ACCESS_VIOLATION;
                    }
                } else {
                    status = (int32_t)STATUS_INVALID_ADDRESS;
                }
                drv_zero(&req, sizeof(req));
            }
            break;
        }
        case DRV_OP_MODULE: {
            if (in_len >= sizeof(DRV_MODULE_REQ)) {
                DRV_MODULE_REQ req;
                drv_copy(&req, shm->data, sizeof(req));
                req.name[63] = 0;
                if (drv_ensure_proc(req.pid)) {
                    int mod_ok = drv_find_module(g_cached_cr3, g_cached_peb, req.name, &req.base_address, &req.image_size);
                    if (!mod_ok) {
                        uint64_t k32_b = 0;
                        uint32_t k32_s = 0;
                        if (!drv_has_live_ldr(g_cached_cr3, g_cached_peb) ||
                            !drv_find_module(g_cached_cr3, g_cached_peb, L"kernel32.dll", &k32_b, &k32_s)) {
                            if (g_cached_cr3) drv_mark_bad_cr3(g_cached_cr3);
                            if (drv_recover_cr3(req.pid, 1)) {
                                mod_ok = drv_find_module(g_cached_cr3, g_cached_peb, req.name, &req.base_address, &req.image_size);
                            }
                        }
                    }
                    if (mod_ok) {
                        drv_copy(shm->data, &req, sizeof(req));
                        handled = sizeof(req);
                        status = (int32_t)STATUS_SUCCESS;
                    } else {
                        status = (int32_t)STATUS_NOT_FOUND;
                    }
                } else {
                    status = (int32_t)STATUS_NOT_FOUND;
                }
                drv_zero(&req, sizeof(req));
            }
            break;
        }
        case DRV_OP_MOUSE: {
            if (in_len >= sizeof(DRV_MOUSE_REQ)) {
                DRV_MOUSE_REQ req;
                drv_copy(&req, shm->data, sizeof(req));
                if (drv_move_mouse(req.dx, req.dy, req.button_flags)) {
                    status = (int32_t)STATUS_SUCCESS;
                } else {
                    status = (int32_t)STATUS_UNSUCCESSFUL;
                }
                drv_zero(&req, sizeof(req));
            }
            break;
        }
        case DRV_OP_QUERY_REGION: {
            /* Walk target page tables physically with zero ObOpenObjectByPointer/handle exposure. */
            if (in_len >= sizeof(DRV_REGION_REQ)) {
                DRV_REGION_REQ req;
                drv_copy(&req, shm->data, sizeof(req));
                if (drv_ensure_proc(req.pid)) {
                    drv_query_va_pte(g_cached_cr3, req.address, &req);
                    drv_copy(shm->data, &req, sizeof(req));
                    handled = sizeof(req);
                    status = (int32_t)STATUS_SUCCESS;
                } else {
                    status = (int32_t)STATUS_NOT_FOUND;
                }
                drv_zero(&req, sizeof(req));
            }
            break;
        }
        case DRV_OP_CLEAN_UNLOADED: {
            if (in_len >= sizeof(DRV_CLEAN_UNLOADED_REQ)) {
                DRV_CLEAN_UNLOADED_REQ req;
                drv_copy(&req, shm->data, sizeof(req));
                req.name[63] = 0;
                status = drv_clean_unloaded(&req) ? (int32_t)STATUS_SUCCESS : (int32_t)STATUS_UNSUCCESSFUL;
                drv_zero(&req, sizeof(req));
            }
            break;
        }
#ifndef DRV_EXT_ONLY
        case DRV_OP_VM_OP: {
            if (in_len >= sizeof(DRV_VM_REQ)) {
                DRV_VM_REQ req;
                drv_copy(&req, shm->data, sizeof(req));
                drv_handle_vm_op(&req);
                drv_copy(shm->data, &req, sizeof(req));
                handled = sizeof(req);
                status = (int32_t)req.status;
                drv_zero(&req, sizeof(req));
            }
            break;
        }
        case DRV_OP_HIJACK_CALL: {
            if (in_len >= sizeof(DRV_HIJACK_REQ)) {
                DRV_HIJACK_REQ req;
                drv_copy(&req, shm->data, sizeof(req));
                drv_handle_hijack_call(&req);
                drv_copy(shm->data, &req, sizeof(req));
                handled = sizeof(req);
                status = (int32_t)req.status;
                drv_zero(&req, sizeof(req));
            }
            break;
        }
#endif
        case DRV_OP_SCAN: {
            if (in_len >= sizeof(DRV_SCAN_REQ)) {
                DRV_SCAN_REQ req;
                drv_copy(&req, shm->data, sizeof(req));
                if (drv_ensure_proc(req.pid)) {
                    int ok = drv_scan_target_va(g_cached_cr3, &req);
                    if (ok && !req.out_addr &&
                        !drv_verify_proc_cr3(g_cached_cr3, g_cached_base, g_cached_peb) &&
                        drv_recover_cr3(req.pid, 0)) {
                        ok = drv_scan_target_va(g_cached_cr3, &req);
                    }
                    if (ok) {
                        drv_copy(shm->data, &req, sizeof(req));
                        handled = sizeof(req);
                        status = (int32_t)STATUS_SUCCESS;
                    } else {
                        status = (int32_t)STATUS_INVALID_PARAMETER;
                    }
                } else {
                    status = (int32_t)STATUS_NOT_FOUND;
                }
                drv_zero(&req, sizeof(req));
            }
            break;
        }
        case DRV_OP_UNLOAD: {
            InterlockedExchange(&g_unloading, 1);
            status = (int32_t)STATUS_SUCCESS;
            break;
        }
        default:
            status = (int32_t)STATUS_NOT_IMPLEMENTED;
            break;
        }

        if (handled < in_len) {
            drv_zero(shm->data + handled, in_len - handled);
        }
        if (handled > 0 && handled <= DRV_MAX_XFER) {
            drv_xor_payload(shm->data, handled, xmask, (uint32_t)seq ^ 0xA5A55A5Au);
        }
    }

    shm->handled = handled ^ xmask;
    shm->status = (int32_t)((uint32_t)status ^ xmask);
    KeMemoryBarrier();
    shm->seq_out = seq;
}

/* ---- Threadless WorkItem Poller (zero KTIMER / zero KDPC in kernel lists) ---- */
static __declspec(noinline) FN_MM_FREE_INDEP drv_run_work_cycle(void) {
    const ULONGLONG burst_100ns = 1200ULL; /* 120 us spin burst before yielding */
    drv_zero(&g_init_work, sizeof(g_init_work));

    for (;;) {
        if (InterlockedCompareExchange(&g_unloading, 0, 0)) break;

        ULONGLONG last_active = KeQueryInterruptTime();
        int did_work = 0;
        for (;;) {
            if (InterlockedCompareExchange(&g_unloading, 0, 0)) break;
            if (g_shm && g_shm->seq != g_shm->seq_out) {
                drv_handle_request();
                did_work = 1;
                if (InterlockedCompareExchange(&g_unloading, 0, 0)) break;
                last_active = KeQueryInterruptTime();
            } else {
                if (KeQueryInterruptTime() - last_active >= burst_100ns)
                    break;
                YieldProcessor();
            }
        }
        if (InterlockedCompareExchange(&g_unloading, 0, 0)) break;

        if (did_work) {
            InterlockedExchange(&g_idle_polls, 0);
            /* Background CR3 liveness guard between client frames */
            if (g_cached_proc && g_cached_cr3 && drv_is_user_va(g_probe_tm_va)) {
                drv_maybe_heal_cached_cr3(g_cached_pid, 0);
            }
        } else {
            const LONG polls = InterlockedIncrement(&g_idle_polls);
            if (polls == 2000) {
                drv_clear_proc_cache();
            } else if (polls < 30 && g_cached_proc && g_cached_cr3 && drv_is_user_va(g_probe_tm_va)) {
                drv_maybe_heal_cached_cr3(g_cached_pid, 0);
            }
            const LONGLONG j = (LONGLONG)(__rdtsc() & 0x7FFu);
            LARGE_INTEGER due;
            due.QuadPart = (polls > 600) ? (-240000LL - (j * 45LL)) :
                           ((polls > 160) ? (-48000LL - (j * 12LL)) :
                           ((polls > 40) ? (-9500LL - (j * 3LL)) : (-2400LL - j)));
            g_core.KeDelayFn(KernelMode, FALSE, &due);
        }
    }

    if (InterlockedCompareExchange(&g_unloading, 0, 0)) {
        DRV_SHM* shm_to_wipe = g_shm;
        if (shm_to_wipe) {
            shm_to_wipe->magic = 0;
            shm_to_wipe->version = 0;
            shm_to_wipe->handled = 0;
            shm_to_wipe->status = 0;
            KeMemoryBarrier();
            shm_to_wipe->seq_out = shm_to_wipe->seq;
            drv_zero(shm_to_wipe->data, sizeof(shm_to_wipe->data));
        }

        if (g_sec_mdl) {
            if (g_shm && g_core.MmUnmapMdl) {
                g_core.MmUnmapMdl(g_shm, g_sec_mdl);
            }
            if (g_core.MmUnlockFn) g_core.MmUnlockFn(g_sec_mdl);
            if (g_core.IoFreeMdlFn) g_core.IoFreeMdlFn(g_sec_mdl);
            g_sec_mdl = NULL;
        }
        g_shm = NULL;
        if (g_sec_view && g_core.ZwUnmapSec) {
            g_core.ZwUnmapSec(ZwCurrentProcess(), g_sec_view);
            g_sec_view = NULL;
        }
        if (g_sec_handle && g_core.ZwCloseFn) {
            g_core.ZwCloseFn(g_sec_handle);
            g_sec_handle = NULL;
        }
        if (g_write_mdl) {
            if (g_core.IoFreeMdlFn) g_core.IoFreeMdlFn(g_write_mdl);
            g_write_mdl = NULL;
        }
        if (g_cached_proc) {
            ObDereferenceObject(g_cached_proc);
            g_cached_proc = NULL;
        }
#ifndef DRV_EXT_ONLY
        if (g_kmap.ctx_buf) {
            drv_zero(g_kmap.ctx_buf, PAGE_SIZE);
            if (g_core.ExFreeTag) g_core.ExFreeTag(g_kmap.ctx_buf, DRV_TAG_FILE);
            g_kmap.ctx_buf = NULL;
        }
#endif

        g_cached_pid = 0;
        g_cached_base = 0;
        g_cached_peb = 0;
        g_cached_cr3 = 0;
        g_cached_cr3_src = 0;
        g_hint_pid = 0;
        g_hint_cr3 = 0;
        g_consec_fails = 0;
        g_last_scan_100ns = 0;
        g_cr3_scan_r = 0;
        g_cr3_scan_off = 0;
        if (g_mouse_dev && MmIsAddressValid(g_mouse_dev)) {
            ObDereferenceObject(g_mouse_dev);
        }
        g_mouse_dev = NULL;
        g_mouse_cb = NULL;
        g_mouse_retry_at = 0;
#ifndef DRV_EXT_ONLY
        drv_zero(&g_kmap, sizeof(g_kmap));
#endif
        drv_zero(&g_core, sizeof(g_core));

        g_unload_base = g_self_base;
        g_unload_size = (g_self_size + 0xFFFull) & ~0xFFFull;
        FN_MM_FREE_INDEP fn = g_mm_free_fn;
        g_self_base = NULL;
        g_self_size = 0;
        g_mm_free_fn = NULL;
        if (fn && (ULONG_PTR)fn >= 0xFFFF800000000000ULL && MmIsAddressValid((PVOID)fn)) {
            return fn;
        }
        return NULL;
    }
    return NULL;
}

static VOID drv_work_routine(_In_ PVOID ctx) {
    UNREFERENCED_PARAMETER(ctx);
    FN_MM_FREE_INDEP free_fn = drv_run_work_cycle();
    PVOID base = g_unload_base;
    SIZE_T size = g_unload_size;
    g_unload_base = NULL;
    g_unload_size = 0;
    if (!free_fn || !base || !size) return;
    /* Final tail expression emits jmp so MmFreeIndependentPages returns to ExpWorkerThread. */
    free_fn(base, size);
}

static VOID drv_init_routine(_In_ PVOID ctx) {
    UNREFERENCED_PARAMETER(ctx);
    if (!drv_ensure_core_apis()) return;

    SECURITY_DESCRIPTOR sd;
    UCHAR acl_buf[256];
    PACL dacl = (PACL)acl_buf;
    int acl_ready = 0;
    if (!NT_SUCCESS(RtlCreateSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION)))
        return;
    if (SeExports && SeExports->SeLocalSystemSid && SeExports->SeAliasAdminsSid &&
        NT_SUCCESS(RtlCreateAcl(dacl, sizeof(acl_buf), ACL_REVISION)) &&
        NT_SUCCESS(RtlAddAccessAllowedAce(dacl, ACL_REVISION, SECTION_ALL_ACCESS, SeExports->SeLocalSystemSid)) &&
        NT_SUCCESS(RtlAddAccessAllowedAce(dacl, ACL_REVISION, SECTION_ALL_ACCESS, SeExports->SeAliasAdminsSid))) {
        acl_ready = NT_SUCCESS(RtlSetDaclSecurityDescriptor(&sd, TRUE, dacl, FALSE));
    }
    if (!acl_ready && !NT_SUCCESS(RtlSetDaclSecurityDescriptor(&sd, TRUE, NULL, FALSE)))
        return;

    WCHAR sec_buf[96];
    drv_zero(sec_buf, sizeof(sec_buf));
    drv_decode_section_name((uint16_t*)sec_buf, 1);

    UNICODE_STRING sec_name;
    RtlInitUnicodeString(&sec_name, sec_buf);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &sec_name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, &sd);

    LARGE_INTEGER max_size;
    max_size.QuadPart = (LONGLONG)((sizeof(DRV_SHM) + 0x4FFFull) & ~0x3FFFull);

    NTSTATUS st = g_core.ZwCreateSec(
        &g_sec_handle,
        SECTION_ALL_ACCESS,
        &oa,
        &max_size,
        PAGE_READWRITE,
        SEC_COMMIT,
        NULL);
    drv_zero(sec_buf, sizeof(sec_buf));
    drv_zero(acl_buf, sizeof(acl_buf));
    drv_zero(&sd, sizeof(sd));
    if (!NT_SUCCESS(st) || !g_sec_handle)
        return;

    SIZE_T view_size = (SIZE_T)max_size.QuadPart;
    st = g_core.ZwMapSec(
        g_sec_handle,
        ZwCurrentProcess(),
        &g_sec_view,
        0,
        view_size,
        NULL,
        &view_size,
        ViewUnmap,
        0,
        PAGE_READWRITE);
    if (!NT_SUCCESS(st) || !g_sec_view) {
        g_core.ZwCloseFn(g_sec_handle);
        g_sec_handle = NULL;
        return;
    }

    drv_zero(g_sec_view, (size_t)max_size.QuadPart);

    g_sec_mdl = g_core.IoAllocMdl(g_sec_view, (ULONG)max_size.QuadPart, FALSE, FALSE, NULL);
    if (!g_sec_mdl) {
        g_core.ZwUnmapSec(ZwCurrentProcess(), g_sec_view);
        g_core.ZwCloseFn(g_sec_handle);
        g_sec_view = NULL;
        g_sec_handle = NULL;
        return;
    }

    g_core.MmProbeLock(g_sec_mdl, KernelMode, IoModifyAccess);
    g_shm = (DRV_SHM*)((g_sec_mdl->MdlFlags & (MDL_MAPPED_TO_SYSTEM_VA | MDL_SOURCE_IS_NONPAGED_POOL))
        ? g_sec_mdl->MappedSystemVa
        : g_core.MmMapMdl(g_sec_mdl, KernelMode, MmCached, NULL, FALSE, NormalPagePriority | MdlMappingNoExecute));
    if (!g_shm) {
        g_core.MmUnlockFn(g_sec_mdl);
        g_core.IoFreeMdlFn(g_sec_mdl);
        g_core.ZwUnmapSec(ZwCurrentProcess(), g_sec_view);
        g_core.ZwCloseFn(g_sec_handle);
        g_sec_mdl = NULL;
        g_sec_view = NULL;
        g_sec_handle = NULL;
        return;
    }

    /* Drop the PID 4 user-mode VAD view immediately once locked/mapped in system space. */
    g_core.ZwUnmapSec(ZwCurrentProcess(), g_sec_view);
    g_sec_view = NULL;

    g_write_mdl = g_core.IoAllocMdl(NULL, PAGE_SIZE, FALSE, FALSE, NULL);

    drv_zero(g_shm, sizeof(DRV_SHM));
    g_shm->version = DRV_VERSION ^ drv_session_xor(1);

    KeMemoryBarrier();
    g_shm->magic = (int32_t)drv_session_magic(1);

    ExInitializeWorkItem(&g_work, drv_work_routine, NULL);
    ExQueueWorkItem(&g_work, DelayedWorkQueue);
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);
    if (DriverObject && MmIsAddressValid(DriverObject)) {
        const PUCHAR raw = (const PUCHAR)DriverObject;
        g_self_base = *(PVOID const*)(raw + 0x18);
        g_self_size = (SIZE_T)(*(const uint32_t*)(raw + 0x20));
        g_mm_free_fn = *(const FN_MM_FREE_INDEP*)(raw + 0x28);
        *(PVOID*)((PUCHAR)DriverObject + 0x18) = NULL;
        *(uint32_t*)((PUCHAR)DriverObject + 0x20) = 0;
        *(PVOID*)((PUCHAR)DriverObject + 0x28) = NULL;
    }

    ExInitializeWorkItem(&g_init_work, drv_init_routine, NULL);
    ExQueueWorkItem(&g_init_work, DelayedWorkQueue);
    return STATUS_SUCCESS;
}
