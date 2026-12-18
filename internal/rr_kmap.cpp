/* rr_kmap.cpp - Kernel-assisted PE64 manual mapper for EAC-protected targets.
 *
 * Uses LnvMSRIO.sys (KernelMemory/ProcessMemory) + SebwettKM (rr_read/rr_write)
 * to allocate and protect target virtual memory via KeStackAttachProcess +
 * ZwAllocateVirtualMemory/ZwProtectVirtualMemory, and invokes entry points via
 * atomic PsSuspendProcess + PsGetContextThread/PsSetContextThread +
 * PsResumeProcess with zero privileged usermode handles and zero NtCreateThreadEx.
 */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "definitions.h"
#include <tlhelp32.h>
#include <intrin.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <vector>

#include "kernel_memory.h"
#include "process_memory.h"
#include "mapper_lib.h"
#include "stealth.h"
#include "internal/rr_vault.h"

extern "C" {
#include "internal/rr_kmap.h"
#include "memory/rr_mem.h"
}

#define KMAP_MAX_FILE   (64u * 1024u * 1024u)
#define KMAP_MAX_IMAGE  (256u * 1024u * 1024u)
#define KMAP_MAX_THUNKS 65536
#define KMAP_RW_CHUNK   32768u

/* Verify x64 CONTEXT offsets relied upon by the kernel hijack stub. */
static_assert(sizeof(CONTEXT) == 0x4D0, "unexpected x64 CONTEXT size");
static_assert(offsetof(CONTEXT, ContextFlags) == 0x30, "unexpected ContextFlags offset");
static_assert(offsetof(CONTEXT, SegCs) == 0x38, "unexpected SegCs offset");
static_assert(offsetof(CONTEXT, Rsp) == 0x98, "unexpected Rsp offset");
static_assert(offsetof(CONTEXT, Rip) == 0xF8, "unexpected Rip offset");

#pragma pack(push, 8)
struct K_VM_CTX {
    uint64_t fn_PsLookupProcessByProcessId; /* +0x00 */
    uint64_t fn_KeStackAttachProcess;       /* +0x08 */
    uint64_t fn_KeUnstackDetachProcess;     /* +0x10 */
    uint64_t fn_ObfDereferenceObject;       /* +0x18 */
    uint64_t fn_ZwAllocateVirtualMemory;    /* +0x20 */
    uint64_t fn_ZwProtectVirtualMemory;     /* +0x28 */
    uint64_t fn_ZwFreeVirtualMemory;        /* +0x30 */
    uint64_t pid;                           /* +0x38 */
    uint64_t base_addr;                     /* +0x40 */
    uint64_t region_size;                   /* +0x48 */
    uint32_t op;                            /* +0x50 (0=alloc,1=protect,2=free) */
    uint32_t prot;                          /* +0x54 */
    uint32_t old_prot;                      /* +0x58 */
    int32_t  status;                        /* +0x5C */
    uint64_t eprocess;                      /* +0x60 */
    uint8_t  apc_state[0x40];               /* +0x68 */
};

struct K_HIJACK_CTX {
    uint64_t fn_PsLookupProcessByProcessId; /* +0x00 */
    uint64_t fn_PsLookupThreadByThreadId;   /* +0x08 */
    uint64_t fn_PsSuspendProcess;           /* +0x10 */
    uint64_t fn_PsResumeProcess;            /* +0x18 */
    uint64_t fn_PsGetContextThread;         /* +0x20 */
    uint64_t fn_PsSetContextThread;         /* +0x28 */
    uint64_t fn_ObfDereferenceObject;       /* +0x30 */
    uint64_t fn_IoGetCurrentProcess;        /* +0x38 */
    uint64_t fn_MmCopyVirtualMemory;        /* +0x40 */
    uint64_t pid;                           /* +0x48 */
    uint64_t tid;                           /* +0x50 */
    uint64_t user_ctx_orig;                 /* +0x58 */
    uint64_t user_ctx_new;                  /* +0x60 */
    uint64_t target_stub_rip;               /* +0x68 */
    uint64_t remote_saved_rip_addr;         /* +0x70 */
    uint64_t out_orig_rip;                  /* +0x78 */
    uint64_t out_orig_rsp;                  /* +0x80 */
    uint32_t op;                            /* +0x88 (0=hijack, 1=check+restore) */
    uint32_t out_untouched;                 /* +0x8C */
    int32_t  status;                        /* +0x90 */
    uint32_t pad0;                          /* +0x94 */
    uint64_t eprocess;                      /* +0x98 */
    uint64_t ethread;                       /* +0xA0 */
    uint64_t cur_eprocess;                  /* +0xA8 */
    uint64_t bytes_copied;                  /* +0xB0 */
    uint64_t pad1;                          /* +0xB8 */
    CONTEXT  ctx_buf;                       /* +0xC0 */
};
struct K_COPY_CTX {
    uint64_t fn_PsLookupProcessByProcessId; /* +0x00 */
    uint64_t fn_ObfDereferenceObject;       /* +0x08 */
    uint64_t fn_IoGetCurrentProcess;        /* +0x10 */
    uint64_t fn_MmCopyVirtualMemory;        /* +0x18 */
    uint64_t pid;                           /* +0x20 */
    uint64_t local_addr;                    /* +0x28 */
    uint64_t remote_addr;                   /* +0x30 */
    uint64_t size;                          /* +0x38 */
    uint32_t is_write;                      /* +0x40 */
    int32_t  status;                        /* +0x44 */
    uint64_t target_eprocess;               /* +0x48 */
    uint64_t cur_eprocess;                  /* +0x50 */
    uint64_t bytes_copied;                  /* +0x58 */
};
#pragma pack(pop)

/* Assembled with ml64 from position-independent kernel stubs (0 relocations).
 * k_vm_op starts at +0x000, k_hijack_op at +0x0B3, k_copy_op at +0x319. */
static const uint8_t kKernelStubs[914] = {
    0x53, 0x48, 0x83, 0xec, 0x40, 0x48, 0x8b, 0xd9, 0x48, 0x8b, 0x4b, 0x38,
    0x48, 0x8d, 0x53, 0x60, 0xff, 0x13, 0x89, 0x43, 0x5c, 0x85, 0xc0, 0x0f,
    0x88, 0x90, 0x00, 0x00, 0x00, 0x48, 0x8b, 0x4b, 0x60, 0x48, 0x8d, 0x53,
    0x68, 0xff, 0x53, 0x08, 0x8b, 0x43, 0x50, 0x83, 0xf8, 0x00, 0x75, 0x26,
    0x48, 0xc7, 0xc1, 0xff, 0xff, 0xff, 0xff, 0x48, 0x8d, 0x53, 0x40, 0x45,
    0x33, 0xc0, 0x4c, 0x8d, 0x4b, 0x48, 0xc7, 0x44, 0x24, 0x20, 0x00, 0x30,
    0x00, 0x00, 0x8b, 0x43, 0x54, 0x89, 0x44, 0x24, 0x28, 0xff, 0x53, 0x20,
    0xeb, 0x43, 0x83, 0xf8, 0x01, 0x75, 0x21, 0x48, 0xc7, 0xc1, 0xff, 0xff,
    0xff, 0xff, 0x48, 0x8d, 0x53, 0x40, 0x4c, 0x8d, 0x43, 0x48, 0x44, 0x8b,
    0x4b, 0x54, 0x48, 0x8d, 0x43, 0x58, 0x48, 0x89, 0x44, 0x24, 0x20, 0xff,
    0x53, 0x28, 0xeb, 0x1d, 0x48, 0x83, 0x63, 0x48, 0x00, 0x48, 0xc7, 0xc1,
    0xff, 0xff, 0xff, 0xff, 0x48, 0x8d, 0x53, 0x40, 0x4c, 0x8d, 0x43, 0x48,
    0x41, 0xb9, 0x00, 0x80, 0x00, 0x00, 0xff, 0x53, 0x30, 0x89, 0x43, 0x5c,
    0x48, 0x8d, 0x4b, 0x68, 0xff, 0x53, 0x10, 0x48, 0x8b, 0x4b, 0x60, 0xff,
    0x53, 0x18, 0x8b, 0x43, 0x5c, 0x48, 0x83, 0xc4, 0x40, 0x5b, 0xc3, 0x53,
    0x56, 0x57, 0x48, 0x83, 0xec, 0x50, 0x48, 0x8b, 0xd9, 0x83, 0xa3, 0x8c,
    0x00, 0x00, 0x00, 0x00, 0x48, 0x8b, 0x4b, 0x48, 0x48, 0x8d, 0x93, 0x98,
    0x00, 0x00, 0x00, 0xff, 0x13, 0x85, 0xc0, 0x0f, 0x88, 0x32, 0x02, 0x00,
    0x00, 0x48, 0x8b, 0x4b, 0x50, 0x48, 0x8d, 0x93, 0xa0, 0x00, 0x00, 0x00,
    0xff, 0x53, 0x08, 0x85, 0xc0, 0x0f, 0x88, 0x06, 0x02, 0x00, 0x00, 0x48,
    0x8b, 0x8b, 0x98, 0x00, 0x00, 0x00, 0xff, 0x53, 0x10, 0x85, 0xc0, 0x0f,
    0x88, 0xde, 0x01, 0x00, 0x00, 0xff, 0x53, 0x38, 0x48, 0x89, 0x83, 0xa8,
    0x00, 0x00, 0x00, 0x48, 0x8b, 0x73, 0x58, 0x83, 0xbb, 0x88, 0x00, 0x00,
    0x00, 0x00, 0x74, 0x04, 0x48, 0x8b, 0x73, 0x60, 0x48, 0x8b, 0x8b, 0xa0,
    0x00, 0x00, 0x00, 0x48, 0x8b, 0xd6, 0x41, 0xb8, 0x01, 0x00, 0x00, 0x00,
    0xff, 0x53, 0x20, 0x85, 0xc0, 0x0f, 0x88, 0x92, 0x01, 0x00, 0x00, 0x48,
    0x8b, 0x8b, 0xa8, 0x00, 0x00, 0x00, 0x48, 0x8b, 0xd6, 0x4c, 0x8b, 0x83,
    0xa8, 0x00, 0x00, 0x00, 0x4c, 0x8d, 0x8b, 0xc0, 0x00, 0x00, 0x00, 0x48,
    0xc7, 0x44, 0x24, 0x20, 0xd0, 0x04, 0x00, 0x00, 0x48, 0xc7, 0x44, 0x24,
    0x28, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x83, 0xb0, 0x00, 0x00, 0x00,
    0x48, 0x89, 0x44, 0x24, 0x30, 0xff, 0x53, 0x40, 0x85, 0xc0, 0x0f, 0x88,
    0x51, 0x01, 0x00, 0x00, 0x83, 0xbb, 0x88, 0x00, 0x00, 0x00, 0x00, 0x0f,
    0x85, 0x0e, 0x01, 0x00, 0x00, 0x0f, 0xb7, 0x83, 0xf8, 0x00, 0x00, 0x00,
    0x66, 0x83, 0xf8, 0x33, 0x0f, 0x85, 0x2e, 0x01, 0x00, 0x00, 0x48, 0x8b,
    0x83, 0xb8, 0x01, 0x00, 0x00, 0x48, 0xc7, 0xc2, 0x00, 0x00, 0x01, 0x00,
    0x48, 0x3b, 0xc2, 0x0f, 0x82, 0x17, 0x01, 0x00, 0x00, 0x48, 0xba, 0xff,
    0xff, 0xff, 0xff, 0xff, 0x7f, 0x00, 0x00, 0x48, 0x3b, 0xc2, 0x0f, 0x83,
    0x04, 0x01, 0x00, 0x00, 0x48, 0x8b, 0x8b, 0x58, 0x01, 0x00, 0x00, 0x48,
    0xc7, 0xc2, 0x00, 0x00, 0x01, 0x00, 0x48, 0x3b, 0xca, 0x0f, 0x82, 0xed,
    0x00, 0x00, 0x00, 0x48, 0xba, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x00,
    0x00, 0x48, 0x3b, 0xca, 0x0f, 0x83, 0xda, 0x00, 0x00, 0x00, 0x48, 0x89,
    0x43, 0x78, 0x48, 0x89, 0x8b, 0x80, 0x00, 0x00, 0x00, 0x48, 0x8b, 0x8b,
    0xa8, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x53, 0x78, 0x4c, 0x8b, 0x83, 0x98,
    0x00, 0x00, 0x00, 0x4c, 0x8b, 0x4b, 0x70, 0x48, 0xc7, 0x44, 0x24, 0x20,
    0x08, 0x00, 0x00, 0x00, 0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00,
    0x00, 0x48, 0x8d, 0x83, 0xb0, 0x00, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24,
    0x30, 0xff, 0x53, 0x40, 0x85, 0xc0, 0x0f, 0x88, 0x95, 0x00, 0x00, 0x00,
    0x48, 0x8b, 0x43, 0x68, 0x48, 0x89, 0x83, 0xb8, 0x01, 0x00, 0x00, 0x48,
    0x8b, 0x8b, 0xa8, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x93, 0xc0, 0x00, 0x00,
    0x00, 0x4c, 0x8b, 0x83, 0xa8, 0x00, 0x00, 0x00, 0x4c, 0x8b, 0x4b, 0x60,
    0x48, 0xc7, 0x44, 0x24, 0x20, 0xd0, 0x04, 0x00, 0x00, 0x48, 0xc7, 0x44,
    0x24, 0x28, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x83, 0xb0, 0x00, 0x00,
    0x00, 0x48, 0x89, 0x44, 0x24, 0x30, 0xff, 0x53, 0x40, 0x85, 0xc0, 0x78,
    0x4c, 0x48, 0x8b, 0x8b, 0xa0, 0x00, 0x00, 0x00, 0x48, 0x8b, 0x53, 0x60,
    0x41, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xff, 0x53, 0x28, 0xeb, 0x36, 0x48,
    0x8b, 0x83, 0xb8, 0x01, 0x00, 0x00, 0x48, 0x3b, 0x43, 0x68, 0x75, 0x20,
    0xc7, 0x83, 0x8c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x48, 0x8b,
    0x8b, 0xa0, 0x00, 0x00, 0x00, 0x48, 0x8b, 0x53, 0x58, 0x41, 0xb8, 0x01,
    0x00, 0x00, 0x00, 0xff, 0x53, 0x28, 0xeb, 0x09, 0x33, 0xc0, 0xeb, 0x05,
    0xb8, 0x01, 0x00, 0x00, 0xc0, 0x89, 0x83, 0x90, 0x00, 0x00, 0x00, 0x48,
    0x8b, 0x8b, 0x98, 0x00, 0x00, 0x00, 0xff, 0x53, 0x18, 0x8b, 0x83, 0x90,
    0x00, 0x00, 0x00, 0x89, 0x83, 0x90, 0x00, 0x00, 0x00, 0x48, 0x8b, 0x8b,
    0xa0, 0x00, 0x00, 0x00, 0xff, 0x53, 0x30, 0x8b, 0x83, 0x90, 0x00, 0x00,
    0x00, 0x89, 0x83, 0x90, 0x00, 0x00, 0x00, 0x48, 0x8b, 0x8b, 0x98, 0x00,
    0x00, 0x00, 0xff, 0x53, 0x30, 0x8b, 0x83, 0x90, 0x00, 0x00, 0x00, 0x89,
    0x83, 0x90, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x50, 0x5f, 0x5e, 0x5b,
    0xc3, 0x53, 0x48, 0x83, 0xec, 0x40, 0x48, 0x8b, 0xd9, 0x48, 0x8b, 0x4b,
    0x20, 0x48, 0x8d, 0x53, 0x48, 0xff, 0x13, 0x85, 0xc0, 0x78, 0x5a, 0xff,
    0x53, 0x10, 0x48, 0x89, 0x43, 0x50, 0x83, 0x7b, 0x40, 0x00, 0x74, 0x12,
    0x48, 0x8b, 0x4b, 0x50, 0x48, 0x8b, 0x53, 0x28, 0x4c, 0x8b, 0x43, 0x48,
    0x4c, 0x8b, 0x4b, 0x30, 0xeb, 0x10, 0x48, 0x8b, 0x4b, 0x48, 0x48, 0x8b,
    0x53, 0x30, 0x4c, 0x8b, 0x43, 0x50, 0x4c, 0x8b, 0x4b, 0x28, 0x48, 0x8b,
    0x43, 0x38, 0x48, 0x89, 0x44, 0x24, 0x20, 0x48, 0xc7, 0x44, 0x24, 0x28,
    0x00, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x43, 0x58, 0x48, 0x89, 0x44, 0x24,
    0x30, 0xff, 0x53, 0x18, 0x89, 0x43, 0x44, 0x48, 0x8b, 0x4b, 0x48, 0xff,
    0x53, 0x08, 0x8b, 0x43, 0x44, 0x89, 0x43, 0x44, 0x48, 0x83, 0xc4, 0x40,
    0x5b, 0xc3
};
static constexpr uint64_t kVmOpOffset = 0x000;
static constexpr uint64_t kHijackOpOffset = 0x0B3;
static constexpr uint64_t kCopyOpOffset = 0x319;

struct HIJACK_STATE {
    uint64_t ret_val;
    volatile uint32_t done;
    uint32_t pad;
};

struct MOD_NAME {
    char name[64];
    uint64_t remote_base;
};

static uint64_t g_hint_vt_rva = 0;
static uint64_t g_hint_sec_rva = 0;
static uint32_t g_hint_hwnd_off = 0;

static uint32_t g_sess_auth = 0;
static int64_t  g_sess_expiry = 0;
static char     g_sess_label[24] = {};
#pragma pack(push, 1)
struct RR_KMAP_MON_DATA {
    char url[200];
    char dc_id[32];
    char dc_user[48];
    char key_tag[16];
    char anchor[65];
    char hw_fp[65];
    char sess_tok[134];
};
#pragma pack(pop)
static RR_KMAP_MON_DATA g_mon_data = {};

extern "C" void rr_kmap_set_dxgi_hint(uint64_t vt_rva, uint64_t sec_rva, uint32_t hwnd_off) {
    g_hint_vt_rva = vt_rva;
    g_hint_sec_rva = sec_rva;
    g_hint_hwnd_off = hwnd_off;
}

extern "C" void rr_kmap_set_session_hint(int64_t expiry_unix, const char* label) {
    g_sess_auth = 1;
    g_sess_expiry = expiry_unix;
    memset(g_sess_label, 0, sizeof(g_sess_label));
    if (label && *label) _snprintf_s(g_sess_label, sizeof(g_sess_label), _TRUNCATE, "%s", label);
    else _snprintf_s(g_sess_label, sizeof(g_sess_label), _TRUNCATE, "Active");
}

extern "C" void rr_kmap_set_monitor_url(const char* url) {
    memset(g_mon_data.url, 0, sizeof(g_mon_data.url));
    if (!url || !*url) return;
    while (*url == ' ' || *url == '\t' || *url == '\r' || *url == '\n') ++url;
    size_t len = strlen(url);
    while (len > 0 && (url[len - 1] == ' ' || url[len - 1] == '\t' || url[len - 1] == '\r' || url[len - 1] == '\n')) --len;
    if (len >= sizeof(g_mon_data.url)) len = sizeof(g_mon_data.url) - 1;
    if (len > 0) {
        memcpy(g_mon_data.url, url, len);
        g_mon_data.url[len] = 0;
    }
}

extern "C" void rr_kmap_set_monitor_ctx(const char* dc_id, const char* dc_user, const char* key_tag,
                                        const char* anchor, const char* hw_fp, const char* sess_tok) {
    auto copy_trim = [](char* dst, size_t cap, const char* src) {
        memset(dst, 0, cap);
        if (src && *src) _snprintf_s(dst, cap, _TRUNCATE, "%s", src);
    };
    copy_trim(g_mon_data.dc_id, sizeof(g_mon_data.dc_id), dc_id);
    copy_trim(g_mon_data.dc_user, sizeof(g_mon_data.dc_user), dc_user);
    copy_trim(g_mon_data.key_tag, sizeof(g_mon_data.key_tag), key_tag);
    copy_trim(g_mon_data.anchor, sizeof(g_mon_data.anchor), anchor);
    copy_trim(g_mon_data.hw_fp, sizeof(g_mon_data.hw_fp), hw_fp);
    copy_trim(g_mon_data.sess_tok, sizeof(g_mon_data.sess_tok), sess_tok);
}

static bool patch_dxgi_hint_local(BYTE* image, const IMAGE_NT_HEADERS64* nt, DWORD image_size,
                                  uint32_t pdata_rva, uint32_t pdata_count) {
    static const uint64_t kHintMagic = (0xE17C39A48D52B60FULL ^ 0xA31954E2C1B8732FULL) ^ 0xA31954E2C1B8732FULL;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if ((sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) ||
            !(sec[i].Characteristics & IMAGE_SCN_MEM_READ) ||
            !(sec[i].Characteristics & IMAGE_SCN_MEM_WRITE)) continue;
        const DWORD va = sec[i].VirtualAddress;
        const DWORD vsz = sec[i].Misc.VirtualSize;
        if (va >= image_size || vsz < 40) continue;
        const DWORD limit = (va + vsz <= image_size) ? (va + vsz - 40) : (image_size - 40);
        for (DWORD off = va; off <= limit; off += 8) {
            uint64_t val = 0;
            memcpy(&val, image + off, 8);
            if (val == kHintMagic) {
                memcpy(image + off + 8, &g_hint_vt_rva, 8);
                memcpy(image + off + 16, &g_hint_sec_rva, 8);
                memcpy(image + off + 24, &g_hint_hwnd_off, 4);
                memcpy(image + off + 28, &pdata_rva, 4);
                memcpy(image + off + 32, &pdata_count, 4);
                const uint32_t done = (pdata_rva && pdata_count) ? 1u : 0u;
                memcpy(image + off + 36, &done, 4);
                return done != 0;
            }
        }
    }
    return false;
}

static uint64_t rr_session_mix64(uint64_t x) {
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

static uint64_t rr_compute_session_seal(uint64_t nonce, uint64_t base, uint32_t pid,
                                        int64_t expiry, uint32_t pdata_rva, uint32_t pdata_count,
                                        const char* label) {
    uint64_t h = 0x7E3B59C182D4A60FULL ^ rr_session_mix64(nonce ^ 0xA24BAED4963EE407ULL);
    h = rr_session_mix64(h ^ base);
    h = rr_session_mix64(h ^ ((uint64_t)pid * 0x9E3779B97F4A7C15ULL));
    h = rr_session_mix64(h ^ (uint64_t)expiry);
    h = rr_session_mix64(h ^ (((uint64_t)pdata_rva << 32) | (uint64_t)pdata_count));
    if (label) {
        for (int i = 0; i < 24 && label[i]; ++i)
            h = rr_session_mix64(h ^ ((uint64_t)(unsigned char)label[i] << ((i & 7) * 8)));
    }
    return h;
}

static void patch_session_stamp_local(BYTE* image, const IMAGE_NT_HEADERS64* nt, DWORD image_size,
                                      uint64_t remote_base, uint32_t pid,
                                      uint32_t pdata_rva, uint32_t pdata_count) {
    static const uint64_t kSessMagic = 0x9D4A7C2E1B83F651ULL;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if ((sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) ||
            !(sec[i].Characteristics & IMAGE_SCN_MEM_READ) ||
            !(sec[i].Characteristics & IMAGE_SCN_MEM_WRITE)) continue;
        const DWORD va = sec[i].VirtualAddress;
        const DWORD vsz = sec[i].Misc.VirtualSize;
        if (va >= image_size || vsz < 64) continue;
        const DWORD limit = (va + vsz <= image_size) ? (va + vsz - 64) : (image_size - 64);
        for (DWORD off = va; off <= limit; off += 8) {
            uint64_t val = 0;
            memcpy(&val, image + off, 8);
            if (val == kSessMagic) {
                uint64_t nonce = ((uint64_t)GetTickCount64() << 24) ^ __rdtsc() ^ remote_base ^ 0xA55A5AA5C33C3CC3ULL;
                if (!nonce) nonce = 0x123456789ABCDEF1ULL;
                uint64_t seal = rr_compute_session_seal(nonce, remote_base, pid, g_sess_expiry,
                                                        pdata_rva, pdata_count, g_sess_label);
                uint32_t auth = g_sess_auth ? 1u : 0u;
                memcpy(image + off + 8, &nonce, 8);
                memcpy(image + off + 16, &seal, 8);
                memcpy(image + off + 24, &g_sess_expiry, 8);
                memcpy(image + off + 32, g_sess_label, 24);
                memcpy(image + off + 56, &auth, 4);
                g_sess_auth = 0;
                g_sess_expiry = 0;
                SecureZeroMemory(g_sess_label, sizeof(g_sess_label));
                return;
            }
        }
    }
}

static void patch_monitor_stamp_local(BYTE* image, const IMAGE_NT_HEADERS64* nt, DWORD image_size) {
    static const uint64_t kMonMagic = 0xB82F64D917A3E509ULL;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if ((sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) ||
            !(sec[i].Characteristics & IMAGE_SCN_MEM_READ) ||
            !(sec[i].Characteristics & IMAGE_SCN_MEM_WRITE)) continue;
        const DWORD va = sec[i].VirtualAddress;
        const DWORD vsz = sec[i].Misc.VirtualSize;
        const DWORD stamp_sz = (DWORD)(8 + sizeof(g_mon_data));
        if (va >= image_size || vsz < stamp_sz) continue;
        const DWORD limit = (va + vsz <= image_size) ? (va + vsz - stamp_sz) : (image_size - stamp_sz);
        for (DWORD off = va; off <= limit; off += 8) {
            uint64_t val = 0;
            memcpy(&val, image + off, 8);
            if (val == kMonMagic) {
                memcpy(image + off + 8, &g_mon_data, sizeof(g_mon_data));
                SecureZeroMemory(&g_mon_data, sizeof(g_mon_data));
                return;
            }
        }
    }
}

static bool kmap_log_enabled() {
    static LONG cached = -1;
    LONG v = InterlockedCompareExchange(&cached, -1, -1);
    if (v < 0) {
        char buf[8]{};
        v = GetEnvironmentVariableA("RR_LOG", buf, (DWORD)sizeof(buf)) > 0 ? 1 : 0;
        InterlockedExchange(&cached, v);
    }
    return v != 0;
}

static void kmap_trace(const char* fmt, ...) {
    if (!kmap_log_enabled()) return;
    FILE* f = fopen("map_trace.log", "a");
    if (!f) return;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}

static int kmap_fail(char* err, size_t cap, const char* fmt, ...) {
    if (err && cap) {
        va_list ap;
        va_start(ap, fmt);
        _vsnprintf_s(err, cap, _TRUNCATE, fmt, ap);
        va_end(ap);
    }
    kmap_trace("FAIL: %s", err && *err ? err : "unknown");
    return 0;
}

static bool plausible_va(uint64_t v) {
    return v >= 0x10000ULL && v < 0x00007FFFFFFFFFFFULL;
}

struct KMAP_CTX {
    uint32_t pid = 0;
    bool coredrv_active = false;
    bool mapper_active = false;
    uint64_t k_sc = 0;
    bool k_sc_guarded = false;
    uint64_t k_vm_ctx = 0;
    uint64_t k_hj_ctx = 0;
    bool k_ctx_guarded = false;
    void* user_ctx_page = nullptr;

    K_VM_CTX vm_tpl{};
    K_HIJACK_CTX hj_tpl{};
    K_COPY_CTX cp_tpl{};

    ~KMAP_CTX() {
        if (user_ctx_page) {
            VirtualFree(user_ctx_page, 0, MEM_RELEASE);
            user_ctx_page = nullptr;
        }
        if (mapper_active) {
            if (k_vm_ctx) {
                if (k_ctx_guarded) KernelMemory::FreeGuardedRegion(k_vm_ctx, 0x1000);
                else Stealth::ZeroAndFree(k_vm_ctx, 0x200);
                k_vm_ctx = 0;
            }
            if (k_hj_ctx) {
                if (k_ctx_guarded) KernelMemory::FreeGuardedRegion(k_hj_ctx, 0x1000);
                else Stealth::ZeroAndFree(k_hj_ctx, 0x1000);
                k_hj_ctx = 0;
            }
            if (k_sc) {
                if (k_sc_guarded) KernelMemory::FreeGuardedRegion(k_sc, 0x1000);
                else Stealth::ZeroAndFree(k_sc, 0x400);
                k_sc = 0;
            }
            MapperCleanup();
            mapper_active = false;
        }
    }
};

static bool kmap_vm_copy(KMAP_CTX& k, uint64_t remote_addr, void* local_buf,
                         size_t size, bool is_write) {
    if (!size) return true;
    const size_t kMaxChunk = 0x100000u; /* 1 MiB per MmCopyVirtualMemory batch */
    uint8_t* ptr = static_cast<uint8_t*>(local_buf);
    size_t off = 0;
    while (off < size) {
        size_t chunk = (size - off) > kMaxChunk ? kMaxChunk : (size - off);
        K_COPY_CTX ctx = k.cp_tpl;
        ctx.pid = k.pid;
        ctx.local_addr = reinterpret_cast<uint64_t>(ptr + off);
        ctx.remote_addr = remote_addr + off;
        ctx.size = chunk;
        ctx.is_write = is_write ? 1u : 0u;
        ctx.status = 0;
        if (!KernelMemory::WriteToPool(k.k_vm_ctx, &ctx, sizeof(ctx))) return false;
        int32_t ret = -1;
        if (!KernelMemory::CallKernelFunction(&ret, k.k_sc + kCopyOpOffset, k.k_vm_ctx)) {
            return false;
        }
        K_COPY_CTX out_ctx{};
        if (!KernelMemory::ReadFromPool(k.k_vm_ctx, &out_ctx, sizeof(out_ctx))) return false;
        if (out_ctx.status < 0 || out_ctx.bytes_copied != chunk) {
            kmap_trace("kmap_vm_copy(%s) off=0x%zX sz=0x%zX status=0x%08X copied=0x%llX",
                       is_write ? "wr" : "rd", off, chunk, (unsigned)out_ctx.status,
                       (unsigned long long)out_ctx.bytes_copied);
            return false;
        }
        off += chunk;
    }
    return true;
}

static bool kmap_rd(KMAP_CTX& k, uint64_t addr, void* out, size_t n) {
    if (!n) return true;
    uint8_t* dst = static_cast<uint8_t*>(out);
    if ((k.coredrv_active || g_rr_pid == k.pid) && rr_drv_ready()) {
        if (g_rr_pid != k.pid) g_rr_pid = k.pid;
        size_t off = 0;
        bool ok = true;
        while (off < n) {
            size_t chunk = (n - off) > KMAP_RW_CHUNK ? KMAP_RW_CHUNK : (n - off);
            if (!rr_read(addr + off, dst + off, chunk)) {
                ok = false;
                break;
            }
            off += chunk;
        }
        if (ok) return true;
        if (k.coredrv_active) return false;
    }
    return kmap_vm_copy(k, addr, out, n, false);
}

static bool kmap_wr(KMAP_CTX& k, uint64_t addr, const void* in, size_t n) {
    if (!n) return true;
    if (k.coredrv_active && rr_drv_ready()) {
        if (g_rr_pid != k.pid) g_rr_pid = k.pid;
        const uint8_t* src = static_cast<const uint8_t*>(in);
        size_t off = 0;
        while (off < n) {
            size_t chunk = (n - off) > KMAP_RW_CHUNK ? KMAP_RW_CHUNK : (n - off);
            if (!rr_write(addr + off, src + off, chunk)) return false;
            off += chunk;
        }
        return true;
    }
    return kmap_vm_copy(k, addr, const_cast<void*>(in), n, true);
}

static uint32_t kmap_rd32(KMAP_CTX& k, uint64_t addr) {
    uint32_t v = 0;
    return kmap_rd(k, addr, &v, sizeof(v)) ? v : 0;
}

static uint64_t kmap_rd64(KMAP_CTX& k, uint64_t addr) {
    uint64_t v = 0;
    return kmap_rd(k, addr, &v, sizeof(v)) ? v : 0;
}

static bool kmap_vm_alloc(KMAP_CTX& k, uint64_t preferred, uint64_t size, uint32_t prot,
                          uint64_t& out_addr, int32_t& out_status) {
    if (k.coredrv_active) {
        uint64_t addr = preferred;
        uint64_t sz = size;
        uint32_t old_prot = 0;
        int32_t st = -1;
        int ok = rr_drv_vm_op(k.pid, 0u, &addr, &sz, prot, &old_prot, &st);
        out_status = st;
        out_addr = addr;
        return ok && st >= 0 && out_addr != 0;
    }
    K_VM_CTX ctx = k.vm_tpl;
    ctx.pid = k.pid;
    ctx.base_addr = preferred;
    ctx.region_size = size;
    ctx.op = 0;
    ctx.prot = prot;
    ctx.old_prot = 0;
    ctx.status = 0;
    if (!KernelMemory::WriteToPool(k.k_vm_ctx, &ctx, sizeof(ctx))) return false;
    int32_t ret = -1;
    if (!KernelMemory::CallKernelFunction(&ret, k.k_sc + kVmOpOffset, k.k_vm_ctx)) return false;
    K_VM_CTX out_ctx{};
    if (!KernelMemory::ReadFromPool(k.k_vm_ctx, &out_ctx, sizeof(out_ctx))) return false;
    out_status = out_ctx.status;
    out_addr = out_ctx.base_addr;
    return out_status >= 0 && out_addr != 0;
}

static bool kmap_vm_protect(KMAP_CTX& k, uint64_t addr, uint64_t size, uint32_t prot,
                            int32_t& out_status) {
    if (k.coredrv_active) {
        uint64_t a = addr;
        uint64_t sz = size;
        uint32_t old_prot = 0;
        int32_t st = -1;
        int ok = rr_drv_vm_op(k.pid, 1u, &a, &sz, prot, &old_prot, &st);
        out_status = st;
        return ok && st >= 0;
    }
    K_VM_CTX ctx = k.vm_tpl;
    ctx.pid = k.pid;
    ctx.base_addr = addr;
    ctx.region_size = size;
    ctx.op = 1;
    ctx.prot = prot;
    ctx.old_prot = 0;
    ctx.status = 0;
    if (!KernelMemory::WriteToPool(k.k_vm_ctx, &ctx, sizeof(ctx))) return false;
    int32_t ret = -1;
    if (!KernelMemory::CallKernelFunction(&ret, k.k_sc + kVmOpOffset, k.k_vm_ctx)) return false;
    K_VM_CTX out_ctx{};
    if (!KernelMemory::ReadFromPool(k.k_vm_ctx, &out_ctx, sizeof(out_ctx))) return false;
    out_status = out_ctx.status;
    return out_status >= 0;
}

static void kmap_vm_free(KMAP_CTX& k, uint64_t addr) {
    if (!addr) return;
    if (k.coredrv_active) {
        uint64_t a = addr;
        uint64_t sz = 0;
        uint32_t old_prot = 0;
        int32_t st = 0;
        rr_drv_vm_op(k.pid, 2u, &a, &sz, 0u, &old_prot, &st);
        return;
    }
    if (!k.mapper_active) return;
    K_VM_CTX ctx = k.vm_tpl;
    ctx.pid = k.pid;
    ctx.base_addr = addr;
    ctx.region_size = 0;
    ctx.op = 2;
    ctx.prot = 0;
    ctx.status = 0;
    if (!KernelMemory::WriteToPool(k.k_vm_ctx, &ctx, sizeof(ctx))) return;
    int32_t ret = -1;
    KernelMemory::CallKernelFunction(&ret, k.k_sc + kVmOpOffset, k.k_vm_ctx);
}

static bool init_kernel_ctx(KMAP_CTX& k, uint32_t pid, const wchar_t* driver_path,
                            char* err, size_t err_cap) {
    k.pid = pid;
    /* Prefer already-mapped CoreDrv.sys so BYOVD driver never loads while target is live. */
    if (rr_drv_probe()) {
        if (!rr_drv_ready()) rr_drv_open();
        if (rr_drv_ready()) {
            g_rr_pid = pid;
            k.coredrv_active = true;
            k.user_ctx_page = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (!k.user_ctx_page) {
                kmap_fail(err, err_cap, "rr_kmap: VirtualAlloc(user_ctx_page) failed");
                return false;
            }
            return true;
        }
    }
    int init_rc = MapperInit(driver_path);
    if (init_rc != MAPPER_OK) {
        kmap_fail(err, err_cap, "rr_kmap: MapperInit(%ls) failed (rc=%d, Win32 %lu)",
                  driver_path ? driver_path : L"", init_rc, (unsigned long)GetLastError());
        return false;
    }
    k.mapper_active = true;

    struct { const char* name; uint64_t* dst; } imports[] = {
        { "PsLookupProcessByProcessId", &k.vm_tpl.fn_PsLookupProcessByProcessId },
        { "KeStackAttachProcess",       &k.vm_tpl.fn_KeStackAttachProcess },
        { "KeUnstackDetachProcess",     &k.vm_tpl.fn_KeUnstackDetachProcess },
        { "ObfDereferenceObject",       &k.vm_tpl.fn_ObfDereferenceObject },
        { "ZwAllocateVirtualMemory",    &k.vm_tpl.fn_ZwAllocateVirtualMemory },
        { "ZwProtectVirtualMemory",     &k.vm_tpl.fn_ZwProtectVirtualMemory },
        { "ZwFreeVirtualMemory",        &k.vm_tpl.fn_ZwFreeVirtualMemory },
        { "PsLookupThreadByThreadId",   &k.hj_tpl.fn_PsLookupThreadByThreadId },
        { "PsSuspendProcess",           &k.hj_tpl.fn_PsSuspendProcess },
        { "PsResumeProcess",            &k.hj_tpl.fn_PsResumeProcess },
        { "PsGetContextThread",         &k.hj_tpl.fn_PsGetContextThread },
        { "PsSetContextThread",         &k.hj_tpl.fn_PsSetContextThread },
        { "IoGetCurrentProcess",        &k.hj_tpl.fn_IoGetCurrentProcess },
        { "MmCopyVirtualMemory",        &k.hj_tpl.fn_MmCopyVirtualMemory },
    };
    for (const auto& imp : imports) {
        uint64_t addr = KernelMemory::GetKernelExport(imp.name);
        if (!addr) {
            kmap_fail(err, err_cap, "rr_kmap: missing ntoskrnl export %s", imp.name);
            return false;
        }
        *imp.dst = addr;
    }
    k.hj_tpl.fn_PsLookupProcessByProcessId = k.vm_tpl.fn_PsLookupProcessByProcessId;
    k.hj_tpl.fn_ObfDereferenceObject       = k.vm_tpl.fn_ObfDereferenceObject;

    k.cp_tpl.fn_PsLookupProcessByProcessId = k.vm_tpl.fn_PsLookupProcessByProcessId;
    k.cp_tpl.fn_ObfDereferenceObject       = k.vm_tpl.fn_ObfDereferenceObject;
    k.cp_tpl.fn_IoGetCurrentProcess        = k.hj_tpl.fn_IoGetCurrentProcess;
    k.cp_tpl.fn_MmCopyVirtualMemory        = k.hj_tpl.fn_MmCopyVirtualMemory;

    k.user_ctx_page = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!k.user_ctx_page) {
        kmap_fail(err, err_cap, "rr_kmap: VirtualAlloc(user_ctx_page) failed");
        return false;
    }

    k.k_sc = KernelMemory::AllocateGuardedRegion(0x1000);
    if (k.k_sc) {
        if (KernelMemory::WriteToPool(k.k_sc, kKernelStubs, sizeof(kKernelStubs)) &&
            KernelMemory::SetGuardedProtection(k.k_sc, 0x1000, 0x20 /*PAGE_EXECUTE_READ*/)) {
            k.k_sc_guarded = true;
        } else {
            KernelMemory::FreeGuardedRegion(k.k_sc, 0x1000);
            k.k_sc = 0;
        }
    }
    if (!k.k_sc) {
        k.k_sc = KernelMemory::AllocatePool(0x400);
        if (!k.k_sc || !KernelMemory::MakeExecutable(k.k_sc, 0x400) ||
            !KernelMemory::WriteToPool(k.k_sc, kKernelStubs, sizeof(kKernelStubs))) {
            kmap_fail(err, err_cap, "rr_kmap: failed to stage executable kernel pool stub");
            return false;
        }
        KernelMemory::SetGuardedProtection(k.k_sc, 0x1000, 0x20);
    }

    k.k_vm_ctx = KernelMemory::AllocateGuardedRegion(0x1000);
    k.k_hj_ctx = KernelMemory::AllocateGuardedRegion(0x1000);
    if (k.k_vm_ctx && k.k_hj_ctx) {
        k.k_ctx_guarded = true;
    } else {
        if (k.k_vm_ctx) { KernelMemory::FreeGuardedRegion(k.k_vm_ctx, 0x1000); k.k_vm_ctx = 0; }
        if (k.k_hj_ctx) { KernelMemory::FreeGuardedRegion(k.k_hj_ctx, 0x1000); k.k_hj_ctx = 0; }
        k.k_vm_ctx = KernelMemory::AllocatePool(0x200);
        k.k_hj_ctx = KernelMemory::AllocatePool(0x1000);
        k.k_ctx_guarded = false;
    }
    if (!k.k_vm_ctx || !k.k_hj_ctx) {
        kmap_fail(err, err_cap, "rr_kmap: failed to allocate kernel pool context");
        return false;
    }
    return true;
}

static uint64_t resolve_target_peb(KMAP_CTX& k) {
    if (k.coredrv_active) {
        if (g_rr_pid != k.pid) g_rr_pid = k.pid;
        uint64_t peb = rr_peb();
        return plausible_va(peb) ? peb : 0;
    }
    uint64_t fn_peb = KernelMemory::GetKernelExport("PsGetProcessPeb");
    if (fn_peb) {
        ProcessMemory::ProcessInfo pi{};
        if (ProcessMemory::FindProcess(k.pid, pi) && pi.eprocess) {
            uint64_t peb = 0;
            if (KernelMemory::CallKernelFunction(&peb, fn_peb, pi.eprocess) && plausible_va(peb)) {
                return peb;
            }
        }
    }
    return 0;
}

static bool cache_peb_modules_kmap(KMAP_CTX& k, uint64_t peb, std::vector<MOD_NAME>& mods) {
    mods.clear();
    uint64_t ldr = kmap_rd64(k, peb + 0x18);
    if (!plausible_va(ldr)) return false;
    uint64_t head = ldr + 0x10;
    uint64_t cur = kmap_rd64(k, head);
    if (!plausible_va(cur)) return false;

    mods.reserve(160);
    uint8_t entry[0x70]{};
    for (int i = 0; i < 512; i++) {
        if (cur == head || !plausible_va(cur)) break;
        if (!kmap_rd(k, cur, entry, sizeof(entry))) break;
        uint64_t next = 0, dll_base = 0, buf = 0;
        USHORT len = 0;
        memcpy(&next, entry + 0x00, 8);
        memcpy(&dll_base, entry + 0x30, 8);
        memcpy(&len, entry + 0x58, 2);
        memcpy(&buf, entry + 0x60, 8);
        if (len >= 2 && len < 512 && plausible_va(buf) && plausible_va(dll_base)) {
            wchar_t got[256];
            size_t chars = len / 2;
            if (chars > 255) chars = 255;
            if (kmap_rd(k, buf, got, chars * 2)) {
                got[chars] = 0;
                MOD_NAME m{};
                WideCharToMultiByte(CP_ACP, 0, got, -1, m.name, (int)sizeof(m.name), NULL, NULL);
                m.remote_base = dll_base;
                if (m.name[0]) mods.push_back(m);
            }
        }
        cur = next;
    }
    return !mods.empty();
}

static bool lookup_cached_module(const std::vector<MOD_NAME>& mods, const char* name, uint64_t* base) {
    *base = 0;
    for (const auto& m : mods) {
        if (_stricmp(m.name, name) == 0) {
            *base = m.remote_base;
            return true;
        }
    }
    return false;
}

static bool remote_module_kmap(KMAP_CTX& k, uint64_t peb, std::vector<MOD_NAME>& mods, const char* name, uint64_t* base) {
    if (lookup_cached_module(mods, name, base)) return true;
    cache_peb_modules_kmap(k, peb, mods);
    return lookup_cached_module(mods, name, base);
}

static bool read_disk_file(const char* path, BYTE** out, DWORD* size, char* err, size_t cap) {
    wchar_t wide[MAX_PATH * 2];
    if (MultiByteToWideChar(CP_ACP, 0, path, -1, wide, MAX_PATH * 2) == 0)
        return kmap_fail(err, cap, "rr_kmap: cannot widen '%s'", path) != 0;
    HANDLE file = CreateFileW(wide, GENERIC_READ, FILE_SHARE_READ, NULL,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return kmap_fail(err, cap, "rr_kmap: cannot open '%s' (Win32 %lu)",
                         path, (unsigned long)GetLastError()) != 0;
    LARGE_INTEGER len;
    if (!GetFileSizeEx(file, &len) || len.QuadPart <= 0 ||
        (uint64_t)len.QuadPart > KMAP_MAX_FILE) {
        CloseHandle(file);
        return kmap_fail(err, cap, "rr_kmap: '%s' is empty or larger than %u MiB",
                         path, KMAP_MAX_FILE >> 20) != 0;
    }
    DWORD want = (DWORD)len.QuadPart;
    BYTE* data = (BYTE*)malloc(want);
    if (!data) {
        CloseHandle(file);
        return kmap_fail(err, cap, "rr_kmap: out of memory for '%s'", path) != 0;
    }
    DWORD got = 0;
    BOOL ok = ReadFile(file, data, want, &got, NULL);
    CloseHandle(file);
    if (!ok || got != want) {
        free(data);
        return kmap_fail(err, cap, "rr_kmap: short read on '%s'", path) != 0;
    }
    *out = data;
    *size = want;
    return true;
}

static size_t build_hijack_stub(BYTE* out, uint64_t fn, uint64_t a1, uint64_t a2,
                                uint64_t a3, uint64_t stub_page, uint64_t state_addr,
                                uint64_t saved_rip_slot) {
    size_t n = 0;
    out[n++] = 0x9C;
    out[n++] = 0x50;
    out[n++] = 0x51;
    out[n++] = 0x52;
    out[n++] = 0x41; out[n++] = 0x50;
    out[n++] = 0x41; out[n++] = 0x51;
    out[n++] = 0x41; out[n++] = 0x52;
    out[n++] = 0x41; out[n++] = 0x53;
    out[n++] = 0x48; out[n++] = 0x89; out[n++] = 0xE0;
    out[n++] = 0x48; out[n++] = 0x83; out[n++] = 0xE4; out[n++] = 0xF0;
    out[n++] = 0x48; out[n++] = 0x81; out[n++] = 0xEC;
    out[n++] = 0x90; out[n++] = 0x00; out[n++] = 0x00; out[n++] = 0x00;
    out[n++] = 0x48; out[n++] = 0x89; out[n++] = 0x84; out[n++] = 0x24;
    out[n++] = 0x80; out[n++] = 0x00; out[n++] = 0x00; out[n++] = 0x00;
    for (BYTE x = 0; x < 6; x++) {
        out[n++] = 0x0F; out[n++] = 0x29; out[n++] = (BYTE)(0x44 + x * 8);
        out[n++] = 0x24; out[n++] = (BYTE)(0x20 + x * 0x10);
    }
    out[n++] = 0x48; out[n++] = 0xB9; memcpy(out + n, &a1, 8); n += 8;
    out[n++] = 0x48; out[n++] = 0xBA; memcpy(out + n, &a2, 8); n += 8;
    out[n++] = 0x49; out[n++] = 0xB8; memcpy(out + n, &a3, 8); n += 8;
    out[n++] = 0x48; out[n++] = 0xB8; memcpy(out + n, &fn, 8); n += 8;
    out[n++] = 0xFF; out[n++] = 0xD0;
    out[n++] = 0x48; out[n++] = 0xB9; memcpy(out + n, &state_addr, 8); n += 8;
    out[n++] = 0x48; out[n++] = 0x89; out[n++] = 0x01;
    out[n++] = 0xC7; out[n++] = 0x41; out[n++] = 0x08;
    out[n++] = 0x01; out[n++] = 0x00; out[n++] = 0x00; out[n++] = 0x00;
    for (BYTE x = 0; x < 6; x++) {
        out[n++] = 0x0F; out[n++] = 0x28; out[n++] = (BYTE)(0x44 + x * 8);
        out[n++] = 0x24; out[n++] = (BYTE)(0x20 + x * 0x10);
    }
    out[n++] = 0x48; out[n++] = 0x8B; out[n++] = 0xA4; out[n++] = 0x24;
    out[n++] = 0x80; out[n++] = 0x00; out[n++] = 0x00; out[n++] = 0x00;
    out[n++] = 0x41; out[n++] = 0x5B;
    out[n++] = 0x41; out[n++] = 0x5A;
    out[n++] = 0x41; out[n++] = 0x59;
    out[n++] = 0x41; out[n++] = 0x58;
    out[n++] = 0x5A;
    out[n++] = 0x59;
    out[n++] = 0x58;
    out[n++] = 0x9D;
    out[n++] = 0xFF; out[n++] = 0x25;
    const int32_t disp = static_cast<int32_t>(
        static_cast<int64_t>(saved_rip_slot) - static_cast<int64_t>(stub_page + n + 4));
    memcpy(out + n, &disp, 4); n += 4;
    return n;
}

static bool remote_call_kernel(KMAP_CTX& k, uint64_t stub_page, uint64_t fn,
                               uint64_t a1, uint64_t a2, uint64_t a3,
                               DWORD* used_tid, const char* stage,
                               char* err, size_t err_cap) {
    kmap_trace("kcall %s fn=%llX args=%llX,%llX,%llX", stage,
               (unsigned long long)fn, (unsigned long long)a1,
               (unsigned long long)a2, (unsigned long long)a3);

    const uint64_t state_addr = stub_page + 0x1000;
    const uint64_t remote_saved_rip_addr = stub_page + 0x1010;
    BYTE stub[256];
    size_t stub_len = build_hijack_stub(stub, fn, a1, a2, a3, stub_page, state_addr, remote_saved_rip_addr);

    int32_t vm_st = 0;
    if (!kmap_vm_protect(k, stub_page, 0x1000, PAGE_READWRITE, vm_st) ||
        !kmap_wr(k, stub_page, stub, stub_len) ||
        !kmap_vm_protect(k, stub_page, 0x1000, PAGE_EXECUTE_READ, vm_st)) {
        return kmap_fail(err, err_cap, "rr_kmap: failed writing %s stub to target", stage) != 0;
    }

    CONTEXT* user_ctx_orig = static_cast<CONTEXT*>(k.user_ctx_page);
    CONTEXT* user_ctx_new  = reinterpret_cast<CONTEXT*>(static_cast<uint8_t*>(k.user_ctx_page) + 0x500);

    auto try_tid = [&](DWORD cand_tid, bool& fatal_wr) -> bool {
        fatal_wr = false;
        uint8_t state_zeros[24]{};
        if (!kmap_wr(k, state_addr, state_zeros, sizeof(state_zeros))) {
            fatal_wr = true;
            return false;
        }

        memset(user_ctx_orig, 0, sizeof(CONTEXT));
        memset(user_ctx_new, 0, sizeof(CONTEXT));
        user_ctx_orig->ContextFlags = CONTEXT_CONTROL;
        user_ctx_new->ContextFlags  = CONTEXT_CONTROL;

        int32_t kret = -1;
        const uint64_t r_ctx_orig = stub_page + 0x1100;
        const uint64_t r_ctx_new  = stub_page + 0x1600;
        if (k.coredrv_active) {
            uint32_t untouched = 0;
            if (!rr_drv_hijack_call(k.pid, cand_tid, 0u,
                                    r_ctx_orig, r_ctx_new,
                                    stub_page, remote_saved_rip_addr, &untouched, &kret) ||
                kret < 0) {
                return false;
            }
        } else {
            K_HIJACK_CTX hctx = k.hj_tpl;
            hctx.pid = k.pid;
            hctx.tid = cand_tid;
            hctx.user_ctx_orig = reinterpret_cast<uint64_t>(user_ctx_orig);
            hctx.user_ctx_new  = reinterpret_cast<uint64_t>(user_ctx_new);
            hctx.target_stub_rip = stub_page;
            hctx.remote_saved_rip_addr = remote_saved_rip_addr;
            hctx.op = 0;

            if (!KernelMemory::WriteToPool(k.k_hj_ctx, &hctx, offsetof(K_HIJACK_CTX, ctx_buf))) {
                return false;
            }
            if (!KernelMemory::CallKernelFunction(&kret, k.k_sc + kHijackOpOffset, k.k_hj_ctx)) {
                return false;
            }
            if (kret < 0) {
                return false;
            }
        }

        bool executed = false;
        for (int ms = 0; ms < 40; ms += 8) {
            HIJACK_STATE st{};
            if (kmap_rd(k, state_addr, &st, sizeof(st)) && st.done) {
                executed = true;
                break;
            }
            Sleep(8);
        }

        if (!executed) {
            memset(user_ctx_new, 0, sizeof(CONTEXT));
            user_ctx_new->ContextFlags = CONTEXT_CONTROL;
            uint32_t untouched = 1;
            bool checked = false;
            if (k.coredrv_active) {
                checked = rr_drv_hijack_call(k.pid, cand_tid, 1u,
                                             r_ctx_orig, r_ctx_new,
                                             stub_page, remote_saved_rip_addr, &untouched, &kret) != 0;
            } else {
                K_HIJACK_CTX hctx = k.hj_tpl;
                hctx.pid = k.pid;
                hctx.tid = cand_tid;
                hctx.user_ctx_orig = reinterpret_cast<uint64_t>(user_ctx_orig);
                hctx.user_ctx_new  = reinterpret_cast<uint64_t>(user_ctx_new);
                hctx.target_stub_rip = stub_page;
                hctx.remote_saved_rip_addr = remote_saved_rip_addr;
                hctx.op = 1;
                if (KernelMemory::WriteToPool(k.k_hj_ctx, &hctx, offsetof(K_HIJACK_CTX, ctx_buf)) &&
                    KernelMemory::CallKernelFunction(&kret, k.k_sc + kHijackOpOffset, k.k_hj_ctx)) {
                    K_HIJACK_CTX res_ctx{};
                    if (KernelMemory::ReadFromPool(k.k_hj_ctx, &res_ctx, offsetof(K_HIJACK_CTX, ctx_buf))) {
                        untouched = res_ctx.out_untouched;
                        checked = true;
                    }
                }
            }
            if (checked && untouched == 0) {
                for (int ms = 0; ms < 4000; ms += 10) {
                    HIJACK_STATE st{};
                    if (kmap_rd(k, state_addr, &st, sizeof(st)) && st.done) {
                        executed = true;
                        break;
                    }
                    Sleep(10);
                }
            }
        }

        if (executed) {
            Sleep(15);
            if (used_tid) *used_tid = cand_tid;
            kmap_trace("  %s hijack returned tid=%lu", stage, (unsigned long)cand_tid);
            return true;
        }
        return false;
    };

    for (int pass = 0; pass < 3; ++pass) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == INVALID_HANDLE_VALUE) break;

        THREADENTRY32 te{};
        te.dwSize = sizeof(te);
        if (Thread32First(snap, &te)) {
            do {
                if (te.th32OwnerProcessID != k.pid || te.th32ThreadID == 0) continue;

                bool fatal_wr = false;
                if (try_tid(te.th32ThreadID, fatal_wr)) {
                    CloseHandle(snap);
                    return true;
                }
                if (fatal_wr) {
                    CloseHandle(snap);
                    return kmap_fail(err, err_cap, "rr_kmap: failed resetting %s state", stage) != 0;
                }
            } while (Thread32Next(snap, &te));
        }
        CloseHandle(snap);
        Sleep(25);
    }

    kmap_fail(err, err_cap, "rr_kmap: %s could not execute on any target thread", stage);
    return false;
}

struct DISK_PE_CACHE {
    char name[64];
    BYTE* raw;
    DWORD file_size;
    const IMAGE_NT_HEADERS64* nt;
    const IMAGE_SECTION_HEADER* sec;
    WORD num_sec;
    DWORD exp_rva;
    DWORD exp_size;
};

static void cleanup_disk_pe_cache(std::vector<DISK_PE_CACHE>& cache) {
    for (auto& pe : cache) {
        if (pe.raw) {
            free(pe.raw);
            pe.raw = nullptr;
        }
    }
    cache.clear();
}

static bool is_shim_module(const char* name) {
    return _stricmp(name, "apphelp.dll") == 0 ||
           _stricmp(name, "AcLayers.dll") == 0 ||
           _stricmp(name, "AcGenral.dll") == 0 ||
           _stricmp(name, "AcSpecfc.dll") == 0 ||
           _stricmp(name, "AcXtrnal.dll") == 0 ||
           _stricmp(name, "AcRes.dll") == 0;
}

static void normalize_dll_name(const char* in, char* out, size_t cap) {
    snprintf(out, cap, "%s", in);
    const char* dot = strrchr(out, '.');
    if (!dot || (_stricmp(dot, ".dll") != 0 && _stricmp(dot, ".exe") != 0)) {
        size_t len = strlen(out);
        if (len + 4 < cap) strcat_s(out, cap, ".dll");
    }
}

static DWORD pe_rva_to_off(const DISK_PE_CACHE& pe, uint32_t rva, uint32_t need) {
    if ((uint64_t)rva + need <= pe.nt->OptionalHeader.SizeOfHeaders &&
        (uint64_t)rva + need <= pe.file_size) {
        return rva;
    }
    for (WORD i = 0; i < pe.num_sec; ++i) {
        const DWORD va = pe.sec[i].VirtualAddress;
        const DWORD span = pe.sec[i].Misc.VirtualSize > pe.sec[i].SizeOfRawData
            ? pe.sec[i].Misc.VirtualSize : pe.sec[i].SizeOfRawData;
        if (rva >= va && (uint64_t)(rva - va) + need <= span) {
            const DWORD off_in_sec = rva - va;
            if ((uint64_t)off_in_sec + need <= pe.sec[i].SizeOfRawData &&
                (uint64_t)pe.sec[i].PointerToRawData + off_in_sec + need <= pe.file_size) {
                return pe.sec[i].PointerToRawData + off_in_sec;
            }
            return UINT32_MAX;
        }
    }
    return UINT32_MAX;
}

static const DISK_PE_CACHE* load_disk_pe(const char* mod_name,
                                         std::vector<DISK_PE_CACHE>& cache,
                                         char* err, size_t cap) {
    char norm[64]{};
    normalize_dll_name(mod_name, norm, sizeof(norm));
    for (const auto& m : cache) {
        if (_stricmp(m.name, norm) == 0) return &m;
    }

    wchar_t wide_name[64]{};
    MultiByteToWideChar(CP_ACP, 0, norm, -1, wide_name, _countof(wide_name));

    wchar_t disk_path[MAX_PATH * 2]{};
    bool have_path = false;
    wchar_t sys_dir[MAX_PATH]{};
    if (GetSystemDirectoryW(sys_dir, MAX_PATH) > 0) {
        _snwprintf_s(disk_path, _countof(disk_path), _TRUNCATE, L"%s\\%s", sys_dir, wide_name);
        if (GetFileAttributesW(disk_path) != INVALID_FILE_ATTRIBUTES) {
            have_path = true;
        }
    }
    if (!have_path) {
        HMODULE local = LoadLibraryA(norm);
        if (local && GetModuleFileNameW(local, disk_path, _countof(disk_path)) > 0) {
            have_path = true;
        }
    }
    if (!have_path) {
        kmap_fail(err, cap, "rr_kmap: cannot locate on-disk PE for '%s'", norm);
        return nullptr;
    }

    HANDLE file = CreateFileW(disk_path, GENERIC_READ, FILE_SHARE_READ, NULL,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        kmap_fail(err, cap, "rr_kmap: cannot open '%s' (Win32 %lu)", norm, (unsigned long)GetLastError());
        return nullptr;
    }
    LARGE_INTEGER len{};
    if (!GetFileSizeEx(file, &len) || len.QuadPart <= 0 || (uint64_t)len.QuadPart > KMAP_MAX_FILE) {
        CloseHandle(file);
        kmap_fail(err, cap, "rr_kmap: invalid file size for '%s'", norm);
        return nullptr;
    }
    DWORD want = (DWORD)len.QuadPart;
    BYTE* raw = (BYTE*)malloc(want);
    if (!raw) {
        CloseHandle(file);
        kmap_fail(err, cap, "rr_kmap: out of memory reading '%s'", norm);
        return nullptr;
    }
    DWORD got = 0;
    BOOL ok = ReadFile(file, raw, want, &got, NULL);
    CloseHandle(file);
    if (!ok || got != want) {
        free(raw);
        kmap_fail(err, cap, "rr_kmap: short read on '%s'", norm);
        return nullptr;
    }

    if (want < sizeof(IMAGE_DOS_HEADER) + sizeof(IMAGE_NT_HEADERS64)) {
        free(raw);
        kmap_fail(err, cap, "rr_kmap: '%s' too small for PE64", norm);
        return nullptr;
    }
    const auto* dos = (const IMAGE_DOS_HEADER*)raw;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        (DWORD)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > want) {
        free(raw);
        kmap_fail(err, cap, "rr_kmap: '%s' invalid DOS header", norm);
        return nullptr;
    }
    const auto* nt = (const IMAGE_NT_HEADERS64*)(raw + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        (DWORD)dos->e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) +
            nt->FileHeader.SizeOfOptionalHeader +
            nt->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER) > want) {
        free(raw);
        kmap_fail(err, cap, "rr_kmap: '%s' invalid NT64 header", norm);
        return nullptr;
    }

    const IMAGE_DATA_DIRECTORY& exp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    DISK_PE_CACHE entry{};
    snprintf(entry.name, sizeof(entry.name), "%s", norm);
    entry.raw = raw;
    entry.file_size = want;
    entry.nt = nt;
    entry.sec = IMAGE_FIRST_SECTION(nt);
    entry.num_sec = nt->FileHeader.NumberOfSections;
    entry.exp_rva = exp_dir.VirtualAddress;
    entry.exp_size = exp_dir.Size;
    cache.push_back(entry);
    return &cache.back();
}

static int local_owner(void* addr, char* name, size_t name_cap,
                       uint64_t* base_out, uint32_t* size_out) {
    uintptr_t p = (uintptr_t)addr;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
                                           GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return 0;
    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    BOOL more = Module32FirstW(snap, &entry);
    while (more) {
        uintptr_t mod_base = (uintptr_t)entry.modBaseAddr;
        if (p >= mod_base && p < mod_base + entry.modBaseSize) {
            WideCharToMultiByte(CP_ACP, 0, entry.szModule, -1, name, (int)name_cap, NULL, NULL);
            *base_out = (uint64_t)mod_base;
            *size_out = entry.modBaseSize;
            CloseHandle(snap);
            return 1;
        }
        more = Module32NextW(snap, &entry);
    }
    CloseHandle(snap);
    return 0;
}

static FARPROC local_export(const char* module, const uint64_t* ordinals,
                            const char* name, int by_ordinal) {
    HMODULE mod = LoadLibraryA(module);
    if (!mod) return NULL;
    if (by_ordinal) return GetProcAddress(mod, (LPCSTR)(uintptr_t)*ordinals);
    return GetProcAddress(mod, name);
}

static bool resolve_clean_export_rva(std::vector<DISK_PE_CACHE>& disk_mods,
                                   const char* module, uint64_t ordinal,
                                   const char* fn_name, int by_ordinal,
                                   char* owner_out, size_t owner_cap,
                                   uint64_t* rva_out, uint32_t* img_size_out,
                                   int depth, char* err, size_t cap) {
    if (depth >= 8) {
        return kmap_fail(err, cap, "rr_kmap: forwarder loop resolving %s!%s",
                         module, by_ordinal ? "#ordinal" : fn_name) != 0;
    }

    char norm[64]{};
    normalize_dll_name(module, norm, sizeof(norm));

    if (_strnicmp(norm, "api-ms-", 7) == 0 || _strnicmp(norm, "ext-ms-", 7) == 0) {
        FARPROC fn = local_export(norm, &ordinal, fn_name, by_ordinal);
        char owner[64]{};
        uint64_t ob = 0;
        uint32_t osz = 0;
        if (!fn || !local_owner((void*)fn, owner, sizeof(owner), &ob, &osz)) {
            return kmap_fail(err, cap, "rr_kmap: cannot resolve apiset %s!%s",
                             norm, by_ordinal ? "#ordinal" : fn_name) != 0;
        }
        if (is_shim_module(owner)) {
            return kmap_fail(err, cap, "rr_kmap: rejected shimmed apiset owner %s for %s!%s",
                             owner, norm, by_ordinal ? "#ordinal" : fn_name) != 0;
        }
        return resolve_clean_export_rva(disk_mods, owner, ordinal, fn_name, by_ordinal,
                                      owner_out, owner_cap, rva_out, img_size_out,
                                      depth + 1, err, cap);
    }

    const DISK_PE_CACHE* pe = load_disk_pe(norm, disk_mods, err, cap);
    if (!pe) return false;
    if (!pe->exp_rva || pe->exp_size < sizeof(IMAGE_EXPORT_DIRECTORY)) {
        return kmap_fail(err, cap, "rr_kmap: '%s' has no export directory", norm) != 0;
    }

    const DWORD exp_off = pe_rva_to_off(*pe, pe->exp_rva, sizeof(IMAGE_EXPORT_DIRECTORY));
    if (exp_off == UINT32_MAX) {
        return kmap_fail(err, cap, "rr_kmap: invalid export directory in '%s'", norm) != 0;
    }
    const auto* exp = (const IMAGE_EXPORT_DIRECTORY*)(pe->raw + exp_off);
    const DWORD funcs_off = pe_rva_to_off(*pe, exp->AddressOfFunctions, exp->NumberOfFunctions * 4);
    if (funcs_off == UINT32_MAX) {
        return kmap_fail(err, cap, "rr_kmap: invalid export table in '%s'", norm) != 0;
    }
    const uint32_t* funcs = (const uint32_t*)(pe->raw + funcs_off);

    uint32_t fn_rva = 0;
    if (by_ordinal) {
        if (ordinal < exp->Base || (ordinal - exp->Base) >= exp->NumberOfFunctions) {
            return kmap_fail(err, cap, "rr_kmap: ordinal #%llu missing in '%s'",
                             (unsigned long long)ordinal, norm) != 0;
        }
        fn_rva = funcs[ordinal - exp->Base];
    } else {
        const DWORD names_off = pe_rva_to_off(*pe, exp->AddressOfNames, exp->NumberOfNames * 4);
        const DWORD ords_off = pe_rva_to_off(*pe, exp->AddressOfNameOrdinals, exp->NumberOfNames * 2);
        if (names_off == UINT32_MAX || ords_off == UINT32_MAX) {
            return kmap_fail(err, cap, "rr_kmap: invalid export names in '%s'", norm) != 0;
        }
        const uint32_t* names = (const uint32_t*)(pe->raw + names_off);
        const uint16_t* ords = (const uint16_t*)(pe->raw + ords_off);
        bool found = false;
        for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
            const DWORD no = pe_rva_to_off(*pe, names[i], 1);
            if (no == UINT32_MAX) continue;
            const char* sym = (const char*)(pe->raw + no);
            const size_t avail = pe->file_size - no;
            if (strnlen(sym, avail) < avail && strcmp(sym, fn_name) == 0) {
                const uint16_t ord = ords[i];
                if (ord < exp->NumberOfFunctions) {
                    fn_rva = funcs[ord];
                    found = true;
                }
                break;
            }
        }
        if (!found) {
            return kmap_fail(err, cap, "rr_kmap: export %s!%s not found", norm, fn_name) != 0;
        }
    }

    if (!fn_rva) {
        return kmap_fail(err, cap, "rr_kmap: null export RVA for %s!%s",
                         norm, by_ordinal ? "#ordinal" : fn_name) != 0;
    }

    if (fn_rva >= pe->exp_rva && fn_rva < pe->exp_rva + pe->exp_size) {
        const DWORD fo = pe_rva_to_off(*pe, fn_rva, 1);
        if (fo == UINT32_MAX) {
            return kmap_fail(err, cap, "rr_kmap: invalid forwarder in %s", norm) != 0;
        }
        const char* fwd = (const char*)(pe->raw + fo);
        const size_t avail = pe->file_size - fo;
        const size_t flen = strnlen(fwd, avail);
        if (flen == 0 || flen >= avail || flen >= 256) {
            return kmap_fail(err, cap, "rr_kmap: corrupt forwarder string in %s", norm) != 0;
        }
        const char* dot = strchr(fwd, '.');
        if (!dot || dot == fwd || dot[1] == '\0') {
            return kmap_fail(err, cap, "rr_kmap: malformed forwarder '%s'", fwd) != 0;
        }
        char fwd_mod[64]{};
        const size_t mlen = (size_t)(dot - fwd);
        if (mlen >= sizeof(fwd_mod) - 5) {
            return kmap_fail(err, cap, "rr_kmap: forwarder module name too long '%s'", fwd) != 0;
        }
        memcpy(fwd_mod, fwd, mlen);
        fwd_mod[mlen] = '\0';
        const char* fwd_sym = dot + 1;
        if (fwd_sym[0] == '#') {
            const uint64_t fwd_ord = _strtoui64(fwd_sym + 1, nullptr, 10);
            return resolve_clean_export_rva(disk_mods, fwd_mod, fwd_ord, nullptr, 1,
                                          owner_out, owner_cap, rva_out, img_size_out,
                                          depth + 1, err, cap);
        }
        return resolve_clean_export_rva(disk_mods, fwd_mod, 0, fwd_sym, 0,
                                      owner_out, owner_cap, rva_out, img_size_out,
                                      depth + 1, err, cap);
    }

    snprintf(owner_out, owner_cap, "%s", pe->name);
    *rva_out = fn_rva;
    *img_size_out = pe->nt->OptionalHeader.SizeOfImage;
    return true;
}

static bool preload_module_kernel(KMAP_CTX& k, uint64_t peb, std::vector<MOD_NAME>& mods,
                                  std::vector<DISK_PE_CACHE>& disk_mods,
                                  uint64_t stub_page, const char* name, uint64_t* base) {
    char owner[64]{};
    uint64_t llw_rva = 0;
    uint32_t osz = 0;
    char tmp_err[256]{};
    if (!resolve_clean_export_rva(disk_mods, "kernel32.dll", 0, "LoadLibraryW", 0,
                                  owner, sizeof(owner), &llw_rva, &osz, 0, tmp_err, sizeof(tmp_err))) {
        return false;
    }

    uint64_t remote_k32 = 0;
    if (!remote_module_kmap(k, peb, mods, owner, &remote_k32)) return false;
    uint64_t fn_remote = remote_k32 + llw_rva;

    wchar_t wide[MAX_PATH]{};
    if (MultiByteToWideChar(CP_ACP, 0, name, -1, wide, MAX_PATH) == 0) return false;

    const uint64_t arg_addr = stub_page + 0x1C00;
    if (!kmap_wr(k, arg_addr, wide, sizeof(wide))) return false;
    if (!remote_call_kernel(k, stub_page, fn_remote, arg_addr, 0, 0,
                            nullptr, "LoadLibraryW", tmp_err, sizeof(tmp_err))) {
        return false;
    }
    cache_peb_modules_kmap(k, peb, mods);
    return lookup_cached_module(mods, name, base);
}

static bool bind_imports_kmap(KMAP_CTX& k, uint64_t peb, std::vector<MOD_NAME>& mods,
                              std::vector<DISK_PE_CACHE>& disk_mods,
                              uint64_t stub_page, BYTE* image,
                              const IMAGE_DATA_DIRECTORY* dir, MOD_NAME* cache,
                              int* cache_n, char* err, size_t cap) {
    if (!dir->VirtualAddress || dir->Size < sizeof(IMAGE_IMPORT_DESCRIPTOR)) return true;
    auto* desc = (IMAGE_IMPORT_DESCRIPTOR*)(image + dir->VirtualAddress);

    for (int d = 0; desc[d].Name && d < 512; d++) {
        const char* module = (const char*)image + desc[d].Name;
        uint64_t remote_base = 0;
        for (int c = 0; c < *cache_n; c++) {
            if (_stricmp(cache[c].name, module) == 0) {
                remote_base = cache[c].remote_base;
                break;
            }
        }
        if (!remote_base) {
            if (!remote_module_kmap(k, peb, mods, module, &remote_base) &&
                !preload_module_kernel(k, peb, mods, disk_mods, stub_page, module, &remote_base)) {
                return kmap_fail(err, cap, "rr_kmap: import module '%s' is not loaded in target",
                                 module) != 0;
            }
            if (*cache_n < 32) {
                snprintf(cache[*cache_n].name, sizeof(cache[0].name), "%s", module);
                cache[*cache_n].remote_base = remote_base;
                ++*cache_n;
            }
        }

        uint64_t* thunk = (uint64_t*)(image + (desc[d].OriginalFirstThunk ?
                                               desc[d].OriginalFirstThunk : desc[d].FirstThunk));
        uint64_t* iat = (uint64_t*)(image + desc[d].FirstThunk);
        for (int t = 0; t < KMAP_MAX_THUNKS && thunk[t]; t++) {
            int by_ordinal = (thunk[t] & IMAGE_ORDINAL_FLAG64) != 0;
            uint64_t ordinal = thunk[t] & 0xFFFF;
            const char* fn_name = by_ordinal ? NULL :
                (const char*)(image + (uint32_t)thunk[t] + 2);

            char owner[64]{};
            uint64_t rva = 0;
            uint32_t owner_size = 0;
            if (!resolve_clean_export_rva(disk_mods, module, ordinal, fn_name, by_ordinal,
                                          owner, sizeof(owner), &rva, &owner_size,
                                          0, err, cap)) {
                return false;
            }

            uint64_t owner_remote = remote_base;
            if (_stricmp(owner, module) != 0) {
                int hit = 0;
                for (int c = 0; c < *cache_n; c++) {
                    if (_stricmp(cache[c].name, owner) == 0) {
                        owner_remote = cache[c].remote_base;
                        hit = 1;
                        break;
                    }
                }
                if (!hit) {
                    if (!remote_module_kmap(k, peb, mods, owner, &owner_remote) &&
                        !preload_module_kernel(k, peb, mods, disk_mods, stub_page, owner, &owner_remote)) {
                        return kmap_fail(err, cap, "rr_kmap: forwarded module '%s' missing in target",
                                         owner) != 0;
                    }
                    if (*cache_n < 32) {
                        snprintf(cache[*cache_n].name, sizeof(cache[0].name), "%s", owner);
                        cache[*cache_n].remote_base = owner_remote;
                        ++*cache_n;
                    }
                }
            }
            if (rva >= owner_size) {
                return kmap_fail(err, cap, "rr_kmap: export %s!%s outside its module",
                                 module, by_ordinal ? "#ordinal" : fn_name) != 0;
            }
            iat[t] = owner_remote + rva;
        }
    }
    return true;
}

static void apply_relocations(BYTE* image, const IMAGE_DATA_DIRECTORY* dir,
                              const IMAGE_NT_HEADERS64* nt, uint64_t delta) {
    if (!delta || !dir->VirtualAddress || !dir->Size) return;
    DWORD off = 0;
    while (off + sizeof(IMAGE_BASE_RELOCATION) <= dir->Size) {
        auto* block = (IMAGE_BASE_RELOCATION*)(image + dir->VirtualAddress + off);
        if (!block->SizeOfBlock || block->SizeOfBlock > dir->Size - off) break;
        DWORD entries = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        WORD* list = (WORD*)((BYTE*)block + sizeof(IMAGE_BASE_RELOCATION));
        for (DWORD i = 0; i < entries; i++) {
            WORD type = (WORD)(list[i] >> 12);
            DWORD where = block->VirtualAddress + (list[i] & 0x0FFF);
            if (where + 8 <= nt->OptionalHeader.SizeOfImage && type == IMAGE_REL_BASED_DIR64) {
                uint64_t* slot = (uint64_t*)(image + where);
                *slot += delta;
            } else if (where + 4 <= nt->OptionalHeader.SizeOfImage && type == IMAGE_REL_BASED_HIGHLOW) {
                uint32_t* slot = (uint32_t*)(image + where);
                *slot += (uint32_t)delta;
            }
        }
        off += block->SizeOfBlock;
    }
}

static DWORD section_protect(DWORD characteristics) {
    DWORD prot = PAGE_READONLY;
    if (characteristics & IMAGE_SCN_MEM_EXECUTE) {
        prot = (characteristics & IMAGE_SCN_MEM_READ) ? PAGE_EXECUTE_READ : PAGE_EXECUTE;
    } else if (characteristics & IMAGE_SCN_MEM_WRITE) {
        prot = PAGE_READWRITE;
    }
    return prot;
}

static uint32_t find_export_rva(const BYTE* image, const IMAGE_NT_HEADERS64* nt,
                                DWORD image_size, const char* want) {
    const IMAGE_DATA_DIRECTORY* dir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir->VirtualAddress || dir->Size < sizeof(IMAGE_EXPORT_DIRECTORY) ||
        dir->VirtualAddress + sizeof(IMAGE_EXPORT_DIRECTORY) > image_size)
        return 0;
    const auto* exp = (const IMAGE_EXPORT_DIRECTORY*)(image + dir->VirtualAddress);
    if (!exp->AddressOfFunctions)
        return 0;
    const uint32_t* funcs = (const uint32_t*)(image + exp->AddressOfFunctions);
    if (exp->NumberOfNames && exp->AddressOfNames && exp->AddressOfNameOrdinals &&
        exp->AddressOfNames + exp->NumberOfNames * 4 <= image_size &&
        exp->AddressOfNameOrdinals + exp->NumberOfNames * 2 <= image_size &&
        exp->AddressOfFunctions + exp->NumberOfFunctions * 4 <= image_size) {
        const uint32_t* names = (const uint32_t*)(image + exp->AddressOfNames);
        const uint16_t* ords = (const uint16_t*)(image + exp->AddressOfNameOrdinals);
        for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
            uint32_t nrva = names[i];
            if (nrva >= image_size) continue;
            const char* name = (const char*)(image + nrva);
            if (strcmp(name, want) == 0) {
                uint16_t ord = ords[i];
                if (ord < exp->NumberOfFunctions) return funcs[ord];
            }
        }
    }
    if (exp->NumberOfFunctions >= 1 && exp->AddressOfFunctions + 4 <= image_size && funcs[0] && funcs[0] < image_size) {
        return funcs[0];
    }
    return 0;
}

static void scrub_pe_directories_local(BYTE* image, const IMAGE_NT_HEADERS64* nt, DWORD image_size) {
    const IMAGE_DATA_DIRECTORY* expDir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (expDir->VirtualAddress && expDir->Size &&
        expDir->VirtualAddress + expDir->Size <= image_size) {
        if (expDir->Size >= sizeof(IMAGE_EXPORT_DIRECTORY)) {
            auto* exp = (IMAGE_EXPORT_DIRECTORY*)(image + expDir->VirtualAddress);
            if (exp->Name && exp->Name < image_size) {
                char* modName = (char*)(image + exp->Name);
                memset(modName, 0, strnlen(modName, image_size - exp->Name));
            }
            if (exp->AddressOfNames && exp->AddressOfNames + exp->NumberOfNames * 4 <= image_size) {
                const uint32_t* names = (const uint32_t*)(image + exp->AddressOfNames);
                for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
                    if (names[i] && names[i] < image_size) {
                        char* fn = (char*)(image + names[i]);
                        memset(fn, 0, strnlen(fn, image_size - names[i]));
                    }
                }
            }
        }
        memset(image + expDir->VirtualAddress, 0, expDir->Size);
    }

    const IMAGE_DATA_DIRECTORY* impDir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (impDir->VirtualAddress && impDir->Size >= sizeof(IMAGE_IMPORT_DESCRIPTOR) &&
        impDir->VirtualAddress + impDir->Size <= image_size) {
        auto* imp = (IMAGE_IMPORT_DESCRIPTOR*)(image + impDir->VirtualAddress);
        const DWORD maxDesc = impDir->Size / sizeof(IMAGE_IMPORT_DESCRIPTOR);
        for (DWORD i = 0; i < maxDesc; ++i) {
            if (!imp[i].Name && !imp[i].FirstThunk) break;
            if (imp[i].Name && imp[i].Name < image_size) {
                char* dll = (char*)(image + imp[i].Name);
                memset(dll, 0, strnlen(dll, image_size - imp[i].Name));
            }
            const DWORD iltRva = imp[i].OriginalFirstThunk;
            if (iltRva && iltRva + 8 <= image_size) {
                uint64_t* ilt = (uint64_t*)(image + iltRva);
                for (DWORD t = 0; iltRva + (t + 1) * 8 <= image_size; ++t) {
                    uint64_t entry = ilt[t];
                    if (!entry) break;
                    if (!(entry & IMAGE_ORDINAL_FLAG64)) {
                        DWORD hnRva = (DWORD)(entry & 0x7FFFFFFFULL);
                        if (hnRva + 2 < image_size) {
                            char* hn = (char*)(image + hnRva + 2);
                            size_t slen = strnlen(hn, image_size - (hnRva + 2));
                            memset(image + hnRva, 0, 2 + slen);
                        }
                    }
                    ilt[t] = 0;
                }
            }
        }
        memset(image + impDir->VirtualAddress, 0, impDir->Size);
    }

    const IMAGE_DATA_DIRECTORY* dbgDir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
    if (dbgDir->VirtualAddress && dbgDir->Size &&
        dbgDir->VirtualAddress + dbgDir->Size <= image_size) {
        DWORD count = dbgDir->Size / sizeof(IMAGE_DEBUG_DIRECTORY);
        auto* dbg = (IMAGE_DEBUG_DIRECTORY*)(image + dbgDir->VirtualAddress);
        for (DWORD i = 0; i < count; ++i) {
            if (dbg[i].AddressOfRawData && dbg[i].SizeOfData &&
                dbg[i].AddressOfRawData + dbg[i].SizeOfData <= image_size) {
                memset(image + dbg[i].AddressOfRawData, 0, dbg[i].SizeOfData);
            }
        }
        memset(image + dbgDir->VirtualAddress, 0, dbgDir->Size);
    }

    static const DWORD kExtraClearDirs[] = {
        IMAGE_DIRECTORY_ENTRY_BASERELOC,
        IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT,
        IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT
    };
    for (DWORD d : kExtraClearDirs) {
        const IMAGE_DATA_DIRECTORY* dir = &nt->OptionalHeader.DataDirectory[d];
        if (dir->VirtualAddress && dir->Size && dir->VirtualAddress + dir->Size <= image_size) {
            memset(image + dir->VirtualAddress, 0, dir->Size);
        }
    }
}

static int kmap_pe_buffer(uint32_t pid, const BYTE* file, DWORD file_size, const char* label,
                          const wchar_t* driver_path, RR_MAP_RESULT* out, char* err, size_t err_cap) {
    if (out) { out->base = 0; out->size = 0; out->thread_id = 0; }
    if (!pid || !file || file_size == 0) {
        return kmap_fail(err, err_cap, "rr_kmap: missing pid or module buffer");
    }
    const char* dll_path = (label && *label) ? label : "<memory>";

    kmap_trace("---- rr_kmap pid=%u src=%s size=%lu", pid, dll_path, (unsigned long)file_size);
    int ok = 0;
    BYTE* image = nullptr;
    uint64_t remote_image = 0;
    uint64_t stub_page = 0;
    KMAP_CTX k;

    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)file;
    IMAGE_NT_HEADERS64* nt = nullptr;
    DWORD image_size = 0;
    uint64_t peb = 0;
    int32_t nt_status = 0;
    IMAGE_SECTION_HEADER* section = nullptr;
    uint64_t delta = 0;
    MOD_NAME cache[32]{};
    int cache_n = 0;
    std::vector<MOD_NAME> peb_mods;
    std::vector<DISK_PE_CACHE> disk_mods;
    IMAGE_DATA_DIRECTORY* exc_dir = nullptr;
    IMAGE_DATA_DIRECTORY* tls_dir = nullptr;
    DWORD tid = 0;
    uint32_t mapped_rva = 0;
    uint64_t entry = 0;
    uint64_t reserved = 0;

    if (file_size < sizeof(IMAGE_DOS_HEADER) + sizeof(IMAGE_NT_HEADERS64) ||
        dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        (DWORD)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > file_size) {
        kmap_fail(err, err_cap, "rr_kmap: '%s' is not a valid PE64 image", dll_path);
        goto done;
    }
    nt = (IMAGE_NT_HEADERS64*)(file + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        kmap_fail(err, err_cap, "rr_kmap: '%s' is not an x64 PE image", dll_path);
        goto done;
    }
    image_size = nt->OptionalHeader.SizeOfImage;
    if (image_size < nt->OptionalHeader.SizeOfHeaders || image_size > KMAP_MAX_IMAGE ||
        nt->FileHeader.NumberOfSections > 96) {
        kmap_fail(err, err_cap, "rr_kmap: '%s' implausible SizeOfImage (%lu)",
                  dll_path, (unsigned long)image_size);
        goto done;
    }

    image = (BYTE*)VirtualAlloc(NULL, image_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!image) {
        kmap_fail(err, err_cap, "rr_kmap: out of memory for '%s'", dll_path);
        goto done;
    }

    if (!init_kernel_ctx(k, pid, driver_path, err, err_cap)) goto done;

    peb = resolve_target_peb(k);
    if (!peb) {
        kmap_fail(err, err_cap, "rr_kmap: cannot locate target PEB");
        goto done;
    }
    kmap_trace("target PEB=%llX", (unsigned long long)peb);

    memcpy(image, file, nt->OptionalHeader.SizeOfHeaders);
    section = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        DWORD raw = section[i].PointerToRawData;
        DWORD raw_size = section[i].SizeOfRawData;
        DWORD virtual_size = section[i].Misc.VirtualSize;
        DWORD copy = raw_size < virtual_size ? raw_size : virtual_size;
        if (!copy) continue;
        if (raw + copy > file_size ||
            (uint64_t)section[i].VirtualAddress + copy > image_size) {
            kmap_fail(err, err_cap, "rr_kmap: section %d runs past image", (int)i);
            goto done;
        }
        memcpy(image + section[i].VirtualAddress, file + raw, copy);
    }

    if (!kmap_vm_alloc(k, 0, image_size, PAGE_READWRITE, remote_image, nt_status)) {
        kmap_fail(err, err_cap, "rr_kmap: ZwAllocateVirtualMemory(%lu) failed (NTSTATUS 0x%08X)",
                  (unsigned long)image_size, (unsigned)nt_status);
        goto done;
    }

    if (!cache_peb_modules_kmap(k, peb, peb_mods)) {
        kmap_fail(err, err_cap, "rr_kmap: failed reading target loader list");
        goto done;
    }

    if (!kmap_vm_alloc(k, 0, 0x2000, PAGE_READWRITE, stub_page, nt_status)) {
        kmap_fail(err, err_cap, "rr_kmap: stub page allocation failed (NTSTATUS 0x%08X)",
                  (unsigned)nt_status);
        goto done;
    }

    delta = remote_image - nt->OptionalHeader.ImageBase;
    apply_relocations(image, &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC],
                      nt, delta);

    if (!bind_imports_kmap(k, peb, peb_mods, disk_mods, stub_page, image,
                           &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT],
                           cache, &cache_n, err, err_cap)) {
        goto done;
    }

    if (delta && !nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size) {
        kmap_fail(err, err_cap, "rr_kmap: image lacks relocations and cannot relocate");
        goto done;
    }

    mapped_rva = find_export_rva(image, nt, image_size, "rr_mapped_entry");
    exc_dir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    const uint32_t exc_rva = exc_dir->VirtualAddress;
    const uint32_t exc_count = (exc_rva && exc_dir->Size >= 12) ? (exc_dir->Size / 12) : 0;
    (void)patch_dxgi_hint_local(image, nt, image_size, exc_rva, exc_count);
    patch_session_stamp_local(image, nt, image_size, remote_image, pid, exc_rva, exc_count);
    patch_monitor_stamp_local(image, nt, image_size);
    scrub_pe_directories_local(image, nt, image_size);

    if (!kmap_wr(k, remote_image, image, image_size)) {
        kmap_fail(err, err_cap, "rr_kmap: failed writing mapped image (%lu bytes)",
                  (unsigned long)image_size);
        goto done;
    }
    kmap_trace("image written at %llX (delta %lld)",
               (unsigned long long)remote_image, (long long)delta);

    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        DWORD prot = section_protect(section[i].Characteristics);
        DWORD vsize = section[i].Misc.VirtualSize ? section[i].Misc.VirtualSize : 1;
        if (!kmap_vm_protect(k, remote_image + section[i].VirtualAddress, vsize, prot, nt_status)) {
            kmap_fail(err, err_cap, "rr_kmap: ZwProtectVirtualMemory section %d failed (0x%08X)",
                      (int)i, (unsigned)nt_status);
            goto done;
        }
    }

    tls_dir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (tls_dir->VirtualAddress && tls_dir->Size >= sizeof(IMAGE_TLS_DIRECTORY64) &&
        tls_dir->VirtualAddress + sizeof(IMAGE_TLS_DIRECTORY64) <= image_size) {
        auto* tls = (IMAGE_TLS_DIRECTORY64*)(image + tls_dir->VirtualAddress);
        uint64_t callbacks = tls->AddressOfCallBacks;
        for (int i = 0; i < 32 && plausible_va(callbacks); i++) {
            uint64_t fn = kmap_rd64(k, callbacks + (uint64_t)i * 8);
            if (!plausible_va(fn)) break;
            if (!remote_call_kernel(k, stub_page, fn, remote_image, DLL_PROCESS_ATTACH, 0,
                                    nullptr, "TLS callback", err, err_cap)) {
                goto done;
            }
        }
    }

    entry = remote_image + (mapped_rva ? mapped_rva : nt->OptionalHeader.AddressOfEntryPoint);
    reserved = mapped_rva ? remote_image : 0;
    if (!remote_call_kernel(k, stub_page, entry, remote_image, DLL_PROCESS_ATTACH, reserved,
                            &tid, "entry point", err, err_cap)) {
        goto done;
    }

    /* Wipe PE headers and discardable sections (.reloc), leaving them readable
     * (PAGE_READONLY) with zero PE signatures so memory walkers never fault. */
    {
        DWORD wipe_len = nt->OptionalHeader.SizeOfHeaders;
        if (nt->FileHeader.NumberOfSections > 0 && section[0].VirtualAddress < wipe_len)
            wipe_len = section[0].VirtualAddress;
        if (wipe_len > 0) {
            std::vector<BYTE> hdr_zeros(wipe_len, 0);
            kmap_wr(k, remote_image, hdr_zeros.data(), hdr_zeros.size());
            kmap_vm_protect(k, remote_image, wipe_len, PAGE_READONLY, nt_status);
        }
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
            if ((section[i].Characteristics & IMAGE_SCN_MEM_DISCARDABLE) ||
                strncmp((const char*)section[i].Name, ".reloc", 8) == 0) {
                DWORD vsize = section[i].Misc.VirtualSize ? section[i].Misc.VirtualSize : 1;
                std::vector<BYTE> z(vsize, 0);
                kmap_vm_protect(k, remote_image + section[i].VirtualAddress, vsize, PAGE_READWRITE, nt_status);
                kmap_wr(k, remote_image + section[i].VirtualAddress, z.data(), z.size());
                kmap_vm_protect(k, remote_image + section[i].VirtualAddress, vsize, PAGE_READONLY, nt_status);
            }
        }
    }

    if (out) {
        out->base = remote_image;
        out->size = image_size;
        out->thread_id = tid;
    }
    ok = 1;

done:
    if (!ok && remote_image) kmap_vm_free(k, remote_image);
    if (stub_page) {
        int32_t tmp_st = 0;
        kmap_vm_protect(k, stub_page, 0x1000, PAGE_READWRITE, tmp_st);
        BYTE stub_zeros[0x1000]{};
        kmap_wr(k, stub_page, stub_zeros, sizeof(stub_zeros));
        kmap_wr(k, stub_page + 0x1000, stub_zeros, sizeof(stub_zeros));
        kmap_vm_free(k, stub_page);
    }
    cleanup_disk_pe_cache(disk_mods);
    if (image) {
        SecureZeroMemory(image, image_size);
        VirtualFree(image, 0, MEM_RELEASE);
    }
    return ok;
}

extern "C" int rr_kmap_dll(uint32_t pid, const char* dll_path, const wchar_t* driver_path,
                           RR_MAP_RESULT* out, char* err, size_t err_cap) {
    if (out) { out->base = 0; out->size = 0; out->thread_id = 0; }
    if (!pid || !dll_path || !*dll_path)
        return kmap_fail(err, err_cap, "rr_kmap: missing pid or module path");
    BYTE* file = nullptr;
    DWORD file_size = 0;
    if (!read_disk_file(dll_path, &file, &file_size, err, err_cap)) return 0;
    int ok = kmap_pe_buffer(pid, file, file_size, dll_path, driver_path, out, err, err_cap);
    SecureZeroMemory(file, file_size);
    free(file);
    return ok;
}

extern "C" int rr_kmap_memory(uint32_t pid, const uint8_t* pe_bytes, size_t pe_size,
                              const wchar_t* driver_path, RR_MAP_RESULT* out,
                              char* err, size_t err_cap) {
    if (out) { out->base = 0; out->size = 0; out->thread_id = 0; }
    if (!pid || !pe_bytes || pe_size == 0 || pe_size > KMAP_MAX_FILE)
        return kmap_fail(err, err_cap, "rr_kmap: invalid in-memory payload");
    return kmap_pe_buffer(pid, pe_bytes, (DWORD)pe_size, "<vault>", driver_path, out, err, err_cap);
}

extern "C" int rr_kmap_masked_memory(uint32_t pid, const uint8_t* masked_bytes, size_t pe_size,
                                     uint64_t mask_key, const wchar_t* driver_path,
                                     RR_MAP_RESULT* out, char* err, size_t err_cap) {
    if (out) { out->base = 0; out->size = 0; out->thread_id = 0; }
    if (!sltn_verify_self_integrity() || sltn_debugger_detected())
        return kmap_fail(err, err_cap, "rr_kmap: integrity check failed");
    if (!pid || !masked_bytes || pe_size == 0 || pe_size > KMAP_MAX_FILE)
        return kmap_fail(err, err_cap, "rr_kmap: invalid masked payload");
    BYTE* plain = (BYTE*)VirtualAlloc(NULL, pe_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!plain)
        return kmap_fail(err, err_cap, "rr_kmap: out of memory");
    sltn_unmask_copy(plain, masked_bytes, pe_size, mask_key);
    int ok = kmap_pe_buffer(pid, plain, (DWORD)pe_size, "<vault>", driver_path, out, err, err_cap);
    SecureZeroMemory(plain, pe_size);
    VirtualFree(plain, 0, MEM_RELEASE);
    return ok;
}
