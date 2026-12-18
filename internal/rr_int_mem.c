/* rr_int_mem.c - In-process implementation of the rr_mem.h transport.
 *
 * Same API the external client uses, backed by this process's own address
 * space: reads use the Windows memory API, module lookups come from the loader, and
 * the driver entry points report the transport as already open. Compiled into
 * the mapped module; nothing here touches SmxRing.
 */

#include <windows.h>
#include <intrin.h>
#include <psapi.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "memory/rr_mem.h"

uint32_t g_rr_pid;
long g_batch_status, g_batch_info, g_batch_expected;

static volatile LONG g_batch_ok;
static volatile LONG g_live;
static uint64_t g_image_base;
static volatile LONG g_tls_state;
static DWORD g_tls_guard = TLS_OUT_OF_INDEXES;

static DWORD ensure_guard_tls(void) {
    LONG st = InterlockedCompareExchange(&g_tls_state, 0, 0);
    if (st == 2) return g_tls_guard;
    if (InterlockedCompareExchange(&g_tls_state, 1, 0) == 0) {
        g_tls_guard = TlsAlloc();
        InterlockedExchange(&g_tls_state, 2);
        return g_tls_guard;
    }
    while (InterlockedCompareExchange(&g_tls_state, 0, 0) == 1)
        SwitchToThread();
    return g_tls_guard;
}

int rr_int_in_guarded(void) {
    if (InterlockedCompareExchange(&g_tls_state, 0, 0) != 2) return 0;
    DWORD slot = g_tls_guard;
    if (slot == TLS_OUT_OF_INDEXES) return 0;
    return (uintptr_t)TlsGetValue(slot) != 0;
}

typedef struct {
    volatile LONG lock;
    volatile LONG seq;
    uint64_t start;
    uint64_t end;
    DWORD tick;
    uint8_t writable;
} MEM_PROT_SLOT;

#define MEM_PROT_SLOTS 1024u
static MEM_PROT_SLOT g_prot_cache[MEM_PROT_SLOTS];

static unsigned prot_slot_idx(uint64_t addr) {
    return (unsigned)(((addr >> 16) ^ (addr >> 24)) & (MEM_PROT_SLOTS - 1u));
}

static int prot_slot_match(MEM_PROT_SLOT* s, uint64_t addr, uint64_t end, DWORD now, int write) {
    const LONG s1 = InterlockedCompareExchange(&s->seq, 0, 0);
    if (s1 & 1) return 0;
    _ReadBarrier();
    const uint64_t st = s->start;
    const uint64_t en = s->end;
    const DWORD tk = s->tick;
    const uint8_t wr = s->writable;
    _ReadBarrier();
    if (InterlockedCompareExchange(&s->seq, 0, 0) != s1) return 0;
    const DWORD ttl = write ? 16u : 250u;
    if (addr >= st && end <= en && (DWORD)(now - tk) <= ttl && (!write || wr))
        return 1;
    return 0;
}

static int prot_cache_hit(uint64_t addr, size_t n, int write) {
    const uint64_t end = addr + (uint64_t)n;
    const DWORD now = GetTickCount();
    const unsigned idx = prot_slot_idx(addr);
    if (prot_slot_match(&g_prot_cache[idx], addr, end, now, write)) return 1;
    if (prot_slot_match(&g_prot_cache[idx ^ 1u], addr, end, now, write)) return 1;
    return 0;
}

static void prot_cache_store(uint64_t addr, uint64_t start, uint64_t end, int writable) {
    if (end <= start) return;
    const unsigned base = prot_slot_idx(addr);
    const DWORD now = GetTickCount();
    MEM_PROT_SLOT* s = &g_prot_cache[base];
    if (s->end != 0 && !(addr >= s->start && addr < s->end) && (DWORD)(now - s->tick) <= 250u) {
        s = &g_prot_cache[base ^ 1u];
    }
    if (InterlockedCompareExchange(&s->lock, 1, 0) != 0) return;
    InterlockedIncrement(&s->seq);
    _WriteBarrier();
    s->start = start;
    s->end = end;
    s->tick = now;
    s->writable = (uint8_t)(writable != 0);
    _WriteBarrier();
    InterlockedIncrement(&s->seq);
    InterlockedExchange(&s->lock, 0);
}

static void prot_cache_invalidate(uint64_t addr) {
    const unsigned base = prot_slot_idx(addr);
    for (unsigned k = 0; k < 2u; ++k) {
        MEM_PROT_SLOT* s = &g_prot_cache[base ^ k];
        if (InterlockedCompareExchange(&s->lock, 1, 0) != 0) continue;
        InterlockedIncrement(&s->seq);
        _WriteBarrier();
        s->start = 0;
        s->end = 0;
        _WriteBarrier();
        InterlockedIncrement(&s->seq);
        InterlockedExchange(&s->lock, 0);
    }
}

static int range_prot_ok(uint64_t addr, size_t n, int write) {
    if (prot_cache_hit(addr, n, write)) return 1;
    uint64_t cur = addr;
    const uint64_t end = addr + n;
    while (cur < end) {
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery((LPCVOID)(uintptr_t)cur, &mbi, sizeof(mbi)) != sizeof(mbi))
            return 0;
        if (mbi.State != MEM_COMMIT) return 0;
        if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return 0;
        const DWORD prot = mbi.Protect & 0xFFu;
        const int is_rw = (prot == PAGE_READWRITE || prot == PAGE_WRITECOPY ||
                           prot == PAGE_EXECUTE_READWRITE || prot == PAGE_EXECUTE_WRITECOPY);
        if (write) {
            if (!is_rw) return 0;
        } else {
            if (!is_rw && prot != PAGE_READONLY && prot != PAGE_EXECUTE_READ)
                return 0;
        }
        const uint64_t reg_base = (uint64_t)(uintptr_t)mbi.BaseAddress;
        const uint64_t reg_end = reg_base + (uint64_t)mbi.RegionSize;
        if (reg_end <= cur) return 0;
        if (cur == addr && end <= reg_end)
            prot_cache_store(addr, reg_base, reg_end, is_rw);
        cur = reg_end;
    }
    return 1;
}

static int guarded_read(void* dst, const void* src, size_t n) {
    uint64_t addr = (uint64_t)(uintptr_t)src;
    if (addr < 0x10000ULL || n == 0 || n > 0x100000ULL ||
        addr > 0x00007FFFFFFFFFFFULL - n)
        return 0;
    SIZE_T got = 0;
    if (ReadProcessMemory(GetCurrentProcess(), src, dst, n, &got) && got == n)
        return 1;
    prot_cache_invalidate(addr);
    return 0;
}

static int guarded_write(void* dst, const void* src, size_t n) {
    uint64_t addr = (uint64_t)(uintptr_t)dst;
    if (addr < 0x10000ULL || n == 0 || n > 0x100000ULL ||
        addr > 0x00007FFFFFFFFFFFULL - n)
        return 0;
    if (!range_prot_ok(addr, n, 1)) return 0;
    SIZE_T wrote = 0;
    if (WriteProcessMemory(GetCurrentProcess(), dst, src, n, &wrote) && wrote == n)
        return 1;
    prot_cache_invalidate(addr);
    return 0;
}

void rr_drv_use_replacement(void) {}
int rr_drv_open(void) { return 1; }
int rr_drv_probe(void) { return 1; }
void rr_drv_close(void) {}
int rr_drv_live(void) { return 1; }
int rr_drv_ready(void) { return 1; }
int rr_drv_hide_process(uint32_t pid, int hide) { (void)pid; (void)hide; return 1; }
int rr_drv_clean_unloaded(uint64_t mm_unloaded_ptr, uint64_t start_addr, uint64_t end_addr, const uint16_t* name) {
    (void)mm_unloaded_ptr; (void)start_addr; (void)end_addr; (void)name; return 0;
}
int rr_drv_vm_op(uint32_t pid, uint32_t op, uint64_t* addr, uint64_t* size, uint32_t protect, uint32_t* old_prot, int32_t* status) {
    (void)pid; (void)op; (void)addr; (void)size; (void)protect; (void)old_prot; (void)status; return 0;
}
int rr_drv_hijack_call(uint32_t pid, uint32_t tid, uint32_t op, uint64_t user_ctx_orig, uint64_t user_ctx_new,
                       uint64_t stub_rip, uint64_t remote_saved_rip, uint32_t* untouched, int32_t* status) {
    (void)pid; (void)tid; (void)op; (void)user_ctx_orig; (void)user_ctx_new;
    (void)stub_rip; (void)remote_saved_rip; (void)untouched; (void)status; return 0;
}
long rr_drv_get_context(uint32_t thread_id, RR_THREAD_CTX* out) {
    (void)thread_id;
    if (out) memset(out, 0, sizeof(*out));
    return 1;
}

int rr_read(uint64_t addr, void* out, size_t n) {
    if (!addr || !out || !n || n > 0x100000) { rr_stat_reset(); return 0; }
    int ok = guarded_read(out, (const void*)(uintptr_t)addr, n);
    if (ok && !g_live) InterlockedExchange(&g_live, 1);
    return ok;
}

int rr_read_batch(RR_RD_REQ* items, int n) {
    if (!items || n <= 0) return 0;
    int copied = 0;
    for (int i = 0; i < n; i++) {
        if (items[i].size && items[i].size <= 0x100000 &&
            rr_read(items[i].addr, items[i].dst, items[i].size))
            ++copied;
    }
    InterlockedExchange(&g_batch_ok, copied == n);
    return copied;
}

int rr_write(uint64_t addr, const void* in, size_t n) {
    if (!addr || !in || !n || n > 0x100000) return 0;
    return guarded_write((void*)(uintptr_t)addr, in, n);
}

int rr_query_region(uint64_t addr, RR_REGION* out) {
    if (!addr || !out) return 0;
    MEMORY_BASIC_INFORMATION info;
    if (!VirtualQuery((const void*)(uintptr_t)addr, &info, sizeof(info))) return 0;
    out->base = (uint64_t)(uintptr_t)info.BaseAddress;
    out->size = (uint64_t)info.RegionSize;
    out->state = info.State;
    out->protect = info.Protect;
    out->type = info.Type;
    return 1;
}

int rr_drv_alloc_remote(uint32_t pid, size_t size, uint32_t protect, uint64_t* out) {
    (void)pid;
    if (!out || !size || size > 0x2000000u) return 0;
    void* mem = VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, protect);
    if (!mem) return 0;
    *out = (uint64_t)(uintptr_t)mem;
    return 1;
}

/* Small reads keep a success flag next to the value so callers can separate
 * "read zero" from "read failed". */
static RR_THREAD_LOCAL int t_read_state;

static void* small_read(uint64_t addr, size_t n, void* dst) {
    t_read_state = rr_read(addr, dst, n);
    return t_read_state ? dst : NULL;
}

uint64_t rr_u64(uint64_t addr) { uint64_t v = 0; small_read(addr, 8, &v); return v; }
uint32_t rr_u32(uint64_t addr) { uint32_t v = 0; small_read(addr, 4, &v); return v; }
int32_t rr_i32(uint64_t addr) { int32_t v = 0; small_read(addr, 4, &v); return v; }
float rr_f32(uint64_t addr) { float v = 0; small_read(addr, 4, &v); return v; }
int rr_ok(void) { return t_read_state; }

int rr_attach(const char* exe_name) {
    char path[MAX_PATH];
    DWORD len = GetModuleFileNameA(NULL, path, MAX_PATH);
    if (!len || len >= MAX_PATH) return 0;
    const char* base = path;
    for (const char* p = path; *p; ++p)
        if (*p == '\\' || *p == '/') base = p + 1;
    if (exe_name && *exe_name && _stricmp(base, exe_name) != 0) return 0;
    g_rr_pid = GetCurrentProcessId();
    return 1;
}

int rr_process_visible(uint32_t pid) {
    return pid && pid == GetCurrentProcessId() ? 1 : 0;
}

uint64_t rr_image_base(void) {
    if (!g_image_base) g_image_base = (uint64_t)(uintptr_t)GetModuleHandleA(NULL);
    return g_image_base;
}

uint64_t rr_peb(void) {
    return __readgsqword(0x60); /* GS:[0x60] is this thread's PEB. */
}

int rr_module(const char* name, uint64_t* base, uint32_t* size) {
    *base = 0;
    if (size) *size = 0;
    HMODULE mod = GetModuleHandleA(name);
    if (!mod) return 0;
    *base = (uint64_t)(uintptr_t)mod;
    if (size) {
        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)mod;
        if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
            PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE*)mod + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE)
                *size = nt->OptionalHeader.SizeOfImage;
        }
        if (!*size) {
            MODULEINFO info;
            if (GetModuleInformation(GetCurrentProcess(), mod, &info, sizeof(info)))
                *size = info.SizeOfImage;
        }
    }
    return *base != 0;
}

int rr_modules(char* names, uint64_t* bases, uint32_t* sizes, int max) {
    if (!names || !bases || max <= 0) return 0;
    HMODULE mods[256];
    DWORD needed = 0;
    if (!EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &needed)) return 0;
    int total = (int)(needed / sizeof(HMODULE));
    if (total > (int)(sizeof(mods) / sizeof(mods[0]))) total = (int)(sizeof(mods) / sizeof(mods[0]));
    int n = 0;
    for (int i = 0; i < total && n < max; i++) {
        char path[MAX_PATH];
        if (!GetModuleFileNameA(mods[i], path, MAX_PATH)) continue;
        const char* base = path;
        for (const char* p = path; *p; ++p)
            if (*p == '\\' || *p == '/') base = p + 1;
        snprintf(names + (size_t)n * 64, 64, "%s", base);
        bases[n] = (uint64_t)(uintptr_t)mods[i];
        if (sizes) {
            MODULEINFO info;
            sizes[n] = GetModuleInformation(GetCurrentProcess(), mods[i], &info, sizeof(info))
                           ? info.SizeOfImage : 0;
        }
        ++n;
    }
    return n;
}

int rr_scan(uint64_t start, uint64_t size, const uint8_t* pat, const char* mask,
            uint64_t* hits, int max_hits) {
    if (!start || !size || !pat || !mask || !hits || max_hits <= 0) return 0;
    size_t len = strlen(mask);
    if (!len || len > size) return 0;

    const size_t page = 0x1000;
    uint8_t page_buf[0x1000];
    int found = 0;
    for (size_t off = 0; off + len <= size && found < max_hits; ) {
        size_t chunk = page - (size_t)((start + off) & (page - 1));
        if (chunk > size - off) chunk = size - off;
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery((LPCVOID)(uintptr_t)(start + off), &mbi, sizeof(mbi)) ||
            mbi.State != MEM_COMMIT ||
            (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
            off += chunk;
            continue;
        }
        if (!guarded_read(page_buf, (const void*)(uintptr_t)(start + off), chunk)) {
            off += chunk;
            continue;
        }
        for (size_t i = 0; i + len <= chunk && found < max_hits; i++) {
            int matched = 1;
            for (size_t k = 0; k < len; k++) {
                if (mask[k] == 'x' && page_buf[i + k] != pat[k]) { matched = 0; break; }
            }
            if (matched) hits[found++] = start + off + (uint64_t)i;
        }
        off += chunk;
    }
    return found;
}

long rr_stat_calls(void) { return 0; }
long rr_stat_bytes(void) { return 0; }
void rr_stat_reset(void) { t_read_state = 0; }
