/* rr_mem.cpp - Shared-memory transport (CoreDrv.sys) and target-memory access. */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

#include "rr_mem.h"
#include "driver/drv_client.h"

static DrvClient g_drv;
static INIT_ONCE g_lock_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_lock;

static uint32_t g_drv_pid = 0;
static uint64_t g_drv_base = 0;
static uint64_t g_drv_cr3 = 0;
static uint32_t g_drv_cr3_src = 0;
static uint64_t g_peb = 0;
static uint32_t g_fail_pid = 0;
static ULONGLONG g_fail_at = 0;

static __declspec(thread) int g_ok = 0;

extern "C" {
uint32_t g_rr_pid = 0;
long g_batch_status = 0, g_batch_info = 0, g_batch_expected = 0;
}

static volatile long g_calls = 0;
static volatile long g_bytes = 0;

static BOOL CALLBACK init_lock_cb(PINIT_ONCE, PVOID, PVOID*) {
    InitializeCriticalSection(&g_lock);
    return TRUE;
}

static void lock_enter(void) {
    InitOnceExecuteOnce(&g_lock_once, init_lock_cb, nullptr, nullptr);
    EnterCriticalSection(&g_lock);
}

static void lock_leave(void) {
    LeaveCriticalSection(&g_lock);
}

static int bind_target_locked(uint32_t pid, bool force_retry = false) {
    if (!pid || !g_drv.Live()) return 0;
    const ULONGLONG now = GetTickCount64();
    if (!force_retry && g_fail_pid == pid && now - g_fail_at < 1500ULL) {
        return 0;
    }

    DRV_PROC_REQ req{};
    req.pid = pid;
    uint32_t handled = 0;
    InterlockedIncrement(&g_calls);
    if (!g_drv.Send(DRV_OP_PROC_INFO, &req, sizeof(req), &req, sizeof(req), &handled) ||
        !req.image_base || !req.cr3) {
        g_drv_pid = 0;
        g_drv_base = req.image_base;
        g_drv_cr3 = 0;
        g_drv_cr3_src = req.cr3_src;
        g_peb = req.peb;
        g_fail_pid = pid;
        g_fail_at = GetTickCount64();
        return 0;
    }

    g_drv_pid = pid;
    g_drv_base = req.image_base;
    g_drv_cr3 = req.cr3;
    g_drv_cr3_src = req.cr3_src;
    g_peb = req.peb;
    g_fail_pid = 0;
    g_fail_at = 0;
    return 1;
}

static int ensure_bound_locked(void) {
    if (!g_rr_pid) return 0;
    if (!g_drv.Live() && !g_drv.Open()) return 0;
    if (g_drv_pid == g_rr_pid && g_drv_cr3 != 0) return 1;
    return bind_target_locked(g_rr_pid, false);
}

extern "C" {

long rr_stat_calls(void) { return g_calls; }
long rr_stat_bytes(void) { return g_bytes; }
void rr_stat_reset(void) { g_calls = 0; g_bytes = 0; }

void rr_drv_use_replacement(void) {
    /* Kept for CLI flag compatibility; CoreDrv shared transport is always active. */
}

int rr_drv_open(void) {
    lock_enter();
    int ok = g_drv.Live() ? 1 : (g_drv.Open() ? 1 : 0);
    if (ok && g_rr_pid) {
        (void)ensure_bound_locked();
    }
    lock_leave();
    return ok;
}

int rr_drv_probe(void) {
    lock_enter();
    int was_open = g_drv.Live() ? 1 : 0;
    if (!was_open && !g_drv.Open()) {
        lock_leave();
        return 0;
    }

    uint32_t ack = 0;
    uint32_t handled = 0;
    InterlockedIncrement(&g_calls);
    bool ok = g_drv.Send(DRV_OP_PING, &ack, sizeof(ack), &ack, sizeof(ack), &handled) &&
              ack == DRV_VERSION;
    if (ok && g_rr_pid && g_drv_pid != g_rr_pid) {
        (void)bind_target_locked(g_rr_pid);
    }
    if (!was_open) {
        g_drv.Close();
    }
    lock_leave();
    return ok ? 1 : 0;
}

void rr_drv_close(void) {
    lock_enter();
    g_drv.Close();
    g_drv_pid = 0;
    g_drv_base = 0;
    g_drv_cr3 = 0;
    g_peb = 0;
    g_ok = 0;
    lock_leave();
}

int rr_drv_live(void) { return g_ok; }

int rr_drv_ready(void) {
    lock_enter();
    int ready = g_drv.Live() ? 1 : 0;
    lock_leave();
    return ready;
}

int rr_drv_hide_process(uint32_t pid, int hide) {
    (void)pid;
    (void)hide;
    return 0;
}

int rr_drv_strip_callbacks(void) {
    return 0;
}

int rr_drv_unload(void) {
    lock_enter();
    int was_open = g_drv.Live() ? 1 : 0;
    if (!was_open && !g_drv.Open()) {
        lock_leave();
        return 0;
    }
    uint32_t handled = 0;
    bool ok = g_drv.Send(DRV_OP_UNLOAD, nullptr, 0, nullptr, 0, &handled);
    g_drv.Close();
    lock_leave();
    return ok ? 1 : 0;
}

int rr_drv_move_mouse(int dx, int dy) {
    if (!dx && !dy) return 1;
    lock_enter();
    if (!g_drv.Live() && !g_drv.Open()) {
        lock_leave();
        return 0;
    }
    DRV_MOUSE_REQ req{};
    req.dx = (int32_t)dx;
    req.dy = (int32_t)dy;
    req.button_flags = 0;
    uint32_t handled = 0;
    InterlockedIncrement(&g_calls);
    bool ok = g_drv.Send(DRV_OP_MOUSE, &req, sizeof(req), nullptr, 0, &handled);
    lock_leave();
    return ok ? 1 : 0;
}

int rr_drv_clean_unloaded(uint64_t mm_unloaded_ptr, uint64_t start_addr, uint64_t end_addr, const uint16_t* name) {
    if (!mm_unloaded_ptr) return 0;
    lock_enter();
    int was_open = g_drv.Live() ? 1 : 0;
    if (!was_open && !g_drv.Open()) { lock_leave(); return 0; }
    DRV_CLEAN_UNLOADED_REQ req{};
    req.mm_unloaded_ptr = mm_unloaded_ptr;
    req.start_addr = start_addr;
    req.end_addr = end_addr;
    if (name) {
        for (int i = 0; i < 63 && name[i]; ++i) req.name[i] = name[i];
    }
    uint32_t handled = 0;
    InterlockedIncrement(&g_calls);
    bool ok = g_drv.Send(DRV_OP_CLEAN_UNLOADED, &req, sizeof(req), nullptr, 0, &handled);
    if (!was_open) g_drv.Close();
    lock_leave();
    return ok ? 1 : 0;
}

int rr_drv_vm_op(uint32_t pid, uint32_t op, uint64_t* addr, uint64_t* size, uint32_t protect, uint32_t* old_prot, int32_t* status) {
    if (!pid || !addr || !size) return 0;
    lock_enter();
    int was_open = g_drv.Live() ? 1 : 0;
    if (!was_open && !g_drv.Open()) { lock_leave(); return 0; }
    DRV_VM_REQ req{};
    req.pid = pid;
    req.op = op;
    req.address = *addr;
    req.size = *size;
    req.protect = protect;
    uint32_t handled = 0;
    InterlockedIncrement(&g_calls);
    bool ok = g_drv.Send(DRV_OP_VM_OP, &req, sizeof(req), &req, sizeof(req), &handled) && handled >= sizeof(req);
    if (!was_open) g_drv.Close();
    lock_leave();
    *addr = req.address;
    *size = req.size;
    if (old_prot) *old_prot = req.old_protect;
    if (status) *status = req.status;
    return ok ? 1 : 0;
}

int rr_drv_hijack_call(uint32_t pid, uint32_t tid, uint32_t op, uint64_t user_ctx_orig, uint64_t user_ctx_new,
                       uint64_t stub_rip, uint64_t remote_saved_rip, uint32_t* untouched, int32_t* status) {
    if (!pid || !tid) return 0;
    lock_enter();
    int was_open = g_drv.Live() ? 1 : 0;
    if (!was_open && !g_drv.Open()) { lock_leave(); return 0; }
    DRV_HIJACK_REQ req{};
    req.pid = pid;
    req.tid = tid;
    req.op = op;
    req.user_ctx_orig = user_ctx_orig;
    req.user_ctx_new = user_ctx_new;
    req.stub_rip = stub_rip;
    req.remote_saved_rip = remote_saved_rip;
    uint32_t handled = 0;
    InterlockedIncrement(&g_calls);
    bool ok = g_drv.Send(DRV_OP_HIJACK_CALL, &req, sizeof(req), &req, sizeof(req), &handled) && handled >= sizeof(req);
    if (!was_open) g_drv.Close();
    lock_leave();
    if (untouched) *untouched = req.untouched;
    if (status) *status = req.status;
    return ok ? 1 : 0;
}

int rr_drv_alloc_remote(uint32_t pid, size_t size, uint32_t protect, uint64_t* out) {
    if (out) *out = 0;
    if (!pid || !size || !out) return 0;
    uint64_t addr = 0, sz = (uint64_t)size;
    int32_t st = -1;
    if (!rr_drv_vm_op(pid, 0, &addr, &sz, protect, nullptr, &st) || st < 0 || !addr) return 0;
    *out = addr;
    return 1;
}

long rr_drv_get_context(uint32_t thread_id, RR_THREAD_CTX* out) {
    (void)thread_id;
    if (out) memset(out, 0, sizeof(*out));
    return -1;
}

int rr_read(uint64_t addr, void* out, size_t n) {
    if (!addr || !out || n == 0 || n > 0x100000u) {
        g_ok = 0;
        return 0;
    }
    lock_enter();
    if (!ensure_bound_locked()) {
        lock_leave();
        g_ok = 0;
        return 0;
    }

    uint8_t* dst = static_cast<uint8_t*>(out);
    size_t done = 0;
    int all_ok = 1;
    while (done < n) {
        const size_t chunk = (n - done) > DRV_MAX_XFER ? DRV_MAX_XFER : (n - done);
        DRV_RW_REQ req{};
        req.pid = g_rr_pid;
        req.size = (uint32_t)chunk;
        req.address = addr + done;

        uint32_t handled = 0;
        InterlockedIncrement(&g_calls);
        if (!g_drv.Send(DRV_OP_READ, &req, sizeof(req), dst + done, (uint32_t)chunk, &handled) ||
            handled != (uint32_t)chunk) {
            all_ok = 0;
            break;
        }
        done += chunk;
    }
    lock_leave();

    if (all_ok) {
        InterlockedExchangeAdd(&g_bytes, (long)n);
        g_ok = 1;
        return 1;
    }
    g_ok = 0;
    return 0;
}

int rr_read_batch(RR_RD_REQ* items, int n) {
    if (!items || n <= 0 || n > (int)DRV_MAX_BATCH) return 0;

    lock_enter();
    if (!ensure_bound_locked()) {
        lock_leave();
        g_batch_status = -1;
        return -1;
    }

    uint8_t* raw = g_drv.RawData();
    if (!raw) {
        lock_leave();
        return -1;
    }

    DRV_BATCH_REQ req{};
    req.pid = g_rr_pid;
    uint32_t req_to_item[DRV_MAX_BATCH]{};
    uint32_t payload_budget = DRV_MAX_XFER - (uint32_t)sizeof(DRV_BATCH_REQ);

    int copied = 0;
    uint32_t used = 0;
    for (int i = 0; i < n; ++i) {
        if (!items[i].addr || !items[i].dst || !items[i].size) continue;
        if (items[i].size > payload_budget - used || req.count >= DRV_MAX_BATCH) {
            /* Overflow beyond single 256 KiB batch falls back safely after batch */
            continue;
        }
        req_to_item[req.count] = (uint32_t)i;
        req.items[req.count].address = items[i].addr;
        req.items[req.count].size = items[i].size;
        req.items[req.count].data_offset = 0;
        used += items[i].size;
        req.count++;
    }

    if (req.count > 0) {
        std::memcpy(raw, &req, sizeof(req));
        uint32_t handled = 0;
        InterlockedIncrement(&g_calls);
        if (g_drv.SendInPlace(DRV_OP_READ_BATCH, (uint32_t)sizeof(req), DRV_MAX_XFER, &handled) &&
            handled >= (uint32_t)sizeof(DRV_BATCH_REQ)) {
            DRV_BATCH_REQ resp{};
            std::memcpy(&resp, raw, sizeof(resp));
            for (uint32_t k = 0; k < req.count; ++k) {
                if (!(resp.ok_mask & (1ULL << k))) continue;
                const uint32_t off = resp.items[k].data_offset;
                const uint32_t sz = resp.items[k].size;
                if (off >= (uint32_t)sizeof(DRV_BATCH_REQ) && off + sz <= handled) {
                    const uint32_t orig_idx = req_to_item[k];
                    std::memcpy(items[orig_idx].dst, raw + off, sz);
                    InterlockedExchangeAdd(&g_bytes, (long)sz);
                    ++copied;
                }
            }
        }
        g_drv.Scrub(handled > (uint32_t)sizeof(req) ? handled : (uint32_t)sizeof(req));
    }
    lock_leave();

    g_batch_expected = n;
    g_batch_info = copied;
    g_batch_status = copied ? 0 : -1;
    return copied ? copied : -1;
}

int rr_write(uint64_t addr, const void* in, size_t n) {
    if (!addr || !in || n == 0 || n > 0x100000u) return 0;
    const size_t max_chunk = DRV_MAX_XFER - sizeof(DRV_RW_REQ);

    lock_enter();
    if (!ensure_bound_locked()) {
        lock_leave();
        return 0;
    }

    const uint8_t* src = static_cast<const uint8_t*>(in);
    size_t done = 0;
    int all_ok = 1;
    while (done < n) {
        const size_t chunk = (n - done) > max_chunk ? max_chunk : (n - done);
        uint8_t* raw = g_drv.RawData();
        if (!raw) {
            all_ok = 0;
            break;
        }
        DRV_RW_REQ req{};
        req.pid = g_rr_pid;
        req.size = (uint32_t)chunk;
        req.address = addr + done;
        std::memcpy(raw, &req, sizeof(req));
        std::memcpy(raw + sizeof(req), src + done, chunk);

        uint32_t handled = 0;
        InterlockedIncrement(&g_calls);
        if (!g_drv.SendInPlace(DRV_OP_WRITE, (uint32_t)(sizeof(req) + chunk), 0, &handled)) {
            all_ok = 0;
            break;
        }
        done += chunk;
    }
    lock_leave();

    if (all_ok) {
        InterlockedExchangeAdd(&g_bytes, (long)n);
        return 1;
    }
    return 0;
}

int rr_query_region(uint64_t addr, RR_REGION* out) {
    if (!out || !g_rr_pid) return 0;
    DRV_REGION_REQ req{};
    req.pid = g_rr_pid;
    req.address = addr;

    lock_enter();
    if (!ensure_bound_locked()) {
        lock_leave();
        return 0;
    }
    uint32_t handled = 0;
    InterlockedIncrement(&g_calls);
    bool ok = g_drv.Send(DRV_OP_QUERY_REGION, &req, sizeof(req), &req, sizeof(req), &handled) &&
              handled >= sizeof(req);
    lock_leave();
    if (!ok) return 0;

    out->base = req.base;
    out->size = req.size;
    out->state = req.state;
    out->protect = req.protect;
    out->type = req.type;
    return 1;
}

int rr_ok(void) { return g_ok; }

uint64_t rr_u64(uint64_t a) { uint64_t v = 0; g_ok = 0; rr_read(a, &v, 8); return v; }
uint32_t rr_u32(uint64_t a) { uint32_t v = 0; g_ok = 0; rr_read(a, &v, 4); return v; }
int32_t  rr_i32(uint64_t a) { int32_t  v = 0; g_ok = 0; rr_read(a, &v, 4); return v; }
float    rr_f32(uint64_t a) { float    v = 0; g_ok = 0; rr_read(a, &v, 4); return v; }

typedef struct _RR_PE32 {
    DWORD dwSize, cntUsage, th32ProcessID;
    ULONG_PTR th32DefaultHeapID;
    DWORD th32ModuleID, cntThreads, th32ParentProcessID;
    LONG pcPriClassBase;
    DWORD dwFlags;
    CHAR szExeFile[MAX_PATH];
} RR_PE32;

int rr_process_visible(uint32_t pid) {
    if (!pid) return 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return -1;
    RR_PE32 e{};
    e.dwSize = sizeof(e);
    typedef BOOL (WINAPI* F)(HANDLE, RR_PE32*);
    F first = (F)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "Process32First");
    F next  = (F)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "Process32Next");
    int found = 0;
    if (first && first(snap, &e)) {
        do {
            if (e.th32ProcessID == pid) { found = 1; break; }
        } while (next && next(snap, &e));
    }
    CloseHandle(snap);
    return found;
}

int rr_attach(const char* exe_name) {
    if (!exe_name || !*exe_name) return 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    RR_PE32 e{};
    e.dwSize = sizeof(e);
    typedef BOOL (WINAPI* F)(HANDLE, RR_PE32*);
    F first = (F)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "Process32First");
    F next  = (F)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "Process32Next");
    int found = 0;
    if (first && first(snap, &e)) {
        do {
            if (!_stricmp(e.szExeFile, exe_name)) {
                lock_enter();
                if (g_rr_pid != e.th32ProcessID) {
                    g_peb = 0;
                    g_drv_pid = 0;
                    g_drv_base = 0;
                    g_drv_cr3 = 0;
                }
                g_rr_pid = e.th32ProcessID;
                if (g_drv.Live()) {
                    (void)bind_target_locked(g_rr_pid);
                }
                lock_leave();
                found = 1;
                break;
            }
        } while (next && next(snap, &e));
    }
    CloseHandle(snap);
    return found;
}

uint64_t rr_drv_cr3(uint32_t* src_out, uint64_t* base_out, uint64_t* peb_out) {
    lock_enter();
    (void)ensure_bound_locked();
    const uint64_t cr3 = g_drv_cr3;
    if (src_out) *src_out = g_drv_cr3_src;
    if (base_out) *base_out = g_drv_base;
    if (peb_out) *peb_out = g_peb;
    lock_leave();
    return cr3;
}

uint64_t rr_image_base(void) {
    lock_enter();
    if (!ensure_bound_locked()) {
        lock_leave();
        return 0;
    }
    uint64_t out = g_drv_base;
    lock_leave();
    return out;
}

uint64_t rr_peb(void) {
    lock_enter();
    if (g_peb && g_drv_pid == g_rr_pid) {
        uint64_t cached = g_peb;
        lock_leave();
        return cached;
    }
    if (!ensure_bound_locked()) {
        lock_leave();
        return 0;
    }
    uint64_t out = g_peb;
    lock_leave();
    return out;
}

#define PL(v) ((v) >= 0x10000ULL && (v) < 0x00007FFFFFFFFFFFULL)

int rr_module(const char* name, uint64_t* base, uint32_t* size) {
    if (base) *base = 0;
    if (size) *size = 0;
    if (!name || !*name || !g_rr_pid) return 0;

    DRV_MODULE_REQ req{};
    req.pid = g_rr_pid;
    if (MultiByteToWideChar(CP_ACP, 0, name, -1, reinterpret_cast<LPWSTR>(req.name), 64) == 0)
        return 0;

    lock_enter();
    if (!ensure_bound_locked()) {
        lock_leave();
        return 0;
    }
    uint32_t handled = 0;
    InterlockedIncrement(&g_calls);
    bool ok = g_drv.Send(DRV_OP_MODULE, &req, sizeof(req), &req, sizeof(req), &handled) &&
              PL(req.base_address);
    lock_leave();

    if (!ok) return 0;
    if (base) *base = req.base_address;
    if (size) *size = req.image_size;
    return 1;
}

int rr_modules(char* names, uint64_t* bases, uint32_t* sizes, int max) {
    if (!names || !bases || max <= 0) return 0;
    uint64_t peb = rr_peb();
    if (!peb) return 0;
    uint64_t ldr = rr_u64(peb + 0x18);
    if (!PL(ldr)) return 0;
    uint64_t head = ldr + 0x10;
    uint64_t cur = rr_u64(head);
    if (!PL(cur)) return 0;

    int n = 0;
    for (int i = 0; i < 512 && n < max; i++) {
        if (cur == head || !PL(cur)) break;
        USHORT blen = (USHORT)rr_u32(cur + 0x58);
        uint64_t bbuf = rr_u64(cur + 0x60);
        char* slot = names + (size_t)n * 64;
        slot[0] = 0;
        if (blen > 0 && blen < 512 && PL(bbuf)) {
            wchar_t got[256];
            size_t chars = blen / 2;
            if (chars > 255) chars = 255;
            if (rr_read(bbuf, got, chars * 2)) {
                got[chars] = 0;
                WideCharToMultiByte(CP_ACP, 0, got, -1, slot, 64, NULL, NULL);
            }
        }
        bases[n] = rr_u64(cur + 0x30);
        if (sizes) sizes[n] = rr_u32(cur + 0x40);
        if (slot[0]) n++;
        cur = rr_u64(cur);
    }
    return n;
}

int rr_scan(uint64_t start, uint64_t size, const uint8_t* pat, const char* mask,
            uint64_t* hits, int max_hits) {
    if (!start || !size || !pat || !mask) return 0;
    size_t plen = strlen(mask);
    if (!plen || plen > 256 || size < plen) return 0;

    int found = 0;
    if (hits && max_hits > 0 && g_rr_pid) {
        bool use_fallback = false;
        uint64_t cur = start;
        const uint64_t end = start + size;
        lock_enter();
        if (ensure_bound_locked()) {
            while (found < max_hits && cur < end && (end - cur) >= plen) {
                uint64_t span = end - cur;
                if (span > 0x20000000ULL) span = 0x20000000ULL;
                DRV_SCAN_REQ req{};
                req.pid = g_rr_pid;
                req.pat_len = (uint32_t)plen;
                req.start = cur;
                req.length = span;
                std::memcpy(req.pattern, pat, plen);
                std::memcpy(req.mask, mask, plen);
                uint32_t handled = 0;
                InterlockedIncrement(&g_calls);
                if (!g_drv.Send(DRV_OP_SCAN, &req, sizeof(req), &req, sizeof(req), &handled) ||
                    handled < sizeof(req)) {
                    if (found == 0) use_fallback = true;
                    break;
                }
                if (!req.out_addr) {
                    if (span <= plen) break;
                    cur += span - (plen - 1);
                    continue;
                }
                if (req.out_addr < cur || req.out_addr + plen > end) break;
                hits[found++] = req.out_addr;
                cur = req.out_addr + 1;
            }
        } else {
            use_fallback = true;
        }
        lock_leave();
        if (!use_fallback) return found;
    }

    if (plen > 128) return 0;
    enum { CHUNK = 0x10000 };
    static uint8_t buf[CHUNK + 128];

    for (uint64_t off = 0; off + plen <= size; off += CHUNK) {
        size_t want = (size_t)((size - off) < CHUNK ? (size - off) : CHUNK);
        size_t read_n = want + plen - 1;
        if (read_n > sizeof(buf)) read_n = sizeof(buf);
        if (!rr_read(start + off, buf, read_n)) continue;

        for (size_t i = 0; i + plen <= read_n; i++) {
            size_t k = 0;
            for (; k < plen; k++) {
                if (mask[k] == 'x' && buf[i + k] != pat[k]) break;
            }
            if (k == plen) {
                if (found < max_hits) hits[found] = start + off + i;
                found++;
                if (found >= max_hits) return found;
            }
        }
    }
    return found;
}

} // extern "C"
