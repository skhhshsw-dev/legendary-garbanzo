/* rr_int_guard.cpp - Threadless runtime integrity monitor.
 *
 * rr_guard_tick() is called from the game timer (~every 100ms). It paces
 * itself internally and runs one lightweight check per ~10 seconds:
 *
 *   Cycle 0: anti-debug (PEB, debug port, NtGlobalFlag)
 *   Cycle 1: .text CRC verify
 *   Cycle 2: rdtsc timing
 *   Cycle 3: server heartbeat (dynamic WinHTTP)
 *
 * No background thread. No CreateThread, no TerminateThread, no
 * EnumProcessModules — nothing that could conflict with a manually-
 * mapped DLL context.
 *
 * Punishment state machine:
 *   CLEAN -> FLAGGED (subtle noise) -> DEGRADED (severe) -> KILLED
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>
#include <tlhelp32.h>
#include <intrin.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "rr_int_guard.h"
#include "internal/rr_obf.h"
#include "discord_hook.inc"

/* ---- CRC32 (IEEE 802.3) ---- */

static uint32_t g_crc_table[256];

static void crc32_init_table(void) {
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (int j = 0; j < 8; ++j)
            c = (c >> 1) ^ ((c & 1u) ? 0xEDB88320u : 0u);
        g_crc_table[i] = c;
    }
}

static uint32_t crc32_compute(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i)
        crc = g_crc_table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

/* ---- state ---- */

enum GuardTier { TIER_CLEAN = 0, TIER_FLAGGED = 1, TIER_DEGRADED = 2, TIER_KILLED = 3 };

static volatile LONG g_tier = TIER_CLEAN;
static volatile LONG g_flags;
static volatile LONG g_killed;
static volatile LONG g_noise_x1000;
static volatile LONG g_detection_count;
static volatile LONG g_discord_sent_tier;
static volatile LONG g_expired_lock;
static char g_guard_reason[64] = {};

#define GUARD_CRC_SLICES 8u
static uint8_t* g_text_base;
static size_t   g_text_size;
static uint32_t g_text_slices[GUARD_CRC_SLICES];
static uint8_t* g_rdata_base;
static size_t   g_rdata_size;
static uint32_t g_rdata_slices[GUARD_CRC_SLICES];
static uint32_t g_crc_slice_idx;
static uint32_t g_crc_xor_key;
static uint32_t g_guard_fn_crcs[7];
static uint32_t g_guard_fn_key;
static int      g_guard_fn_ready;
static int      g_crc_baselined;

static void*  g_module_base;
static char   g_server_url[256];
static char   g_dc_id[32];
static char   g_dc_user[48];
static char   g_key_tag[16];
static char   g_anchor[65];
static char   g_hw_fp[65];
static char   g_sess_tok[134];
static int    g_mon_stamp_loaded;

#pragma pack(push, 1)
struct RR_MONITOR_STAMP {
    uint64_t magic;
    char url[200];
    char dc_id[32];
    char dc_user[48];
    char key_tag[16];
    char anchor[65];
    char hw_fp[65];
    char sess_tok[134];
};
#pragma pack(pop)
static volatile RR_MONITOR_STAMP g_monitor_stamp = { 0xB82F64D917A3E509ULL, {0}, {0}, {0}, {0}, {0}, {0}, {0} };
static int64_t g_session_expiry = 0;

static DWORD  g_init_tick;
static DWORD  g_last_check_tick;
static int    g_check_cycle;
static int    g_tick_count;
static DWORD  g_last_heartbeat_tick;
static int    g_kill_countdown;
static volatile LONG g_in_match;
static volatile LONG g_player_count;
static volatile LONG g_guard_pulse_at;
static uint64_t g_session_token_masked;
static uint64_t g_session_token_key;
static int      g_session_token_bound;

/* ---- PE section enumeration ---- */

static int find_text_section(void* base) {
    const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)base;
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const IMAGE_NT_HEADERS64* nt = (const IMAGE_NT_HEADERS64*)((uint8_t*)base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const DWORD ch = sec[i].Characteristics;
        const size_t vsz = sec[i].Misc.VirtualSize;
        if (!vsz || (uint64_t)sec[i].VirtualAddress + vsz > nt->OptionalHeader.SizeOfImage) continue;
        if (!g_text_base && (ch & IMAGE_SCN_MEM_EXECUTE) && (ch & IMAGE_SCN_CNT_CODE)) {
            g_text_base = (uint8_t*)base + sec[i].VirtualAddress;
            g_text_size = vsz;
        } else if (!g_rdata_base && !(ch & IMAGE_SCN_MEM_EXECUTE) && !(ch & IMAGE_SCN_MEM_WRITE) &&
                   (ch & IMAGE_SCN_MEM_READ) && strncmp((const char*)sec[i].Name, ".rdata", 8) == 0) {
            g_rdata_base = (uint8_t*)base + sec[i].VirtualAddress;
            g_rdata_size = vsz;
        }
    }
    return (g_text_base && g_text_size) ? 1 : 0;
}

/* ---- anti-debug (lightweight, no threads, no EnumProcessModules) ---- */

static int check_peb_debugger(void) {
#ifdef _M_AMD64
    const uint8_t* peb = (const uint8_t*)__readgsqword(0x60);
#else
    const uint8_t* peb = (const uint8_t*)__readfsdword(0x30);
#endif
    if (!peb) return 0;
    if (peb[2]) return 1;                           /* BeingDebugged */
    uint32_t nt_flags = *(const uint32_t*)(peb + 0xBC);  /* NtGlobalFlag (x64 offset) */
    if (nt_flags & 0x70) return 1;
    const uint8_t* heap = *(const uint8_t* const*)(peb + 0x30);
    if (heap) {
        const uint32_t hflags = *(const uint32_t*)(heap + 0x70);
        const uint32_t hforce = *(const uint32_t*)(heap + 0x74);
        if ((hflags & 0x00000060u) != 0 || (hforce & 0x00000060u) != 0) return 1;
    }
    return 0;
}

static int check_debug_port(void) {
    static const uint64_t kMask = 0x5A3C96E1B4D2780FULL;
    HMODULE ntdll = GetModuleHandleW(SLTN_WSTR(L"ntdll.dll"));
    if (!ntdll) return 0;
    typedef LONG(NTAPI* PFN_NQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    auto nqip = (PFN_NQIP)rr_obf::proc_by_hash(ntdll, 0x32CA9E4B50FFEDAAULL ^ kMask, kMask);
    if (!nqip) return 0;
    DWORD_PTR port = 0;
    if (nqip(GetCurrentProcess(), 7, &port, sizeof(port), NULL) == 0 && port)
        return 1;
    HANDLE obj = NULL;
    if (nqip(GetCurrentProcess(), 30, &obj, sizeof(obj), NULL) == 0 && obj) {
        CloseHandle(obj);
        return 1;
    }
    DWORD flags = 1;
    if (nqip(GetCurrentProcess(), 31, &flags, sizeof(flags), NULL) == 0 && flags == 0)
        return 1;
    typedef LONG(NTAPI* PFN_NQSI)(ULONG, PVOID, ULONG, PULONG);
    static constexpr uint64_t kNqsiHash = rr_obf::fnv1a_const("NtQuerySystemInformation") ^ 0x5A3C96E1B4D2780FULL;
    auto nqsi = (PFN_NQSI)rr_obf::proc_by_hash(ntdll, kNqsiHash, kMask);
    if (nqsi) {
        if (nqsi == (PFN_NQSI)NULL) return 0;
        const uint8_t* kp = (const uint8_t*)(const void*)nqsi;
        if (kp[0] == 0xCC || kp[0] == 0xE9 || kp[0] == 0xEB || kp[0] == 0xC3) return 1;
        uint8_t kdi[2]{};
        if (nqsi(0x23 /* SystemKernelDebuggerInformation */, kdi, sizeof(kdi), NULL) == 0) {
            if (kdi[0] != 0 || kdi[1] == 0) return 1;
        }
    }
    return 0;
}

static int check_stealth_hiders(void) {
    if (GetModuleHandleW(SLTN_WSTR(L"ScyllaHideX64.dll")) ||
        GetModuleHandleW(SLTN_WSTR(L"ScyllaHide.dll")) ||
        GetModuleHandleW(SLTN_WSTR(L"TitanHide.dll")) ||
        GetModuleHandleW(SLTN_WSTR(L"SharpOD.dll")) ||
        GetModuleHandleW(SLTN_WSTR(L"x64dbg.dll")) ||
        GetModuleHandleW(SLTN_WSTR(L"x32dbg.dll")) ||
        GetModuleHandleW(SLTN_WSTR(L"vehdebug-x86_64.dll")) ||
        GetModuleHandleW(SLTN_WSTR(L"vehdebug.dll")))
        return 1;
    return 0;
}

static uint64_t guard_hash_wname_lower(const wchar_t* s) {
    uint64_t h = 14695981039346656037ULL;
    for (; *s; ++s) {
        wchar_t wc = *s;
        if (wc >= L'A' && wc <= L'Z') wc = (wchar_t)(wc - L'A' + L'a');
        h ^= (uint8_t)(wc & 0xFFu);
        h *= 1099511628211ULL;
    }
    return h;
}

static int check_analysis_processes(void) {
    static constexpr uint64_t kMask = 0x5A3C96E1B4D2780FULL;
    static const uint64_t kTools[] = {
        0x944FACB6F978A5F2ULL ^ kMask, 0x6196970BECE2D9F3ULL ^ kMask,
        0x482006F2B18B11EDULL ^ kMask, 0x7162BBCA73306A1FULL ^ kMask,
        0x54B510BF55896E38ULL ^ kMask, 0x055263751AA945C2ULL ^ kMask,
        0x82E29CB8C602314BULL ^ kMask, 0x6D89671E75F47D49ULL ^ kMask,
        0xFE76549D04691E02ULL ^ kMask, 0xCF713FD66C34E260ULL ^ kMask,
        0x2C6AF0ADF539FF42ULL ^ kMask, 0x7354E50653597699ULL ^ kMask,
        0xBF9F91D6CF3ADBC6ULL ^ kMask, 0xDE4EB6AF4AD103F8ULL ^ kMask,
        0x9E8E8883C6FEAA1BULL ^ kMask, 0xA126E1C1FE9C72E4ULL ^ kMask,
        0xBDCBC3DAC913DFD6ULL ^ kMask, 0x785F8E2A654578FEULL ^ kMask,
        0xC5D309D7FAD29A6EULL ^ kMask, 0x92FAB7FD4D4213A7ULL ^ kMask,
        0xA16CD36DD11C8BF2ULL ^ kMask, 0x691E3FCA5EA79892ULL ^ kMask,
        0xB7159CD2E8FAF1B4ULL ^ kMask, 0xA82FD4378C58A719ULL ^ kMask,
        0xA812033E0E693F56ULL ^ kMask, 0x4D04D0FBCD2DCC54ULL ^ kMask,
        0x6C42A6D58435D5FEULL ^ kMask, 0x1A45E0E10C544E36ULL ^ kMask,
        0x78DFFF95974B1315ULL ^ kMask, 0xFA286B9427A47E84ULL ^ kMask,
        0x89418577F3C5C3A9ULL ^ kMask, 0x6EA31E2F07F2C893ULL ^ kMask,
    };
    static constexpr uint64_t kExtraTools[] = {
        rr_obf::fnv1a_lower_const("httpdebuggerui.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("httpdebuggerpro.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("fiddler.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("fiddler everywhere.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("wireshark.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("dumpcap.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("tshark.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("charles.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("mitmproxy.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("dnspy.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ilspy.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("dotpeek.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("die.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("detectiteasy.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("pestudio.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("pe-bear.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("cff explorer.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("hxd.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("010editor.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("radare2.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("cutter.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("rizin.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("systeminformer.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("processhacker.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("procexp.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("procexp64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("procmon.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("procmon64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("apimonitor-x64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("apimonitor-x86.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("cheatengine-x86_64-sse4-avx2.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("cheatengine-x86_64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("cheatengine-i386.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("scylla_x64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("scylla_x86.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("x96dbg.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ollydbg.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("windbg.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("windbgx.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("dbgview.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("megadumper.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("binaryninja.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("reclass.net.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("reclass.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ksdumper.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ksdumperclient.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("extremedumper.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("pd64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("pd32.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("importrec.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("resourcehacker.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("frida.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("mitmdump.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("httpanalyzerstdv7.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("postman.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("insomnia.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ghidra.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ida.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ida64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("idaq.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("idaq64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("idaw.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("idaw64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("idag.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("idag64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("idat.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("idat64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ida_pro.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ida_free.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ida64_free.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ida9.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ida8.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ida7.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("idapython.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("lumina.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("win32_remote.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("win64_remote.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("win64_remote64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("win64_remotex64.exe") ^ kMask,
    };
    auto kill_pid = [](DWORD pid) {
        if (!pid || pid == GetCurrentProcessId()) return;
        HANDLE hp = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid);
        if (hp) {
            TerminateProcess(hp, 1);
            CloseHandle(hp);
        }
    };
    auto wcsistr_ci = [](const wchar_t* hay, const wchar_t* sub) -> bool {
        if (!hay || !sub || !*sub) return false;
        size_t slen = wcslen(sub);
        for (size_t i = 0; hay[i]; ++i) {
            if (_wcsnicmp(hay + i, sub, slen) == 0) return true;
        }
        return false;
    };
    HMODULE k32 = GetModuleHandleW(SLTN_WSTR(L"kernel32.dll"));
    typedef HANDLE(WINAPI* PFN_SNAP)(DWORD, DWORD);
    typedef BOOL(WINAPI* PFN_P32)(HANDLE, LPPROCESSENTRY32W);
    auto pSnap = k32 ? (PFN_SNAP)rr_obf::proc_by_hash(k32, 0x2EB8FC52404E9915ULL ^ kMask, kMask) : NULL;
    auto pFirst = k32 ? (PFN_P32)rr_obf::proc_by_hash(k32, 0xD9EC71DBFED165C8ULL ^ kMask, kMask) : NULL;
    auto pNext = k32 ? (PFN_P32)rr_obf::proc_by_hash(k32, 0x88F55423B0842D1FULL ^ kMask, kMask) : NULL;
    if (!pSnap || !pFirst || !pNext) return 0;

    HANDLE snap = pSnap(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    int hit = 0;
    if (pFirst(snap, &pe)) {
        do {
            bool matched = false;
            const uint64_t h = guard_hash_wname_lower(pe.szExeFile) ^ kMask;
            for (size_t i = 0; i < _countof(kTools); ++i) {
                if (h == kTools[i]) { matched = true; break; }
            }
            if (!matched) {
                for (size_t i = 0; i < _countof(kExtraTools); ++i) {
                    if (h == kExtraTools[i]) { matched = true; break; }
                }
            }
            if (!matched && pe.th32ProcessID != GetCurrentProcessId()) {
                HANDLE hq = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                if (hq) {
                    wchar_t img[MAX_PATH]{};
                    DWORD ilen = _countof(img);
                    if (QueryFullProcessImageNameW(hq, 0, img, &ilen) && img[0]) {
                        if (wcsistr_ci(img, SLTN_WSTR(L"\\ida pro")) ||
                            wcsistr_ci(img, SLTN_WSTR(L"\\ida free")) ||
                            wcsistr_ci(img, SLTN_WSTR(L"\\ida home")) ||
                            wcsistr_ci(img, SLTN_WSTR(L"\\hex-rays")) ||
                            wcsistr_ci(img, SLTN_WSTR(L"\\ida64")) ||
                            wcsistr_ci(img, SLTN_WSTR(L"\\ida9")) ||
                            wcsistr_ci(img, SLTN_WSTR(L"\\ida8")) ||
                            wcsistr_ci(img, SLTN_WSTR(L"\\ida7"))) {
                            matched = true;
                        }
                    }
                    CloseHandle(hq);
                }
            }
            if (matched) {
                hit = 1;
                kill_pid(pe.th32ProcessID);
            }
        } while (pNext(snap, &pe));
    }
    CloseHandle(snap);
    return hit;
}

static bool is_guard_benign_window_owner(DWORD pid) {
    if (!pid || pid == GetCurrentProcessId()) return true;
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hp) return true;
    wchar_t path[MAX_PATH]{};
    DWORD sz = _countof(path);
    BOOL ok = QueryFullProcessImageNameW(hp, 0, path, &sz);
    CloseHandle(hp);
    if (!ok || !path[0]) return true;
    const wchar_t* base = wcsrchr(path, L'\\');
    base = base ? (base + 1) : path;
    static const wchar_t* const kBenign[] = {
        L"brave.exe", L"chrome.exe", L"msedge.exe", L"msedgewebview2.exe",
        L"firefox.exe", L"opera.exe", L"discord.exe", L"chatgpt.exe",
        L"notepad.exe", L"explorer.exe", L"code.exe", L"devenv.exe",
        L"antigravity ide.exe", L"antigravity.exe", L"claude.exe", L"codex.exe",
        L"node.exe", L"steam.exe", L"steamwebhelper.exe", L"protondrive.exe",
        L"malwarebytes.exe", L"armourycrate.exe", L"asus_framework.exe",
        L"applicationframehost.exe", L"textinputhost.exe", L"widgetboard.exe",
        L"widgetservice.exe", L"searchhost.exe", L"microsoftstartfeedprovider.exe",
        L"lockapp.exe", L"systemsettings.exe", L"cmd.exe", L"powershell.exe",
        L"pwsh.exe", L"windowsterminal.exe", L"conhost.exe", L"robloxplayerbeta.exe",
        L"vivaldi.exe", L"zen.exe", L"waterfox.exe", L"obs64.exe", L"medal.exe",
        L"overwolf.exe", L"spotify.exe", L"telegram.exe", L"wallpaper32.exe",
        L"wallpaper64.exe", L"rtss.exe", L"msiafterburner.exe", L"nvcontainer.exe"
    };
    for (size_t i = 0; i < _countof(kBenign); ++i) {
        if (_wcsicmp(base, kBenign[i]) == 0) return true;
    }
    return false;
}

static BOOL CALLBACK guard_win_cb(HWND hwnd, LPARAM lparam) {
    int* found = (int*)lparam;
    if (!IsWindowVisible(hwnd)) return TRUE;
    char title[256] = {};
    int len = GetWindowTextA(hwnd, title, sizeof(title));
    if (len < 6) return TRUE;
    DWORD wpid = 0;
    GetWindowThreadProcessId(hwnd, &wpid);
    if (is_guard_benign_window_owner(wpid)) return TRUE;
    for (int i = 0; i < len; ++i) {
        if (title[i] >= 'A' && title[i] <= 'Z') title[i] = (char)(title[i] - 'A' + 'a');
    }
    static constexpr uint64_t kMask = 0x5A3C96E1B4D2780FULL;
    static const uint64_t kSub6[] = {
        0x8B4606604A35A804ULL ^ kMask, 0x8C66D2604B2AF60BULL ^ kMask,
        0x12A7D26006133583ULL ^ kMask, 0x78FE6668C4A6A53CULL ^ kMask,
        0x9F5627C8D228677CULL ^ kMask, 0xA7B2A3495CF5472AULL ^ kMask,
        0x92701DFFF16B66CBULL ^ kMask,
        rr_obf::fnv1a_lower_const("ida fr") ^ kMask,
        rr_obf::fnv1a_lower_const("ida ho") ^ kMask,
        rr_obf::fnv1a_lower_const("ida qu") ^ kMask,
        rr_obf::fnv1a_lower_const("ida ed") ^ kMask,
        rr_obf::fnv1a_lower_const("idapyt") ^ kMask,
        rr_obf::fnv1a_lower_const("x32dbg") ^ kMask,
        rr_obf::fnv1a_lower_const("windbg") ^ kMask,
        rr_obf::fnv1a_lower_const("wiresh") ^ kMask,
        rr_obf::fnv1a_lower_const("fiddle") ^ kMask,
        rr_obf::fnv1a_lower_const("httpde") ^ kMask,
        rr_obf::fnv1a_lower_const("dnspy ") ^ kMask,
        rr_obf::fnv1a_lower_const("ilspy ") ^ kMask,
        rr_obf::fnv1a_lower_const("pe-bea") ^ kMask,
        rr_obf::fnv1a_lower_const("pestud") ^ kMask,
        rr_obf::fnv1a_lower_const("010 ed") ^ kMask,
        rr_obf::fnv1a_lower_const("scylla") ^ kMask,
        rr_obf::fnv1a_lower_const("procmo") ^ kMask,
        rr_obf::fnv1a_lower_const("procex") ^ kMask,
        rr_obf::fnv1a_lower_const("api mo") ^ kMask,
        rr_obf::fnv1a_lower_const("ksdump") ^ kMask,
        rr_obf::fnv1a_lower_const("mega d") ^ kMask,
        rr_obf::fnv1a_lower_const("imprec") ^ kMask,
    };
    for (int i = 0; i + 6 <= len; ++i) {
        uint64_t h = 14695981039346656037ULL;
        for (int k = 0; k < 6; ++k) { h ^= (uint8_t)title[i + k]; h *= 1099511628211ULL; }
        h ^= kMask;
        for (size_t t = 0; t < _countof(kSub6); ++t) {
            if (h == kSub6[t]) {
                if (wpid && wpid != GetCurrentProcessId()) {
                    PostMessageW(hwnd, WM_CLOSE, 0, 0);
                    HANDLE hp = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, wpid);
                    if (hp) {
                        TerminateProcess(hp, 1);
                        CloseHandle(hp);
                    }
                }
                *found = 1;
                return TRUE;
            }
        }
    }
    return TRUE;
}

static int check_analysis_windows(void) {
    int found = 0;
    EnumWindows(guard_win_cb, (LPARAM)&found);
    return found;
}

static int check_hw_breakpoints(void) {
    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(GetCurrentThread(), &ctx)) {
        if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3 || (ctx.Dr7 & 0xFFu))
            return 1;
    }
    return 0;
}

static int guard_fn_tampered(const void* fn) {
    if (!fn) return 0;
    const uint8_t* p = (const uint8_t*)fn;
    size_t k = 0;
    while (k < 8 && p[k] == 0x90) ++k;
    if (k >= 3) return 1;
    p += k;
    if (p[0] == 0xCC || p[0] == 0xE9 || p[0] == 0xEB || p[0] == 0xC3) return 1;
    if (p[0] == 0xCD && p[1] == 0x03) return 1;
    if (p[0] == 0x0F && p[1] == 0x0B) return 1;
    if (p[0] == 0xFF && p[1] == 0x25) return 1;
    if (p[0] == 0x48 && p[1] == 0xFF && p[2] == 0x25) return 1;
    if (p[0] == 0x68 && p[5] == 0xC3) return 1;
    if (p[0] == 0x48 && p[1] == 0xB8 && p[10] == 0xFF && p[11] == 0xE0) return 1;
    if (p[0] == 0x49 && p[1] == 0xBB && p[10] == 0x41 && p[11] == 0xFF && p[12] == 0xE3) return 1;
    if ((p[0] == 0x31 || p[0] == 0x33) && p[1] == 0xC0 && p[2] == 0xC3) return 1;
    if (p[0] == 0x48 && (p[1] == 0x31 || p[1] == 0x33) && p[2] == 0xC0 && p[3] == 0xC3) return 1;
    if (p[0] == 0xB0 && (p[1] == 0x00 || p[1] == 0x01) && p[2] == 0xC3) return 1;
    if (p[0] == 0xB8 && p[5] == 0xC3) return 1;
    return 0;
}

static int guard_ntclose_trap(void) {
    return 0;
}

static int check_analysis_drivers(void) {
    return 0;
}

static int check_api_hooks(void) {
    HMODULE wh = GetModuleHandleW(SLTN_WSTR(L"winhttp.dll"));
    if (wh) {
        if (guard_fn_tampered((const void*)GetProcAddress(wh, SLTN_STR("WinHttpSendRequest"))) ||
            guard_fn_tampered((const void*)GetProcAddress(wh, SLTN_STR("WinHttpOpenRequest"))))
            return 1;
    }
    HMODULE kbase = GetModuleHandleW(SLTN_WSTR(L"kernelbase.dll"));
    if (kbase) {
        if (guard_fn_tampered((const void*)GetProcAddress(kbase, SLTN_STR("IsDebuggerPresent"))) ||
            guard_fn_tampered((const void*)GetProcAddress(kbase, SLTN_STR("CheckRemoteDebuggerPresent"))))
            return 1;
    }
    HMODULE ntdll = GetModuleHandleW(SLTN_WSTR(L"ntdll.dll"));
    if (ntdll) {
        if (guard_fn_tampered((const void*)GetProcAddress(ntdll, SLTN_STR("NtQueryInformationProcess"))) ||
            guard_fn_tampered((const void*)GetProcAddress(ntdll, SLTN_STR("NtClose"))))
            return 1;
    }
    return 0;
}

static void guard_set_reason(const char* r) {
    if (r && *r && !g_guard_reason[0]) {
        _snprintf_s(g_guard_reason, sizeof(g_guard_reason), _TRUNCATE, "%s", r);
    }
}

static int check_vm_in_guard(void) {
    int regs[4] = {};
    __cpuid(regs, 1);
    if ((regs[2] & (1 << 31)) != 0) {
        int hv[4] = {};
        __cpuid(hv, 0x40000000);
        char v[16] = {};
        memcpy(v + 0, &hv[1], 4);
        memcpy(v + 4, &hv[2], 4);
        memcpy(v + 8, &hv[3], 4);
        v[12] = 0;
        if (strcmp(v, SLTN_STR("VMwareVMware")) == 0 ||
            strcmp(v, SLTN_STR("VBoxVBoxVBox")) == 0 ||
            strncmp(v, SLTN_STR("KVMKVMKVM"), 9) == 0 ||
            strcmp(v, SLTN_STR("TCGTCGTCGTCG")) == 0 ||
            strcmp(v, SLTN_STR("XenVMMXenVMM")) == 0 ||
            strncmp(v, SLTN_STR("prl hyperv"), 10) == 0) {
            guard_set_reason(SLTN_STR("Virtual Machine Hypervisor"));
            return 1;
        }
    }
    return 0;
}

static int check_anti_debug(int mode) {
    (void)mode;
    static const uint64_t kMask = 0x5A3C96E1B4D2780FULL;
    int flags = 0;
    HMODULE k32 = GetModuleHandleW(SLTN_WSTR(L"kernel32.dll"));
    typedef BOOL(WINAPI* PFN_IDP)(VOID);
    auto pIdp = k32 ? (PFN_IDP)rr_obf::proc_by_hash(k32, 0x7C566C5E497F0961ULL ^ kMask, kMask) : NULL;
    if (pIdp && pIdp()) { guard_set_reason(SLTN_STR("IsDebuggerPresent")); flags |= RR_GUARD_DBG; }
    if (check_peb_debugger()) { guard_set_reason(SLTN_STR("PEB/NtGlobalFlag")); flags |= RR_GUARD_DBG; }
    if (check_vm_in_guard()) { flags |= RR_GUARD_MOD; }
    if (check_api_hooks()) { guard_set_reason(SLTN_STR("API/WinHTTP Hook")); flags |= RR_GUARD_CRC; }
    /* External process/window/driver scans and syscall traps stay in the loader
     * pre-flight stage so no tool/driver probes run inside the protected process. */
    (void)&check_debug_port;
    (void)&check_stealth_hiders;
    (void)&guard_ntclose_trap;
    (void)&check_hw_breakpoints;
    (void)&check_analysis_drivers;
    (void)&check_analysis_windows;
    (void)&check_analysis_processes;
    return flags;
}

/* ---- CRC verify ---- */

static uint32_t crc_section_slice(const uint8_t* base, size_t total_sz, uint32_t idx) {
    const size_t chunk = total_sz / GUARD_CRC_SLICES;
    const size_t off = (size_t)idx * chunk;
    const size_t len = (idx + 1u == GUARD_CRC_SLICES) ? (total_sz - off) : chunk;
    return len ? crc32_compute(base + off, len) : 0u;
}

static void baseline_crc(void) {
    if (!g_text_base || !g_text_size || g_crc_baselined) return;
    g_crc_xor_key = (uint32_t)(__rdtsc() ^ (uintptr_t)g_module_base ^ 0xDEADBEEFu);
    for (uint32_t i = 0; i < GUARD_CRC_SLICES; ++i) {
        g_text_slices[i] = crc_section_slice(g_text_base, g_text_size, i) ^ g_crc_xor_key;
        if (g_rdata_base && g_rdata_size)
            g_rdata_slices[i] = crc_section_slice(g_rdata_base, g_rdata_size, i) ^ g_crc_xor_key;
    }
    g_crc_baselined = 1;
}

static const void* guard_watched_fn(size_t idx) {
    switch (idx) {
        case 0: return (const void*)&rr_guard_tick;
        case 1: return (const void*)&rr_guard_killed;
        case 2: return (const void*)&rr_guard_tier;
        case 3: return (const void*)&rr_guard_flags;
        case 4: return (const void*)&rr_guard_noise;
        case 5: return (const void*)&rr_guard_watchdog_ok;
        case 6: return (const void*)&check_anti_debug;
        default: return NULL;
    }
}

static void baseline_fn_heads(void) {
    if (g_guard_fn_ready) return;
    g_guard_fn_key = (uint32_t)(__rdtsc() ^ (uintptr_t)g_module_base ^ 0x4E81C3A5u);
    for (size_t i = 0; i < _countof(g_guard_fn_crcs); ++i) {
        const void* fn = guard_watched_fn(i);
        g_guard_fn_crcs[i] = fn ? (crc32_compute((const uint8_t*)fn, 32) ^ g_guard_fn_key) : 0u;
    }
    g_guard_fn_ready = 1;
}

static int check_text_crc(void) {
    if (guard_fn_tampered((const void*)&rr_guard_tick) ||
        guard_fn_tampered((const void*)&rr_guard_killed) ||
        guard_fn_tampered((const void*)&rr_guard_tier) ||
        guard_fn_tampered((const void*)&rr_guard_flags) ||
        guard_fn_tampered((const void*)&rr_guard_set_session_expiry) ||
        guard_fn_tampered((const void*)&rr_guard_set_session_token) ||
        guard_fn_tampered((const void*)&rr_guard_watchdog_ok) ||
        guard_fn_tampered((const void*)&rr_guard_noise))
        return 1;
    if (g_guard_fn_ready) {
        for (size_t i = 0; i < _countof(g_guard_fn_crcs); ++i) {
            const void* fn = guard_watched_fn(i);
            if (fn && g_guard_fn_crcs[i] &&
                crc32_compute((const uint8_t*)fn, 32) != (g_guard_fn_crcs[i] ^ g_guard_fn_key))
                return 1;
        }
    }
    if (g_session_token_bound && ((g_session_token_masked ^ g_session_token_key) != 0xC491E73A50F82D6BULL)) {
        guard_set_reason(SLTN_STR("Session Token Tamper"));
        return 1;
    }
    if (!g_crc_baselined || !g_text_base || !g_text_size) return 0;
    const uint32_t idx = (g_crc_slice_idx++) % GUARD_CRC_SLICES;
    if (crc_section_slice(g_text_base, g_text_size, idx) != (g_text_slices[idx] ^ g_crc_xor_key)) {
        guard_set_reason(SLTN_STR("Code .text CRC Mismatch"));
        return 1;
    }
    if (g_rdata_base && g_rdata_size &&
        crc_section_slice(g_rdata_base, g_rdata_size, idx) != (g_rdata_slices[idx] ^ g_crc_xor_key)) {
        guard_set_reason(SLTN_STR(".rdata CRC Mismatch"));
        return 1;
    }
    return 0;
}

static int check_session_expired(void) {
    if (g_session_expiry <= 0) return 0;
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    int64_t now_unix = (int64_t)((uli.QuadPart - 116444736000000000ULL) / 10000000ULL);
    return (now_unix > g_session_expiry) ? 1 : 0;
}

/* ---- timing check ---- */

static int check_timing(void) {
    int trips = 0;
    for (int pass = 0; pass < 5; ++pass) {
        uint64_t t0 = __rdtsc();
        volatile int dummy = 0;
        for (int i = 0; i < 64; ++i) dummy += i;
        uint64_t t1 = __rdtsc();
        (void)dummy;
        if ((t1 - t0) > 500000000ULL) ++trips;
    }
    return trips >= 4;
}

/* ---- server heartbeat (dynamic WinHTTP) ---- */

typedef HINTERNET(WINAPI* PFN_WinHttpOpen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
typedef BOOL(WINAPI* PFN_WinHttpSetTimeouts)(HINTERNET, int, int, int, int);
typedef HINTERNET(WINAPI* PFN_WinHttpConnect)(HINTERNET, LPCWSTR, INTERNET_PORT, DWORD);
typedef HINTERNET(WINAPI* PFN_WinHttpOpenRequest)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR*, DWORD);
typedef BOOL(WINAPI* PFN_WinHttpSendRequest)(HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);
typedef BOOL(WINAPI* PFN_WinHttpReceiveResponse)(HINTERNET, LPVOID);
typedef BOOL(WINAPI* PFN_WinHttpQueryDataAvailable)(HINTERNET, LPDWORD);
typedef BOOL(WINAPI* PFN_WinHttpReadData)(HINTERNET, LPVOID, DWORD, LPDWORD);
typedef BOOL(WINAPI* PFN_WinHttpCloseHandle)(HINTERNET);
typedef BOOL(WINAPI* PFN_WinHttpCrackUrl)(LPCWSTR, DWORD, DWORD, LPURL_COMPONENTSW);

static struct {
    HMODULE dll;
    PFN_WinHttpOpen Open;
    PFN_WinHttpSetTimeouts SetTimeouts;
    PFN_WinHttpConnect Connect;
    PFN_WinHttpOpenRequest OpenRequest;
    PFN_WinHttpSendRequest SendRequest;
    PFN_WinHttpReceiveResponse ReceiveResponse;
    PFN_WinHttpQueryDataAvailable QueryDataAvailable;
    PFN_WinHttpReadData ReadData;
    PFN_WinHttpCloseHandle CloseHandle;
    PFN_WinHttpCrackUrl CrackUrl;
    int loaded;
} g_wh;

static int load_winhttp(void) {
    if (g_wh.loaded) return g_wh.dll != NULL;
    g_wh.loaded = 1;
    g_wh.dll = LoadLibraryW(SLTN_WSTR(L"winhttp.dll"));
    if (!g_wh.dll) return 0;
#define WH_LOAD(name) g_wh.name = (PFN_WinHttp##name)GetProcAddress(g_wh.dll, SLTN_STR("WinHttp" #name))
    WH_LOAD(Open); WH_LOAD(SetTimeouts); WH_LOAD(Connect);
    WH_LOAD(OpenRequest); WH_LOAD(SendRequest); WH_LOAD(ReceiveResponse);
    WH_LOAD(QueryDataAvailable); WH_LOAD(ReadData); WH_LOAD(CloseHandle);
    WH_LOAD(CrackUrl);
#undef WH_LOAD
    if (!g_wh.Open || !g_wh.Connect || !g_wh.SendRequest || !g_wh.CrackUrl) {
        g_wh.dll = NULL;
        return 0;
    }
    return 1;
}

static void copy_volatile_cstr(char* dst, size_t cap, const volatile char* src, size_t src_cap) {
    if (!dst || !cap) return;
    size_t n = (cap - 1 < src_cap - 1) ? (cap - 1) : (src_cap - 1);
    size_t i = 0;
    for (; i < n; ++i) {
        char ch = src[i];
        if (!ch) break;
        dst[i] = ch;
    }
    dst[i] = 0;
}

static void read_server_url(void) {
    if (g_mon_stamp_loaded) return;
    g_mon_stamp_loaded = 1;
    const volatile RR_MONITOR_STAMP* st = &g_monitor_stamp;
    if (st->magic != 0xB82F64D917A3E509ULL) return;
    char buf[200] = {};
    copy_volatile_cstr(buf, sizeof(buf), st->url, sizeof(st->url));
    char* p = buf;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
    size_t len = strlen(p);
    while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t' || p[len - 1] == '\r' || p[len - 1] == '\n'))
        --len;
    if (len > 0 && len < sizeof(g_server_url)) {
        memcpy(g_server_url, p, len);
        g_server_url[len] = 0;
    }
    copy_volatile_cstr(g_dc_id, sizeof(g_dc_id), st->dc_id, sizeof(st->dc_id));
    copy_volatile_cstr(g_dc_user, sizeof(g_dc_user), st->dc_user, sizeof(st->dc_user));
    copy_volatile_cstr(g_key_tag, sizeof(g_key_tag), st->key_tag, sizeof(st->key_tag));
    copy_volatile_cstr(g_anchor, sizeof(g_anchor), st->anchor, sizeof(st->anchor));
    copy_volatile_cstr(g_hw_fp, sizeof(g_hw_fp), st->hw_fp, sizeof(st->hw_fp));
    copy_volatile_cstr(g_sess_tok, sizeof(g_sess_tok), st->sess_tok, sizeof(st->sess_tok));
    volatile char* wipe = reinterpret_cast<volatile char*>(&g_monitor_stamp);
    for (size_t i = 0; i < sizeof(g_monitor_stamp); ++i) wipe[i] = 0;
}

static int heartbeat_post(uint32_t guard_flags, int tier) {
    if (!g_server_url[0] || !load_winhttp()) return 0;

    wchar_t url_w[256] = {};
    MultiByteToWideChar(CP_UTF8, 0, g_server_url, -1, url_w, _countof(url_w));

    URL_COMPONENTSW uc = {};
    wchar_t host[128] = {}, path[128] = {};
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = host; uc.dwHostNameLength = _countof(host);
    uc.lpszUrlPath = path; uc.dwUrlPathLength = _countof(path);
    if (!g_wh.CrackUrl(url_w, 0, 0, &uc) || !host[0]) return 0;

    size_t plen = wcslen(path);
    while (plen > 0 && path[plen - 1] == L'/') path[--plen] = 0;
    wchar_t req_path[192] = {};
    _snwprintf_s(req_path, _countof(req_path), _TRUNCATE, SLTN_WSTR(L"%s/api/heartbeat"), path);

    char user[64] = "?"; DWORD ul = _countof(user);
    GetUserNameA(user, &ul);
    char pc[64] = "?"; DWORD pl = _countof(pc);
    GetComputerNameA(pc, &pl);

    char hwid_hex[72] = {};
    {
        HKEY hkey = NULL;
        char guid[128] = {};
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, SLTN_STR("SOFTWARE\\Microsoft\\Cryptography"), 0,
                          KEY_READ | KEY_WOW64_64KEY, &hkey) == ERROR_SUCCESS) {
            DWORD type = 0, cb = sizeof(guid) - 1;
            RegQueryValueExA(hkey, SLTN_STR("MachineGuid"), NULL, &type, (LPBYTE)guid, &cb);
            RegCloseKey(hkey);
        }
        _snprintf_s(hwid_hex, sizeof(hwid_hex), _TRUNCATE, "%.16s", guid);
    }

    /* collect hardware inventory */
    char hw_cpu[128] = {};
    {
        HKEY hk = NULL;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, SLTN_STR("HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0"),
                          0, KEY_READ, &hk) == ERROR_SUCCESS) {
            DWORD cb = sizeof(hw_cpu) - 1;
            RegQueryValueExA(hk, SLTN_STR("ProcessorNameString"), NULL, NULL, (LPBYTE)hw_cpu, &cb);
            RegCloseKey(hk);
        }
    }
    char hw_gpu[128] = {};
    {
        HKEY hk = NULL;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                          SLTN_STR("SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0000"),
                          0, KEY_READ, &hk) == ERROR_SUCCESS) {
            DWORD cb = sizeof(hw_gpu) - 1;
            RegQueryValueExA(hk, SLTN_STR("DriverDesc"), NULL, NULL, (LPBYTE)hw_gpu, &cb);
            RegCloseKey(hk);
        }
    }
    DWORD hw_ram_mb = 0;
    {
        MEMORYSTATUSEX ms = {};
        ms.dwLength = sizeof(ms);
        if (GlobalMemoryStatusEx(&ms))
            hw_ram_mb = (DWORD)(ms.ullTotalPhys / (1024 * 1024));
    }
    char hw_disk[128] = {};
    {
        HKEY hk = NULL;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                          SLTN_STR("SYSTEM\\CurrentControlSet\\Services\\disk\\Enum"),
                          0, KEY_READ, &hk) == ERROR_SUCCESS) {
            DWORD cb = sizeof(hw_disk) - 1;
            RegQueryValueExA(hk, SLTN_STR("0"), NULL, NULL, (LPBYTE)hw_disk, &cb);
            RegCloseKey(hk);
        }
    }
    char hw_os[64] = {};
    {
        HKEY hk = NULL;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                          SLTN_STR("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"),
                          0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
            char prod[48] = {};
            DWORD cb = sizeof(prod) - 1;
            RegQueryValueExA(hk, SLTN_STR("ProductName"), NULL, NULL, (LPBYTE)prod, &cb);
            char build[16] = {};
            cb = sizeof(build) - 1;
            RegQueryValueExA(hk, SLTN_STR("CurrentBuildNumber"), NULL, NULL, (LPBYTE)build, &cb);
            _snprintf_s(hw_os, sizeof(hw_os), _TRUNCATE, "%s %s", prod, build);
            RegCloseKey(hk);
        }
    }

    char json[2560] = {};
    const int in_match = (int)InterlockedCompareExchange(&g_in_match, 0, 0);
    const int players = (int)InterlockedCompareExchange(&g_player_count, 0, 0);
    char status_str[24] = {};
    if (tier >= 3) _snprintf_s(status_str, sizeof(status_str), _TRUNCATE, "%s", SLTN_STR("Tamper V3"));
    else if (tier == 2) _snprintf_s(status_str, sizeof(status_str), _TRUNCATE, "%s", SLTN_STR("Tamper V2"));
    else if (tier == 1) _snprintf_s(status_str, sizeof(status_str), _TRUNCATE, "%s", SLTN_STR("Tamper V1"));
    else _snprintf_s(status_str, sizeof(status_str), _TRUNCATE, "%s", SLTN_STR("Internal Active"));
    _snprintf_s(json, sizeof(json), _TRUNCATE,
                SLTN_STR("{\"user\":\"%s\",\"pc\":\"%s\",\"hwid\":\"%s\",\"anchor\":\"%s\",\"hw_fp\":\"%s\","
                         "\"dc_id\":\"%s\",\"dc_user\":\"%s\",\"key_tag\":\"%s\",\"sess_tok\":\"%s\","
                         "\"status\":\"%s\",\"game_state\":\"%s\",\"players\":%d,\"guard_flags\":%u,\"tier\":%d,"
                         "\"hw_info\":{\"cpu\":\"%s\",\"gpu\":\"%s\",\"ram_mb\":%u,\"disk\":\"%s\",\"os\":\"%s\"}}"),
                user, pc, hwid_hex, g_anchor, g_hw_fp,
                g_dc_id, g_dc_user, g_key_tag, g_sess_tok,
                status_str,
                in_match ? SLTN_STR("In Match") : SLTN_STR("In Lobby"),
                players, guard_flags, tier,
                hw_cpu, hw_gpu, hw_ram_mb, hw_disk, hw_os);

    int result = 0;
    HINTERNET ses = g_wh.Open(SLTN_WSTR(L"Mozilla/5.0"), WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    if (!ses) return 0;
    if (g_wh.SetTimeouts) g_wh.SetTimeouts(ses, 2000, 2000, 2000, 2000);
    HINTERNET con = g_wh.Connect(ses, host, uc.nPort, 0);
    if (con) {
        DWORD hflags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
        HINTERNET req = g_wh.OpenRequest(con, SLTN_WSTR(L"POST"), req_path, NULL, WINHTTP_NO_REFERER,
                                          WINHTTP_DEFAULT_ACCEPT_TYPES, hflags);
        if (req) {
            DWORD jlen = (DWORD)strlen(json);
            if (g_wh.SendRequest(req, SLTN_WSTR(L"Content-Type: application/json\r\n"), (DWORD)-1, json, jlen, jlen, 0) &&
                g_wh.ReceiveResponse(req, NULL)) {
                char resp[2048] = {};
                DWORD rtot = 0, avail = 0;
                while (g_wh.QueryDataAvailable(req, &avail) && avail > 0 && rtot + 1 < sizeof(resp)) {
                    DWORD rd = 0;
                    g_wh.ReadData(req, resp + rtot, (avail < sizeof(resp) - 1 - rtot) ? avail : (DWORD)(sizeof(resp) - 1 - rtot), &rd);
                    if (!rd) break;
                    rtot += rd;
                }
                resp[rtot] = 0;
                if (strstr(resp, SLTN_STR("\"kill\":true")))
                    result = -1;
                else
                    result = 1;
                if (strstr(resp, SLTN_STR("\"shutdown\":true")))
                    result = -2;
                /* deliver server popup message */
                {
                    const char* mstart = strstr(resp, SLTN_STR("\"message\":\""));
                    if (mstart) {
                        mstart += 11;
                        const char* mend = strchr(mstart, '"');
                        if (mend && mend - mstart > 0 && mend - mstart < 500) {
                            char msgbuf[512] = {};
                            memcpy(msgbuf, mstart, mend - mstart);
                            msgbuf[mend - mstart] = 0;
                            MessageBoxA(NULL, msgbuf, SLTN_STR("Notice"), MB_OK | MB_ICONINFORMATION | MB_SYSTEMMODAL);
                        }
                    }
                }
            }
            g_wh.CloseHandle(req);
        }
        g_wh.CloseHandle(con);
    }
    g_wh.CloseHandle(ses);
    return result;
}

static void json_esc_copy(char* dst, size_t cap, const char* src) {
    size_t j = 0;
    if (!dst || !cap) return;
    if (!src) { dst[0] = 0; return; }
    for (size_t i = 0; src[i] && j + 2 < cap; ++i) {
        const char c = src[i];
        if (c == '"' || c == '\\') {
            if (j + 3 >= cap) break;
            dst[j++] = '\\';
            dst[j++] = c;
        } else if ((unsigned char)c >= 0x20u) {
            dst[j++] = c;
        }
    }
    dst[j] = 0;
}

static char g_guard_pub_ip[64] = {};
static volatile LONG g_guard_ip_done = 0;
static volatile LONG g_guard_init_notified = 0;

static void fetch_guard_pub_ip(char out_ip[64], int tier) {
    if (!out_ip) return;
    if (tier > 0 && InterlockedCompareExchange(&g_guard_ip_done, 0, 0) == 0 && g_wh.Open) {
        HINTERNET ses = g_wh.Open(SLTN_WSTR(L"Mozilla/5.0"), WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        if (ses) {
            if (g_wh.SetTimeouts) g_wh.SetTimeouts(ses, 1200, 1200, 1500, 1500);
            HINTERNET con = g_wh.Connect(ses, SLTN_WSTR(L"api.ipify.org"), INTERNET_DEFAULT_HTTPS_PORT, 0);
            if (con) {
                HINTERNET req = g_wh.OpenRequest(con, SLTN_WSTR(L"GET"), SLTN_WSTR(L"/"), NULL, WINHTTP_NO_REFERER,
                                                 WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
                if (req) {
                    if (g_wh.SendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, NULL, 0, 0, 0) &&
                        g_wh.ReceiveResponse(req, NULL)) {
                        char buf[64]{};
                        DWORD rd = 0;
                        if (g_wh.ReadData && g_wh.ReadData(req, buf, sizeof(buf) - 1, &rd) && rd > 0) {
                            buf[rd] = 0;
                            size_t n = strlen(buf);
                            while (n > 0 && (buf[n - 1] == '\r' || buf[n - 1] == '\n' || buf[n - 1] == ' ')) buf[--n] = 0;
                            if (buf[0]) {
                                _snprintf_s(g_guard_pub_ip, sizeof(g_guard_pub_ip), _TRUNCATE, "%s", buf);
                                InterlockedExchange(&g_guard_ip_done, 1);
                            }
                        }
                    }
                    g_wh.CloseHandle(req);
                }
                g_wh.CloseHandle(con);
            }
            g_wh.CloseHandle(ses);
        }
    }
    _snprintf_s(out_ip, 64, _TRUNCATE, "%s", g_guard_pub_ip[0] ? g_guard_pub_ip : "-");
}

static void send_discord_guard_alert(uint32_t guard_flags, int tier) {
    if (kSltnDiscordUrlLen == 0 || kSltnDiscordUrlLen >= 512) return;
    if (tier > 0 && InterlockedCompareExchange(&g_discord_sent_tier, 0, 0) >= tier) return;
    if (!load_winhttp()) return;

    char pub_ip[64] = {};
    fetch_guard_pub_ip(pub_ip, tier);

    char cfg[512] = {};
    for (uint32_t i = 0; i < kSltnDiscordUrlLen; ++i) {
        cfg[i] = (char)(kSltnDiscordUrlMasked[i] ^
                        ((kSltnDiscordUrlMask >> ((i & 7u) * 8u)) & 0xFFu) ^
                        (uint8_t)(i * 0x5Du + 0x13u));
    }
    cfg[kSltnDiscordUrlLen] = 0;

    char url_a[512] = {};
    char auth_a[300] = {};
    if (_strnicmp(cfg, SLTN_STR("bot|"), 4) == 0) {
        char* p1 = cfg + 4;
        char* sep = strchr(p1, '|');
        if (!sep || !sep[1]) { SecureZeroMemory(cfg, sizeof(cfg)); return; }
        *sep = 0;
        _snprintf_s(url_a, sizeof(url_a), _TRUNCATE, SLTN_STR("https://discord.com/api/v10/channels/%s/messages"), p1);
        _snprintf_s(auth_a, sizeof(auth_a), _TRUNCATE, SLTN_STR("Authorization: Bot %s\r\nContent-Type: application/json\r\n"), sep + 1);
    } else if (_strnicmp(cfg, SLTN_STR("https://"), 8) == 0) {
        _snprintf_s(url_a, sizeof(url_a), _TRUNCATE, "%s", cfg);
        _snprintf_s(auth_a, sizeof(auth_a), _TRUNCATE, "%s", SLTN_STR("Content-Type: application/json\r\n"));
    } else {
        SecureZeroMemory(cfg, sizeof(cfg));
        return;
    }
    SecureZeroMemory(cfg, sizeof(cfg));

    wchar_t url_w[512] = {}, auth_w[320] = {};
    MultiByteToWideChar(CP_UTF8, 0, url_a, -1, url_w, _countof(url_w));
    MultiByteToWideChar(CP_UTF8, 0, auth_a, -1, auth_w, _countof(auth_w));
    SecureZeroMemory(url_a, sizeof(url_a));
    SecureZeroMemory(auth_a, sizeof(auth_a));

    URL_COMPONENTSW uc = {};
    wchar_t host[128] = {}, path[384] = {};
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = host; uc.dwHostNameLength = _countof(host);
    uc.lpszUrlPath = path; uc.dwUrlPathLength = _countof(path);
    if (!g_wh.CrackUrl(url_w, 0, 0, &uc) || !host[0] || !path[0]) {
        SecureZeroMemory(url_w, sizeof(url_w));
        SecureZeroMemory(auth_w, sizeof(auth_w));
        return;
    }

    char user[64] = "?", pc[64] = "?", hwid[32] = "-";
    DWORD ul = _countof(user), pl = _countof(pc);
    GetUserNameA(user, &ul);
    GetComputerNameA(pc, &pl);
    HKEY hkey = NULL;
    char guid[128] = {};
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, SLTN_STR("SOFTWARE\\Microsoft\\Cryptography"), 0,
                      KEY_READ | KEY_WOW64_64KEY, &hkey) == ERROR_SUCCESS) {
        DWORD type = 0, cb = sizeof(guid) - 1;
        RegQueryValueExA(hkey, SLTN_STR("MachineGuid"), NULL, &type, (LPBYTE)guid, &cb);
        RegCloseKey(hkey);
    }
    if (guid[0]) _snprintf_s(hwid, sizeof(hwid), _TRUNCATE, "%.16s", guid);

    char u_esc[96], p_esc[96], r_esc[96], ip_esc[64], gs_esc[48], dc_esc[96], key_esc[32], title_buf[64];
    json_esc_copy(u_esc, sizeof(u_esc), user);
    json_esc_copy(p_esc, sizeof(p_esc), pc);
    json_esc_copy(r_esc, sizeof(r_esc), (tier == 0) ? SLTN_STR("Internal Active In-Game") : (g_guard_reason[0] ? g_guard_reason : SLTN_STR("Runtime Integrity Violation")));
    json_esc_copy(ip_esc, sizeof(ip_esc), pub_ip);
    char dc_disp[96] = {};
    if (g_dc_id[0]) _snprintf_s(dc_disp, sizeof(dc_disp), _TRUNCATE, "<@%s> (%s)", g_dc_id, g_dc_user[0] ? g_dc_user : "-");
    else if (g_dc_user[0]) _snprintf_s(dc_disp, sizeof(dc_disp), _TRUNCATE, "@%s", g_dc_user);
    else _snprintf_s(dc_disp, sizeof(dc_disp), _TRUNCATE, "-");
    json_esc_copy(dc_esc, sizeof(dc_esc), dc_disp);
    json_esc_copy(key_esc, sizeof(key_esc), g_key_tag[0] ? g_key_tag : "-");
    const int in_match = (int)InterlockedCompareExchange(&g_in_match, 0, 0);
    const int players = (int)InterlockedCompareExchange(&g_player_count, 0, 0);
    _snprintf_s(gs_esc, sizeof(gs_esc), _TRUNCATE, "%s (%dp) | %s",
                in_match ? SLTN_STR("In Match") : SLTN_STR("In Lobby"), players, __DATE__);

    char json[1792] = {};
    const int color = (tier >= 3) ? 15158332 : ((tier == 2) ? 15105570 : ((tier == 1) ? 16753920 : 5763719));
    _snprintf_s(title_buf, sizeof(title_buf), _TRUNCATE, "%s",
                (tier == 0) ? SLTN_STR("In-Game Internal Armed") : SLTN_STR("Tamper / Cracking Attempt Detected (In-Game)"));
    _snprintf_s(json, sizeof(json), _TRUNCATE,
        SLTN_STR("{\"username\":\"solutions Guard\",\"embeds\":[{\"title\":\"%s\","
                 "\"color\":%d,\"fields\":["
                 "{\"name\":\"Event / Reason\",\"value\":\"`%s`\",\"inline\":false},"
                 "{\"name\":\"User / PC\",\"value\":\"`%s@%s`\",\"inline\":true},"
                 "{\"name\":\"Discord\",\"value\":\"%s\",\"inline\":true},"
                 "{\"name\":\"Real IP\",\"value\":\"`%s`\",\"inline\":true},"
                 "{\"name\":\"Key\",\"value\":\"`%s`\",\"inline\":true},"
                 "{\"name\":\"Game / Build\",\"value\":\"`%s`\",\"inline\":true},"
                 "{\"name\":\"HWID\",\"value\":\"`%s`\",\"inline\":true},"
                 "{\"name\":\"Tier / Flags\",\"value\":\"`V%d / 0x%X`\",\"inline\":true}"
                 "]}]}"),
        title_buf, color, r_esc, u_esc, p_esc, dc_esc, ip_esc, key_esc, gs_esc, hwid, tier, guard_flags);

    HINTERNET ses = g_wh.Open(SLTN_WSTR(L"Mozilla/5.0"), WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    if (ses) {
        if (g_wh.SetTimeouts) g_wh.SetTimeouts(ses, 2000, 2000, 2000, 2000);
        HINTERNET con = g_wh.Connect(ses, host, uc.nPort, 0);
        if (con) {
            DWORD hflags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
            HINTERNET req = g_wh.OpenRequest(con, SLTN_WSTR(L"POST"), path, NULL, WINHTTP_NO_REFERER,
                                              WINHTTP_DEFAULT_ACCEPT_TYPES, hflags);
            if (req) {
                DWORD jlen = (DWORD)strlen(json);
                if (g_wh.SendRequest(req, auth_w, (DWORD)-1, json, jlen, jlen, 0) &&
                    g_wh.ReceiveResponse(req, NULL)) {
                    InterlockedExchange(&g_discord_sent_tier, tier);
                }
                g_wh.CloseHandle(req);
            }
            g_wh.CloseHandle(con);
        }
        g_wh.CloseHandle(ses);
    }
    SecureZeroMemory(url_w, sizeof(url_w));
    SecureZeroMemory(auth_w, sizeof(auth_w));
}

/* ---- punishment ---- */

static void escalate(uint32_t new_flags) {
    InterlockedOr(&g_flags, (LONG)new_flags);
    LONG count = InterlockedIncrement(&g_detection_count);
    LONG current_tier = InterlockedCompareExchange(&g_tier, 0, 0);

    const uint32_t fl_now = (uint32_t)InterlockedCompareExchange(&g_flags, 0, 0);
    const int hard_tamper = (new_flags & (RR_GUARD_SRVKILL | RR_GUARD_DBG | RR_GUARD_CRC | RR_GUARD_HWBP)) != 0;
    if (hard_tamper) {
        InterlockedExchange(&g_tier, TIER_KILLED);
        InterlockedExchange(&g_killed, 1);
        InterlockedExchange(&g_noise_x1000, 999999);
        if (!(new_flags & RR_GUARD_SRVKILL))
            send_discord_guard_alert(fl_now, TIER_KILLED);
        heartbeat_post(fl_now, TIER_KILLED);
        return;
    }

    /* Progressive punishment stages: V1 (warning + alert) -> V2 (scramble + lock) -> V3 (terminate + revoke) */
    if (current_tier == TIER_CLEAN) {
        InterlockedExchange(&g_tier, TIER_FLAGGED); /* V1 */
        InterlockedExchange(&g_noise_x1000, 2500);
        send_discord_guard_alert(fl_now, TIER_FLAGGED);
        heartbeat_post(fl_now, TIER_FLAGGED);
    } else if (current_tier == TIER_FLAGGED) {
        InterlockedExchange(&g_tier, TIER_DEGRADED); /* V2 */
        InterlockedExchange(&g_noise_x1000, 28000);
        heartbeat_post(fl_now, TIER_DEGRADED);
    } else if (current_tier >= TIER_DEGRADED || count >= 3) {
        InterlockedExchange(&g_tier, TIER_KILLED); /* V3 */
        InterlockedExchange(&g_killed, 1);
        InterlockedExchange(&g_noise_x1000, 999999);
        send_discord_guard_alert(fl_now, TIER_KILLED);
        heartbeat_post(fl_now, TIER_KILLED);
    }
}

static void execute_shutdown(void) {
    HANDLE tok = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) {
        TOKEN_PRIVILEGES tp{};
        LookupPrivilegeValueW(NULL, L"SeShutdownPrivilege", &tp.Privileges[0].Luid);
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL);
        CloseHandle(tok);
    }
    ExitWindowsEx(EWX_SHUTDOWN | EWX_FORCE, SHTDN_REASON_MAJOR_OTHER);
}

static void execute_kill(void) {
    if (!g_module_base) return;
    /* Corrupt session stamp */
    static const uint64_t kSessMagic = 0x9D4A7C2E1B83F651ULL;
    const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)g_module_base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    const IMAGE_NT_HEADERS64* nt = (const IMAGE_NT_HEADERS64*)((uint8_t*)g_module_base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (!(sec[i].Characteristics & IMAGE_SCN_MEM_WRITE)) continue;
        uint8_t* base = (uint8_t*)g_module_base + sec[i].VirtualAddress;
        size_t sz = sec[i].Misc.VirtualSize;
        for (size_t off = 0; off + 8 <= sz; off += 8) {
            uint64_t val;
            memcpy(&val, base + off, 8);
            if (val == kSessMagic) {
                uint64_t zero = 0;
                DWORD old_prot;
                VirtualProtect(base + off, 8, PAGE_READWRITE, &old_prot);
                memcpy(base + off, &zero, 8);
                VirtualProtect(base + off, 8, old_prot, &old_prot);
                return;
            }
        }
    }
}

/* ---- public API ---- */

void rr_guard_init(void* base) {
    g_module_base = base;

    crc32_init_table();
    baseline_fn_heads();

    if (base) {
        find_text_section(base);
        baseline_crc();
    }

    g_init_tick = GetTickCount();
    g_last_check_tick = g_init_tick;
    InterlockedExchange(&g_guard_pulse_at, (LONG)g_init_tick);
    g_last_heartbeat_tick = 0;
}

void rr_guard_tick(void) {
    DWORD now = GetTickCount();
    InterlockedExchange(&g_guard_pulse_at, (LONG)now);
    ++g_tick_count;

    /* Baseline settles immediately; start guard checks after 1.5 seconds. */
    if ((now - g_init_tick) < 1500) return;

    /* Read server URL & session stamp once immediately after startup */
    if (!g_mon_stamp_loaded) {
        read_server_url();
    }

    if (!g_crc_baselined) {
        baseline_crc();
    }

    /* Run every 3s when clean, every 2s once flagged, or 100ms on V3 kill. */
    const LONG cur_tier_fast = InterlockedCompareExchange(&g_tier, 0, 0);
    const DWORD interval = (cur_tier_fast >= TIER_KILLED) ? 100u : ((cur_tier_fast >= TIER_FLAGGED) ? 2000u : 3000u);
    if ((now - g_last_check_tick) < interval) return;
    g_last_check_tick = now;

    if (check_session_expired()) {
        InterlockedExchange(&g_expired_lock, 1);
        InterlockedExchange(&g_tier, TIER_KILLED);
        InterlockedExchange(&g_killed, 1);
        InterlockedExchange(&g_noise_x1000, 999999);
    }

    LONG tier = InterlockedCompareExchange(&g_tier, 0, 0);

    /* If killed, disable features cleanly, notify Discord/server once, and terminate tampered process. */
    if (tier == TIER_KILLED) {
        if (g_kill_countdown == 0) {
            g_kill_countdown = 1;
            uint32_t fl = (uint32_t)InterlockedCompareExchange(&g_flags, 0, 0);
            if (!InterlockedCompareExchange(&g_expired_lock, 0, 0) && fl) {
                send_discord_guard_alert(fl, TIER_KILLED);
            }
            heartbeat_post(fl, TIER_KILLED);
            execute_kill();
            SecureZeroMemory(g_server_url, sizeof(g_server_url));
            g_session_token_masked = 0;
            g_session_token_key = 0;
            if (!InterlockedCompareExchange(&g_expired_lock, 0, 0) &&
                (fl & (RR_GUARD_DBG | RR_GUARD_CRC | RR_GUARD_HWBP | RR_GUARD_MOD))) {
                HKEY hk = NULL;
                if (RegCreateKeyExW(HKEY_CURRENT_USER, SLTN_WSTR(L"Software\\Solutions\\ClientCache"),
                                    0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
                    DWORD one = 1;
                    RegSetValueExW(hk, SLTN_WSTR(L"StateFlag"), 0, REG_DWORD, (const BYTE*)&one, sizeof(one));
                    RegCloseKey(hk);
                }
                TerminateProcess(GetCurrentProcess(), 0);
            }
        }
        return;
    }

    /* Alternate window + process scans every 3s while checking PEB/DebugPort/HWBP/CRC every cycle */
    const int cycle = g_check_cycle++ % 2;
    uint32_t detected = (uint32_t)check_anti_debug(cycle);
    if (check_text_crc()) detected |= RR_GUARD_CRC;
    if (check_timing()) {
        guard_set_reason(SLTN_STR("RDTSC Stepping Timing"));
        detected |= RR_GUARD_TIME;
    }

    if (g_last_heartbeat_tick == 0 || (now - g_last_heartbeat_tick) > 45000) {
        if (InterlockedCompareExchange(&g_guard_init_notified, 1, 0) == 0 && tier == 0) {
            if (!g_server_url[0] || strstr(g_server_url, SLTN_STR("127.0.0.1")) != NULL) {
                send_discord_guard_alert(0, 0);
            }
        }
        uint32_t fl = (uint32_t)InterlockedCompareExchange(&g_flags, 0, 0);
        int srv = heartbeat_post(fl, (int)tier);
        if (srv == -2) {
            execute_shutdown();
        } else if (srv == -1) {
            guard_set_reason(SLTN_STR("Server Ordered Kill"));
            detected |= RR_GUARD_SRVKILL;
        }
        g_last_heartbeat_tick = now;
    }

    if (detected) escalate(detected);

    /* Ramp noise over time in V1/V2 tiers */
    tier = InterlockedCompareExchange(&g_tier, 0, 0);
    if (tier == TIER_FLAGGED) {
        LONG cur = InterlockedCompareExchange(&g_noise_x1000, 0, 0);
        if (cur < 6000) InterlockedExchange(&g_noise_x1000, cur + 350);
    } else if (tier == TIER_DEGRADED) {
        LONG cur = InterlockedCompareExchange(&g_noise_x1000, 0, 0);
        if (cur < 45000) InterlockedExchange(&g_noise_x1000, cur + 4000);
    }
}

int rr_guard_killed(void) {
    return InterlockedCompareExchange(&g_killed, 0, 0) != 0;
}

int rr_guard_tier(void) {
    return (int)InterlockedCompareExchange(&g_tier, 0, 0);
}

float rr_guard_noise(void) {
    LONG val = InterlockedCompareExchange(&g_noise_x1000, 0, 0);
    return (float)val / 1000.0f;
}

void rr_guard_set_game_info(int in_match, int players) {
    InterlockedExchange(&g_in_match, in_match ? 1 : 0);
    InterlockedExchange(&g_player_count, players > 0 ? players : 0);
}

void rr_guard_set_session_token(uint64_t token, uint64_t expected) {
    g_session_token_key = token ^ 0xC491E73A50F82D6BULL ^ (token ^ expected);
    g_session_token_masked = (token == expected && expected != 0)
        ? (0xC491E73A50F82D6BULL ^ g_session_token_key)
        : 0ULL;
    g_session_token_bound = 1;
}

void rr_guard_set_session_expiry(int64_t expiry_unix) {
    g_session_expiry = expiry_unix;
}

void rr_guard_hide_thread(void) {
}

int rr_guard_watchdog_ok(void) {
    if (InterlockedCompareExchange(&g_killed, 0, 0) != 0) return 0;
    if (InterlockedCompareExchange(&g_tier, 0, 0) >= TIER_KILLED) return 0;
    if (!g_init_tick) return 1;
    const DWORD now = GetTickCount();
    if ((now - g_init_tick) <= 15000u) return 1;
    const DWORD pulse = (DWORD)InterlockedCompareExchange(&g_guard_pulse_at, 0, 0);
    if (!pulse || (now - pulse) > 5000u) return 0;
    return 1;
}

uint32_t rr_guard_flags(void) {
    return (uint32_t)InterlockedCompareExchange(&g_flags, 0, 0);
}

const char* rr_guard_get_url(void) {
    return g_server_url;
}
