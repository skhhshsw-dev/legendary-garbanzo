// language: C++, file: prank_virus.cpp, target: Windows 10/11 x64, MSVC (C++17)
// Fake-virus prank layer. Wire point: in the heartbeat response handler, replace the
// prank-string if/else chain tail with prank_virus::dispatch(resp.prank); and keep the
// legacy monitor_off / swap_mouse / hide_taskbar / beep_spam branches above it.

#include "prank_virus.h"
#include "prank_extras.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>

#include <atomic>
#include <cstdlib>
#include <random>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "shell32.lib")

namespace prank_virus {
namespace {

constexpr int k_max_seconds = 300;
constexpr size_t k_decoy_rows = 512;

std::atomic<bool> g_stop{ false };
std::atomic<bool> g_active{ false };
std::mt19937 g_rng{ static_cast<unsigned>(GetTickCount64() & 0x7FFFFFFF) };

const wchar_t* k_wnd_class = L"SltnPrankVirusWnd";

int rand_range(int lo, int hi) {
    if (hi <= lo) return lo;
    std::uniform_int_distribution<int> dist(lo, hi);
    return dist(g_rng);
}

std::wstring widen(const std::string& s) {
    if (s.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

struct prank_ctx {
    std::wstring mode;
    ULONGLONG end_tick = 0;
    ULONGLONG start_tick = 0;
    std::vector<std::wstring> files;
};

prank_ctx* g_ctx = nullptr;
HWND g_wnd = nullptr;

const wchar_t* k_dirs[] = {
    L"C:\\Users\\Public\\Documents\\Finance",
    L"C:\\Users\\Public\\Pictures\\Personal",
    L"C:\\Users\\Public\\Videos\\Archive",
    L"C:\\Users\\Public\\Downloads",
    L"C:\\Users\\Public\\Desktop\\Work",
    L"C:\\ProgramData\\Microsoft\\Windows\\Vault",
    L"C:\\Users\\Public\\Music\\Library",
    L"C:\\Windows\\System32\\config\\backup",
};
const wchar_t* k_names[] = {
    L"tax_return_2024", L"wallet_seed", L"passwords", L"family_photos",
    L"invoice_final", L"backup_archive", L"contract_signed", L"screenshot_0142",
    L"keys_private", L"client_base", L"payroll_q4", L"recovery_codes",
};
const wchar_t* k_exts[] = { L".pdf", L".jpg", L".docx", L".xlsx", L".key", L".dat", L".psd", L".mov" };

void fill_decoy_files(std::vector<std::wstring>& out, size_t count) {
    out.clear();
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        const wchar_t* dir = k_dirs[rand_range(0, 7)];
        const wchar_t* name = k_names[rand_range(0, 11)];
        const wchar_t* ext = k_exts[rand_range(0, 7)];
        wchar_t leaf[64];
        swprintf_s(leaf, L"\\%s_%04d%s", name, rand_range(10, 9999), ext);
        out.push_back(std::wstring(dir) + leaf);
    }
}

int remaining_seconds() {
    if (!g_ctx) return 0;
    ULONGLONG now = GetTickCount64();
    if (now >= g_ctx->end_tick) return 0;
    return static_cast<int>((g_ctx->end_tick - now) / 1000ULL);
}

std::wstring btc_address() {
    static const wchar_t* cs = L"023456789acdefghjklmnpqrstuvwxyz";
    std::wstring out = L"bc1q";
    for (int i = 0; i < 38; ++i) out.push_back(cs[rand_range(0, 30)]);
    return out;
}

void paint_ransom(HDC dc, const RECT& rc) {
    const int w = rc.right;
    const int h = rc.bottom;

    HBRUSH bg = CreateSolidBrush(RGB(8, 8, 11));
    FillRect(dc, &rc, bg);
    DeleteObject(bg);

    RECT band{ 0, 0, w, 92 };
    HBRUSH red = CreateSolidBrush(RGB(193, 20, 32));
    FillRect(dc, &band, red);
    DeleteObject(red);

    RECT footer{ 0, h - 54, w, h };
    HBRUSH dark = CreateSolidBrush(RGB(22, 22, 26));
    FillRect(dc, &footer, dark);
    DeleteObject(dark);

    SetBkMode(dc, TRANSPARENT);

    HFONT title_font = CreateFontW(42, 0, 0, 0, FW_BLACK, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                   OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                   DEFAULT_PITCH, L"Segoe UI");
    HFONT mono_font = CreateFontW(18, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                  OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                  FIXED_PITCH | FF_MODERN, L"Consolas");
    HFONT small_font = CreateFontW(15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                   OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                   FIXED_PITCH | FF_MODERN, L"Consolas");

    HFONT old = static_cast<HFONT>(SelectObject(dc, title_font));
    SetTextColor(dc, RGB(255, 255, 255));
    const wchar_t* head = L"ALL YOUR FILES HAVE BEEN ENCRYPTED";
    RECT head_rc{ 0, 22, w, 80 };
    DrawTextW(dc, head, -1, &head_rc, DT_CENTER | DT_SINGLELINE | DT_VCENTER);
    SelectObject(dc, old);

    SelectObject(dc, mono_font);
    SetTextColor(dc, RGB(232, 232, 236));
    const wchar_t* pitch = L"Your documents, photos, databases and keys were encrypted with AES-256.\n"
                           L"Send 0.045 BTC to the address below within 72 hours to receive the key.\n"
                           L"Changing file extensions or running recovery tools destroys the key permanently.";
    RECT pitch_rc{ 48, 122, w - 48, 240 };
    DrawTextW(dc, pitch, -1, &pitch_rc, DT_LEFT | DT_WORDBREAK | DT_NOPREFIX);

    SetTextColor(dc, RGB(255, 78, 78));
    std::wstring addr = L"BTC: " + btc_address();
    RECT addr_rc{ 48, 252, w - 48, 286 };
    DrawTextW(dc, addr.c_str(), -1, &addr_rc, DT_LEFT | DT_SINGLELINE | DT_NOPREFIX);

    wchar_t clock_line[128];
    int left = remaining_seconds();
    swprintf_s(clock_line, L"TIME REMAINING: %02d:%02d    ENCRYPTED FILES: %d    STATUS: LOCKED",
               left / 60, left % 60, 12910 - left * 3);
    RECT clock_rc{ 48, 292, w - 48, 326 };
    SetTextColor(dc, RGB(240, 240, 240));
    DrawTextW(dc, clock_line, -1, &clock_rc, DT_LEFT | DT_SINGLELINE | DT_NOPREFIX);

    SelectObject(dc, small_font);
    SetTextColor(dc, RGB(96, 200, 128));
    int rows = (h - 400) / 24;
    if (rows < 1) rows = 1;
    int scroll = static_cast<int>((GetTickCount64() - g_ctx->start_tick) / 60ULL);
    for (int i = 0; i < rows; ++i) {
        size_t idx = static_cast<size_t>((scroll + i) % static_cast<int>(g_ctx->files.size()));
        wchar_t line[320];
        swprintf_s(line, L"[ ok ] %s  %u%%", g_ctx->files[idx].c_str(),
                   static_cast<unsigned>(rand_range(40, 99)));
        RECT row{ 48, 344 + i * 24, w - 48, 344 + i * 24 + 22 };
        DrawTextW(dc, line, -1, &row, DT_LEFT | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
    }

    RECT bar{ 48, h - 40, w - 48, h - 18 };
    HBRUSH bar_bg = CreateSolidBrush(RGB(40, 40, 46));
    FillRect(dc, &bar, bar_bg);
    DeleteObject(bar_bg);
    RECT fill = bar;
    int pct = 100 - (left * 100) / 60;
    if (pct < 0) pct = 0;
    if (pct > 100) pct = 100;
    fill.right = bar.left + (bar.right - bar.left) * pct / 100;
    HBRUSH bar_fg = CreateSolidBrush(RGB(193, 20, 32));
    FillRect(dc, &fill, bar_fg);
    DeleteObject(bar_fg);

    for (int i = 0; i < 6; ++i) {
        RECT glitch{ rand_range(0, w - 200), rand_range(100, h - 100), 0, 0 };
        glitch.right = glitch.left + rand_range(30, 190);
        glitch.bottom = glitch.top + rand_range(1, 5);
        HBRUSH gb = CreateSolidBrush(RGB(rand_range(0, 60), rand_range(0, 40), rand_range(0, 60)));
        FillRect(dc, &glitch, gb);
        DeleteObject(gb);
    }

    SelectObject(dc, old);
    DeleteObject(title_font);
    DeleteObject(mono_font);
    DeleteObject(small_font);
}

void paint_bsod(HDC dc, const RECT& rc) {
    const int w = rc.right;
    const int h = rc.bottom;

    HBRUSH bg = CreateSolidBrush(RGB(0, 120, 215));
    FillRect(dc, &rc, bg);
    DeleteObject(bg);

    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, RGB(255, 255, 255));

    HFONT glyph_font = CreateFontW(96, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                   OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                   DEFAULT_PITCH, L"Segoe UI");
    HFONT body_font = CreateFontW(24, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                  OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                  DEFAULT_PITCH, L"Segoe UI");

    HFONT old = static_cast<HFONT>(SelectObject(dc, glyph_font));
    RECT glyph_rc{ 90, h / 4, w - 90, h / 4 + 110 };
    DrawTextW(dc, L":(", -1, &glyph_rc, DT_LEFT | DT_SINGLELINE | DT_NOPREFIX);
    SelectObject(dc, body_font);

    const wchar_t* body = L"Your PC ran into a problem and needs to restart. We're just collecting some\n"
                          L"error info, and then we'll restart for you.";
    RECT body_rc{ 90, h / 4 + 130, w - 90, h / 4 + 210 };
    DrawTextW(dc, body, -1, &body_rc, DT_LEFT | DT_WORDBREAK | DT_NOPREFIX);

    static const wchar_t* codes[] = {
        L"CRITICAL_PROCESS_DIED", L"IRQL_NOT_LESS_OR_EQUAL", L"KERNEL_SECURITY_CHECK_FAILURE",
        L"PAGE_FAULT_IN_NONPAGED_AREA",
    };
    wchar_t stop_line[192];
    swprintf_s(stop_line, L"For more information, search for this error: %s", codes[rand_range(0, 3)]);
    RECT stop_rc{ 90, h / 4 + 230, w - 90, h / 4 + 262 };
    DrawTextW(dc, stop_line, -1, &stop_rc, DT_LEFT | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);

    int pct = 100 - (remaining_seconds() * 100) / 60;
    if (pct < 0) pct = 0;
    if (pct > 100) pct = 100;
    wchar_t pct_line[64];
    swprintf_s(pct_line, L"%d%% complete", pct);
    RECT pct_rc{ 90, h - 160, w - 90, h - 130 };
    DrawTextW(dc, pct_line, -1, &pct_rc, DT_LEFT | DT_SINGLELINE | DT_NOPREFIX);

    int qx = w - 260;
    int qy = h - 260;
    int cell = 8;
    for (int gy = 0; gy < 21; ++gy) {
        for (int gx = 0; gx < 21; ++gx) {
            bool finder = (gx < 7 && gy < 7) || (gx > 13 && gy < 7) || (gx < 7 && gy > 13);
            bool on = finder ? ((gx % 6 == 0) || (gy % 6 == 0) || (gx > 1 && gx < 5 && gy > 1 && gy < 5))
                             : (rand_range(0, 1) == 1);
            if (!on) continue;
            RECT q{ qx + gx * cell, qy + gy * cell, qx + gx * cell + cell - 1, qy + gy * cell + cell - 1 };
            HBRUSH wb = CreateSolidBrush(RGB(255, 255, 255));
            FillRect(dc, &q, wb);
            DeleteObject(wb);
        }
    }

    SelectObject(dc, old);
    DeleteObject(glyph_font);
    DeleteObject(body_font);
}

void paint(HWND wnd, HDC dc) {
    if (!g_ctx) return;
    RECT rc{};
    GetClientRect(wnd, &rc);
    if (g_ctx->mode == L"bsod") paint_bsod(dc, rc);
    else paint_ransom(dc, rc);
}

LRESULT CALLBACK wnd_proc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_ERASEBKGND:
        return 1;
    case WM_CLOSE:
        return 0;
    case WM_SYSCOMMAND:
        if ((wp & 0xFFF0) == SC_CLOSE || (wp & 0xFFF0) == SC_MINIMIZE) return 0;
        break;
    case WM_KEYDOWN:
        if (wp == VK_ESCAPE) return 0;
        if (wp == VK_F4 && (GetKeyState(VK_MENU) & 0x8000)) return 0;
        break;
    case WM_PAINT: {
        PAINTSTRUCT ps{};
        HDC dc = BeginPaint(wnd, &ps);
        paint(wnd, dc);
        EndPaint(wnd, &ps);
        return 0;
    }
    default:
        break;
    }
    return DefWindowProcW(wnd, msg, wp, lp);
}

struct taskbar_state {
    HWND tray = nullptr;
    bool hidden = false;
};

void taskbar_hide(taskbar_state& st) {
    st.tray = FindWindowW(L"Shell_TrayWnd", nullptr);
    if (!st.tray) return;
    APPBARDATA abd{};
    abd.cbSize = sizeof(abd);
    abd.hWnd = st.tray;
    abd.lParam = ABS_AUTOHIDE;
    SHAppBarMessage(ABM_SETSTATE, &abd);
    ShowWindow(st.tray, SW_HIDE);
    st.hidden = true;
}

void taskbar_restore(taskbar_state& st) {
    if (!st.hidden || !st.tray) return;
    APPBARDATA abd{};
    abd.cbSize = sizeof(abd);
    abd.hWnd = st.tray;
    abd.lParam = ABS_ALWAYSONTOP;
    SHAppBarMessage(ABM_SETSTATE, &abd);
    ShowWindow(st.tray, SW_SHOW);
    st.hidden = false;
}

void popup_storm(ULONGLONG end_tick) {
    static const char* titles[] = { "system32\\svchost.exe", "Windows Defender", "csrss.exe", "Memory Diagnostics" };
    static const char* bodies[] = {
        "Critical system failure detected.",
        "Access violation at 0x00007FF8 in ntoskrnl.exe.",
        "A required memory page could not be read.",
    };
    char title[96];
    char body[256];
    while (!g_stop.load() && GetTickCount64() < end_tick) {
        strcpy_s(title, titles[rand_range(0, 3)]);
        sprintf_s(body, "%s\n\nError code: 0x%08X\nModule: 0x%04X", bodies[rand_range(0, 2)],
                  static_cast<unsigned>(rand_range(0, 0x7FFFFFFF)),
                  static_cast<unsigned>(rand_range(0, 0xFFFF)));
        MessageBoxA(GetDesktopWindow(), body, title, MB_OK | MB_ICONHAND | MB_TOPMOST | MB_SETFOREGROUND);
        Sleep(40);
    }
}

void beep_storm(ULONGLONG end_tick) {
    while (!g_stop.load() && GetTickCount64() < end_tick) {
        Beep(DWORD(rand_range(520, 2400)), DWORD(rand_range(50, 130)));
        Sleep(DWORD(rand_range(15, 120)));
    }
}

void cursor_glitch(ULONGLONG end_tick) {
    POINT pt{};
    while (!g_stop.load() && GetTickCount64() < end_tick) {
        if (GetCursorPos(&pt)) {
            int nx = pt.x + rand_range(-32, 32);
            int ny = pt.y + rand_range(-32, 32);
            int cx = GetSystemMetrics(SM_CXSCREEN);
            int cy = GetSystemMetrics(SM_CYSCREEN);
            if (nx < 0) nx = 0;
            if (ny < 0) ny = 0;
            if (nx >= cx) nx = cx - 1;
            if (ny >= cy) ny = cy - 1;
            SetCursorPos(nx, ny);
        }
        Sleep(DWORD(rand_range(60, 170)));
    }
}

bool create_overlay() {
    HINSTANCE inst = GetModuleHandleW(nullptr);
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = inst;
    wc.hCursor = nullptr;
    wc.hbrBackground = static_cast<HBRUSH>(GetStockObject(BLACK_BRUSH));
    wc.lpszClassName = k_wnd_class;
    RegisterClassExW(&wc);

    int cx = GetSystemMetrics(SM_CXSCREEN);
    int cy = GetSystemMetrics(SM_CYSCREEN);
    g_wnd = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, k_wnd_class, L"", WS_POPUP,
                            0, 0, cx, cy, nullptr, nullptr, inst, nullptr);
    if (!g_wnd) return false;

    ShowWindow(g_wnd, SW_SHOW);
    SetWindowPos(g_wnd, HWND_TOPMOST, 0, 0, cx, cy, SWP_SHOWWINDOW);
    SetForegroundWindow(g_wnd);
    SetActiveWindow(g_wnd);
    return true;
}

void destroy_overlay() {
    if (!g_wnd) return;
    DestroyWindow(g_wnd);
    g_wnd = nullptr;
    UnregisterClassW(k_wnd_class, GetModuleHandleW(nullptr));
}

void run(std::wstring mode, int seconds) {
    g_active = true;

    prank_ctx ctx;
    ctx.mode = mode;
    ctx.start_tick = GetTickCount64();
    ctx.end_tick = ctx.start_tick + static_cast<ULONGLONG>(seconds) * 1000ULL;
    fill_decoy_files(ctx.files, k_decoy_rows);

    const bool want_overlay = (mode == L"ransom" || mode == L"full" || mode == L"bsod");
    const bool want_popups = (mode == L"popups" || mode == L"full");
    const bool want_beeps = (mode == L"full");
    const bool want_glitch = (mode == L"full");
    const bool want_taskbar = (mode == L"full");

    taskbar_state tb;
    if (want_taskbar) taskbar_hide(tb);
    if (want_popups) std::thread(popup_storm, ctx.end_tick).detach();
    if (want_beeps) std::thread(beep_storm, ctx.end_tick).detach();
    if (want_glitch) std::thread(cursor_glitch, ctx.end_tick).detach();

    if (want_overlay) {
        g_ctx = &ctx;
        create_overlay();
    }

    int hidden = 0;
    while (hidden < 64) {
        ShowCursor(FALSE);
        ++hidden;
    }

    ULONGLONG esc_since = 0;
    while (!g_stop.load() && GetTickCount64() < ctx.end_tick) {
        if (want_overlay && g_wnd) {
            SetWindowPos(g_wnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            InvalidateRect(g_wnd, nullptr, FALSE);
            UpdateWindow(g_wnd);
        }
        if (GetAsyncKeyState(VK_ESCAPE) & 0x8000) {
            if (!esc_since) esc_since = GetTickCount64();
            else if (GetTickCount64() - esc_since >= 3000ULL) break;
        } else {
            esc_since = 0;
        }
        Sleep(want_overlay ? 33u : 100u);
    }

    destroy_overlay();
    g_ctx = nullptr;
    while (hidden > 0) {
        ShowCursor(TRUE);
        --hidden;
    }
    if (want_taskbar) taskbar_restore(tb);

    g_stop = false;
    g_active = false;
}

} // namespace

void dispatch(const std::string& action) {
    if (action.rfind("pv|", 0) == 0) {
        std::string rest = action.substr(3);
        size_t bar = rest.find('|');
        std::string mode = bar == std::string::npos ? rest : rest.substr(0, bar);
        std::string tail = bar == std::string::npos ? std::string() : rest.substr(bar + 1);

        int secs = 45;
        if (!tail.empty()) {
            int v = std::atoi(tail.c_str());
            if (v > 0) secs = v;
        }
        if (secs < 5) secs = 5;
        if (secs > k_max_seconds) secs = k_max_seconds;

        if (mode == "stop") {
            request_stop();
            prank_extras::all_stop();
            return;
        }

        if (mode == "chain") {
            if (tail.empty()) return;
            std::thread([tail]() {
                size_t pos = 0;
                while (pos < tail.size() && !g_stop.load()) {
                    size_t plus = tail.find('+', pos);
                    std::string item = tail.substr(pos, plus == std::string::npos ? std::string::npos : plus - pos);
                    size_t colon = item.find(':');
                    std::string m = colon == std::string::npos ? item : item.substr(0, colon);
                    int s = colon == std::string::npos ? 20 : std::atoi(item.substr(colon + 1).c_str());
                    if (s < 5) s = 5;
                    if (s > k_max_seconds) s = k_max_seconds;

                    if (prank_extras::fire(m, s)) {
                        ULONGLONG end = GetTickCount64() + static_cast<ULONGLONG>(s) * 1000ULL;
                        while (!g_stop.load() && GetTickCount64() < end) Sleep(100);
                    } else {
                        run(widen(m), s);
                    }
                    pos = (plus == std::string::npos) ? tail.size() : plus + 1;
                }
            }).detach();
            return;
        }

        if (prank_extras::fire(mode, secs)) return;

        if (mode != "ransom" && mode != "bsod" && mode != "popups" && mode != "full") return;
        if (g_active.load()) return;
        std::thread(run, widen(mode), secs).detach();
        return;
    }

    if (action == "prank_virus" || action == "virus") {
        if (g_active.load()) return;
        std::thread(run, std::wstring(L"full"), 45).detach();
    }
}

void request_stop() {
    g_stop.store(true);
}

bool is_active() {
    return g_active.load();
}

} // namespace prank_virus
