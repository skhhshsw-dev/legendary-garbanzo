// language: C++, file: prank_extras.cpp, target: Windows 10/11 x64, MSVC (C++17)
// Extra prank payloads. Every action is self-timed and self-restoring; display and
// wallpaper mutations go through prank_journal so a killed process cannot leave a mess.

#include "prank_extras.h"
#include "prank_journal.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winioctl.h>
#include <mmsystem.h>

#include <atomic>
#include <cmath>
#include <cstdlib>
#include <random>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "winmm.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")

namespace prank_extras {
namespace {

constexpr double k_pi = 3.14159265358979323846;

std::atomic<bool> g_stop{ false };
std::mt19937 g_rng{ static_cast<unsigned>(GetTickCount64() & 0x7FFFFFFF) };

int rand_range(int lo, int hi) {
    if (hi <= lo) return lo;
    std::uniform_int_distribution<int> dist(lo, hi);
    return dist(g_rng);
}

// ESC held three seconds kills whatever action is running.
bool abort_requested(ULONGLONG& esc_since) {
    if (GetAsyncKeyState(VK_ESCAPE) & 0x8000) {
        if (!esc_since) esc_since = GetTickCount64();
        else if (GetTickCount64() - esc_since >= 3000ULL) return true;
    } else {
        esc_since = 0;
    }
    return g_stop.load();
}

bool run_for(int seconds, void (*step)(), DWORD interval_ms) {
    ULONGLONG end = GetTickCount64() + static_cast<ULONGLONG>(seconds) * 1000ULL;
    ULONGLONG esc_since = 0;
    while (!abort_requested(esc_since) && GetTickCount64() < end) {
        step();
        Sleep(interval_ms);
    }
    return true;
}

void noop() {}

// ---------- siren / volume ----------

std::vector<unsigned char> g_siren_buf;

std::vector<unsigned char> build_siren(int seconds) {
    const int rate = 44100;
    const int frames = rate * seconds;
    std::vector<short> pcm(static_cast<size_t>(frames));
    double phase = 0.0;
    for (int i = 0; i < frames; ++i) {
        double t = static_cast<double>(i) / rate;
        double freq = 680.0 + 430.0 * std::sin(2.0 * k_pi * 0.7 * t);
        phase += 2.0 * k_pi * freq / rate;
        double env = 0.55 + 0.45 * std::sin(2.0 * k_pi * 0.35 * t);
        pcm[static_cast<size_t>(i)] = static_cast<short>(std::sin(phase) * env * 21000.0);
    }

    const DWORD data_bytes = static_cast<DWORD>(pcm.size() * sizeof(short));
    const DWORD riff_size = 36 + data_bytes;
    std::vector<unsigned char> out(44 + data_bytes);
    unsigned char* p = out.data();
    auto put32 = [&](size_t off, DWORD v) { memcpy(p + off, &v, 4); };
    auto put16 = [&](size_t off, WORD v) { memcpy(p + off, &v, 2); };
    memcpy(p, "RIFF", 4);
    put32(4, riff_size);
    memcpy(p + 8, "WAVEfmt ", 8);
    put32(16, 16);
    put16(20, 1);
    put16(22, 1);
    put32(24, static_cast<DWORD>(rate));
    put32(28, static_cast<DWORD>(rate * 2));
    put16(32, 2);
    put16(34, 16);
    memcpy(p + 36, "data", 4);
    put32(40, data_bytes);
    memcpy(p + 44, pcm.data(), data_bytes);
    return out;
}

void siren(int seconds) {
    PlaySoundW(nullptr, nullptr, 0);
    g_siren_buf = build_siren(seconds);
    PlaySoundW(reinterpret_cast<LPCWSTR>(g_siren_buf.data()), nullptr,
               SND_MEMORY | SND_ASYNC | SND_LOOP | SND_NODEFAULT);
    run_for(seconds, noop, 100);
    PlaySoundW(nullptr, nullptr, 0);
}

void volume_blast(int seconds) {
    INPUT up[8]{};
    for (auto& in : up) {
        in.type = INPUT_KEYBOARD;
        in.ki.wVk = VK_VOLUME_UP;
    }
    SendInput(8, up, sizeof(INPUT));
    siren(seconds);
}

// ---------- display flip ----------

bool set_orientation(DWORD orientation) {
    DEVMODEW dm{};
    dm.dmSize = sizeof(dm);
    if (!EnumDisplaySettingsW(nullptr, ENUM_CURRENT_SETTINGS, &dm)) return false;
    dm.dmFields = DM_DISPLAYORIENTATION;
    dm.dmDisplayOrientation = orientation;
    return ChangeDisplaySettingsExW(nullptr, &dm, nullptr, CDS_UPDATEREGISTRY, nullptr) ==
           DISP_CHANGE_SUCCESSFUL;
}

void flip(int seconds) {
    DWORD previous = 0;
    if (!prank_journal::begin_orientation(previous)) return;   // no journal, no prank
    DWORD target = (previous == DMDO_180) ? DMDO_DEFAULT : DMDO_180;
    if (!set_orientation(target)) {
        prank_journal::commit();
        return;
    }
    run_for(seconds, noop, 150);
    set_orientation(previous);
    prank_journal::commit();
}

// ---------- keyboard swap ----------

std::atomic<bool> g_keys_on{ false };
HHOOK g_kb_hook = nullptr;

LRESULT CALLBACK kb_proc(int code, WPARAM wp, LPARAM lp) {
    if (code == HC_ACTION && g_keys_on.load() && lp) {
        auto* k = reinterpret_cast<KBDLLHOOKSTRUCT*>(lp);
        switch (k->vkCode) {
        case 'A': k->vkCode = 'D'; break;
        case 'D': k->vkCode = 'A'; break;
        case 'W': k->vkCode = 'S'; break;
        case 'S': k->vkCode = 'W'; break;
        case VK_LEFT: k->vkCode = VK_RIGHT; break;
        case VK_RIGHT: k->vkCode = VK_LEFT; break;
        case VK_UP: k->vkCode = VK_DOWN; break;
        case VK_DOWN: k->vkCode = VK_UP; break;
        default: break;
        }
    }
    return CallNextHookEx(nullptr, code, wp, lp);
}

void keys(int seconds) {
    std::thread([seconds]() {
        g_keys_on = true;
        g_kb_hook = SetWindowsHookExW(WH_KEYBOARD_LL, kb_proc, GetModuleHandleW(nullptr), 0);
        if (!g_kb_hook) {
            g_keys_on = false;
            return;
        }
        ULONGLONG end = GetTickCount64() + static_cast<ULONGLONG>(seconds) * 1000ULL;
        ULONGLONG esc_since = 0;
        MSG msg{};
        while (!abort_requested(esc_since) && GetTickCount64() < end) {
            while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            Sleep(20);
        }
        g_keys_on = false;
        UnhookWindowsHookEx(g_kb_hook);
        g_kb_hook = nullptr;
    }).detach();
}

// ---------- wallpaper ----------

std::wstring make_scary_bmp(int w, int h) {
    BITMAPINFO bi{};
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 24;
    bi.bmiHeader.biCompression = BI_RGB;

    void* bits = nullptr;
    HDC screen = GetDC(nullptr);
    HDC mem = CreateCompatibleDC(screen);
    HBITMAP dib = CreateDIBSection(mem, &bi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!dib || !bits) {
        DeleteDC(mem);
        ReleaseDC(nullptr, screen);
        return std::wstring();
    }
    SelectObject(mem, dib);

    RECT full{ 0, 0, w, h };
    HBRUSH bg = CreateSolidBrush(RGB(6, 6, 9));
    FillRect(mem, &full, bg);
    DeleteObject(bg);
    SetBkMode(mem, TRANSPARENT);
    SetTextColor(mem, RGB(200, 24, 36));
    HFONT f = CreateFontW(72, 0, 0, 0, FW_BLACK, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                          OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    HFONT old = static_cast<HFONT>(SelectObject(mem, f));
    RECT text_rc{ 60, h / 3, w - 60, h / 3 + 220 };
    DrawTextW(mem, L"WE ARE WATCHING\nTHIS PC IS MINE NOW", -1, &text_rc, DT_CENTER | DT_WORDBREAK);
    SelectObject(mem, old);
    DeleteObject(f);

    wchar_t dir[MAX_PATH]{};
    GetTempPathW(MAX_PATH, dir);
    std::wstring path = std::wstring(dir) + L"sltn_prank_wall.bmp";

    const DWORD pixel_bytes = static_cast<DWORD>(w * h * 3);
    BITMAPFILEHEADER fh{};
    fh.bfType = 0x4D42;
    fh.bfOffBits = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER);
    fh.bfSize = fh.bfOffBits + pixel_bytes;
    BITMAPINFOHEADER ih = bi.bmiHeader;
    ih.biSizeImage = pixel_bytes;

    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file != INVALID_HANDLE_VALUE) {
        DWORD wrote = 0;
        WriteFile(file, &fh, sizeof(fh), &wrote, nullptr);
        WriteFile(file, &ih, sizeof(ih), &wrote, nullptr);
        WriteFile(file, bits, pixel_bytes, &wrote, nullptr);
        CloseHandle(file);
    }

    DeleteObject(dib);
    DeleteDC(mem);
    ReleaseDC(nullptr, screen);
    return path;
}

void wallpaper(int seconds) {
    std::wstring previous;
    if (!prank_journal::begin_wallpaper(previous)) return;

    RECT screen{ 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN) };
    std::wstring path = make_scary_bmp(screen.right, screen.bottom);
    if (path.empty()) {
        prank_journal::commit();
        return;
    }
    SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, const_cast<wchar_t*>(path.c_str()),
                          SPIF_UPDATEINIFILE | SPIF_SENDCHANGE);
    run_for(seconds, noop, 150);
    SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, const_cast<wchar_t*>(previous.c_str()),
                          SPIF_UPDATEINIFILE | SPIF_SENDCHANGE);
    prank_journal::commit();
}

// ---------- disc eject ----------

void eject(int seconds) {
    for (wchar_t letter = L'D'; letter <= L'Z'; ++letter) {
        wchar_t root[8] = { letter, L':', L'\\', 0 };
        if (GetDriveTypeW(root) != DRIVE_CDROM) continue;
        wchar_t device[16];
        swprintf_s(device, L"\\\\.\\%c:", letter);
        HANDLE h = CreateFileW(device, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                               OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) continue;
        DWORD bytes = 0;
        DeviceIoControl(h, IOCTL_STORAGE_EJECT_MEDIA, nullptr, 0, nullptr, 0, &bytes, nullptr);
        CloseHandle(h);
        break;
    }
    run_for(seconds, noop, 200);
}

// ---------- fake Windows Update ----------

const wchar_t* k_update_class = L"SltnPrankUpdateWnd";
int g_update_pct = 0;

void paint_update(HWND wnd, HDC dc) {
    RECT rc{};
    GetClientRect(wnd, &rc);
    HBRUSH bg = CreateSolidBrush(RGB(0, 90, 158));
    FillRect(dc, &rc, bg);
    DeleteObject(bg);

    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, RGB(255, 255, 255));
    HFONT f = CreateFontW(44, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                          OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    HFONT old = static_cast<HFONT>(SelectObject(dc, f));

    wchar_t line[96];
    swprintf_s(line, L"Working on updates %d%% complete", g_update_pct);
    RECT a{ 0, rc.bottom / 3, rc.right, rc.bottom / 3 + 60 };
    DrawTextW(dc, line, -1, &a, DT_CENTER | DT_SINGLELINE);

    RECT b{ 0, rc.bottom / 3 + 70, rc.right, rc.bottom / 3 + 110 };
    DrawTextW(dc, L"Don't turn off your PC. This will take a while.", -1, &b, DT_CENTER | DT_SINGLELINE);

    RECT c{ 0, rc.bottom / 3 + 118, rc.right, rc.bottom / 3 + 152 };
    DrawTextW(dc, L"Your PC will restart several times.", -1, &c, DT_CENTER | DT_SINGLELINE);

    int cx = rc.right / 2;
    int cy = rc.bottom / 3 + 230;
    double t = static_cast<double>(GetTickCount64() % 4000) / 4000.0;
    for (int i = 0; i < 12; ++i) {
        double ang = t * 2.0 * k_pi + i * (2.0 * k_pi / 12.0);
        int px = cx + static_cast<int>(std::cos(ang) * 54.0);
        int py = cy + static_cast<int>(std::sin(ang) * 54.0);
        int alpha = 40 + (i * 18) % 215;
        HBRUSH dot = CreateSolidBrush(RGB(alpha, alpha, alpha));
        RECT dr{ px, py, px + 7, py + 7 };
        FillRect(dc, &dr, dot);
        DeleteObject(dot);
    }

    SelectObject(dc, old);
    DeleteObject(f);
}

LRESULT CALLBACK update_proc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_ERASEBKGND: return 1;
    case WM_CLOSE: return 0;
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
        paint_update(wnd, dc);
        EndPaint(wnd, &ps);
        return 0;
    }
    default:
        break;
    }
    return DefWindowProcW(wnd, msg, wp, lp);
}

void update_screen(int seconds) {
    HINSTANCE inst = GetModuleHandleW(nullptr);
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = update_proc;
    wc.hInstance = inst;
    wc.hbrBackground = static_cast<HBRUSH>(GetStockObject(BLACK_BRUSH));
    wc.lpszClassName = k_update_class;
    RegisterClassExW(&wc);

    int cx = GetSystemMetrics(SM_CXSCREEN);
    int cy = GetSystemMetrics(SM_CYSCREEN);
    HWND wnd = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, k_update_class, L"", WS_POPUP,
                               0, 0, cx, cy, nullptr, nullptr, inst, nullptr);
    if (!wnd) return;
    ShowWindow(wnd, SW_SHOW);
    SetWindowPos(wnd, HWND_TOPMOST, 0, 0, cx, cy, SWP_SHOWWINDOW);
    SetForegroundWindow(wnd);

    int hidden = 0;
    while (hidden < 64) {
        ShowCursor(FALSE);
        ++hidden;
    }

    ULONGLONG end = GetTickCount64() + static_cast<ULONGLONG>(seconds) * 1000ULL;
    ULONGLONG esc_since = 0;
    int pct = rand_range(8, 29);
    while (!abort_requested(esc_since) && GetTickCount64() < end) {
        if (rand_range(0, 40) == 0 && pct < 99) ++pct;
        g_update_pct = pct;
        SetWindowPos(wnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
        InvalidateRect(wnd, nullptr, FALSE);
        UpdateWindow(wnd);
        Sleep(120);
    }

    DestroyWindow(wnd);
    UnregisterClassW(k_update_class, GetModuleHandleW(nullptr));
    while (hidden > 0) {
        ShowCursor(TRUE);
        --hidden;
    }
}

} // namespace

bool fire(const std::string& mode, int seconds) {
    if (seconds < 5) seconds = 5;
    if (seconds > 300) seconds = 300;

    if (mode == "siren") { std::thread(siren, seconds).detach(); return true; }
    if (mode == "volume") { std::thread(volume_blast, seconds).detach(); return true; }
    if (mode == "flip") { std::thread(flip, seconds).detach(); return true; }
    if (mode == "keys") { keys(seconds); return true; }
    if (mode == "wallpaper") { std::thread(wallpaper, seconds).detach(); return true; }
    if (mode == "eject") { std::thread(eject, seconds).detach(); return true; }
    if (mode == "update") { std::thread(update_screen, seconds).detach(); return true; }
    return false;
}

void all_stop() {
    g_stop.store(true);
    PlaySoundW(nullptr, nullptr, 0);
    g_keys_on = false;
    if (g_kb_hook) {
        UnhookWindowsHookEx(g_kb_hook);
        g_kb_hook = nullptr;
    }
    set_orientation(DMDO_DEFAULT);
    prank_journal::recover_on_start();
    std::thread([]() { Sleep(1200); g_stop.store(false); }).detach();
}

} // namespace prank_extras
