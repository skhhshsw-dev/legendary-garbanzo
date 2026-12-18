// language: C++, file: screen_capture.cpp, target: Windows 10/11 x64, MSVC (C++17)
// Desktop grab -> scaled JPEG -> POST /api/screen/upload on the next heartbeat request.

#include "screen_capture.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <objidl.h>
#include <propidl.h>
#include <gdiplus.h>
#include <winhttp.h>

#include <ctime>
#include <mutex>
#include <thread>
#include <vector>

#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "winhttp.lib")

namespace screen_capture {
namespace {

bool g_gdi_ready = false;
ULONG_PTR g_gdi_token = 0;

void ensure_gdi() {
    static std::once_flag once;
    std::call_once(once, []() {
        Gdiplus::GdiplusStartupInput input;
        if (Gdiplus::GdiplusStartup(&g_gdi_token, &input, nullptr) == Gdiplus::Ok) g_gdi_ready = true;
    });
}

std::vector<unsigned char> stream_to_vector(IStream* stream) {
    std::vector<unsigned char> out;
    STATSTG stat{};
    if (FAILED(stream->Stat(&stat, STATFLAG_NONAME))) return out;
    out.resize(static_cast<size_t>(stat.cbSize.QuadPart));
    if (out.empty()) return out;
    LARGE_INTEGER zero{};
    stream->Seek(zero, STREAM_SEEK_SET, nullptr);
    ULONG read = 0;
    stream->Read(out.data(), static_cast<ULONG>(out.size()), &read);
    out.resize(read);
    return out;
}

} // namespace

std::vector<unsigned char> grab_jpeg(int max_w, int quality) {
    ensure_gdi();
    if (!g_gdi_ready) return {};

    const int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
    const int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
    const int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    const int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    if (vw <= 0 || vh <= 0) return {};

    HDC screen = GetDC(nullptr);
    HDC mem = CreateCompatibleDC(screen);
    HBITMAP dib = CreateCompatibleBitmap(screen, vw, vh);
    HGDIOBJ old = SelectObject(mem, dib);
    const BOOL copied = BitBlt(mem, 0, 0, vw, vh, screen, vx, vy, SRCCOPY | CAPTUREBLT);
    SelectObject(mem, old);
    DeleteDC(mem);
    ReleaseDC(nullptr, screen);
    if (!copied) {
        DeleteObject(dib);
        return {};
    }

    int dst_w = vw;
    int dst_h = vh;
    if (max_w > 0 && vw > max_w) {
        dst_w = max_w;
        dst_h = vh * max_w / vw;
    }

    std::vector<unsigned char> out;
    {
        Gdiplus::Bitmap src(dib, nullptr);
        Gdiplus::Bitmap dst(dst_w, dst_h, PixelFormat24bppRGB);
        Gdiplus::Graphics gfx(&dst);
        gfx.SetInterpolationMode(Gdiplus::InterpolationModeHighQualityBicubic);
        gfx.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
        gfx.DrawImage(&src, 0, 0, dst_w, dst_h);

        CLSID jpeg_clsid = { 0x557CF401, 0x1A04, 0x11D3, { 0x9A, 0x73, 0x00, 0x00, 0xF8, 0x1E, 0xF3, 0x2E } };
        Gdiplus::EncoderParameters params{};
        params.Count = 1;
        params.Parameter[0].Guid = Gdiplus::EncoderQuality;
        params.Parameter[0].Type = Gdiplus::EncoderParameterValueTypeLong;
        params.Parameter[0].NumberOfValues = 1;
        params.Parameter[0].Value = &quality;

        IStream* stream = nullptr;
        if (SUCCEEDED(CreateStreamOnHGlobal(nullptr, TRUE, &stream))) {
            if (dst.Save(stream, &jpeg_clsid, &params) == Gdiplus::Ok) out = stream_to_vector(stream);
            stream->Release();
        }
    }

    DeleteObject(dib);
    return out;
}

bool upload_jpeg(const std::wstring& host, const std::string& hwid, const std::string& id,
                 const std::vector<unsigned char>& jpeg) {
    if (jpeg.empty()) return false;

    std::wstring path = L"/api/screen/upload?hwid=" + std::wstring(hwid.begin(), hwid.end()) +
                        L"&id=" + std::wstring(id.begin(), id.end()) +
                        L"&ts=" + std::to_wstring(static_cast<long long>(time(nullptr)));

    HINTERNET session = WinHttpOpen(L"sltn/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) return false;

    bool ok = false;
    HINTERNET conn = WinHttpConnect(session, host.c_str(), INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (conn) {
        HINTERNET req = WinHttpOpenRequest(conn, L"POST", path.c_str(), nullptr,
                                           WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                           WINHTTP_FLAG_SECURE);
        if (req) {
            std::wstring headers = L"Content-Type: image/jpeg\r\n";
            if (WinHttpSendRequest(req, headers.c_str(), static_cast<DWORD>(-1L),
                                   const_cast<unsigned char*>(jpeg.data()),
                                   static_cast<DWORD>(jpeg.size()),
                                   static_cast<DWORD>(jpeg.size()), 0)) {
                WinHttpReceiveResponse(req, nullptr);
                DWORD status = 0;
                DWORD len = sizeof(status);
                WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                    WINHTTP_HEADER_NAME_BY_INDEX, &status, &len, WINHTTP_NO_HEADER_INDEX);
                ok = (status == 200);
            }
            WinHttpCloseHandle(req);
        }
        WinHttpCloseHandle(conn);
    }
    WinHttpCloseHandle(session);
    return ok;
}

void serve_request(const std::wstring& host, const std::string& hwid, int max_w, int quality,
                   const std::string& id) {
    std::thread([host, hwid, max_w, quality, id]() {
        std::vector<unsigned char> jpeg = grab_jpeg(max_w, quality);
        upload_jpeg(host, hwid, id, jpeg);
    }).detach();
}

} // namespace screen_capture
