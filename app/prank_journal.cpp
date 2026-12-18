// language: C++, file: prank_journal.cpp, target: Windows 10/11 x64, MSVC (C++17)
#include "prank_journal.h"

#include <cstdlib>
#include <string>
#include <vector>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")

namespace prank_journal {
namespace {

std::wstring journal_path() {
    wchar_t dir[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(L"ProgramData", dir, MAX_PATH);
    if (n && n < MAX_PATH) {
        std::wstring base = std::wstring(dir) + L"\\Solutions";
        CreateDirectoryW(base.c_str(), nullptr);
        return base + L"\\prank_journal.dat";
    }
    GetTempPathW(MAX_PATH, dir);
    return std::wstring(dir) + L"sltn_prank_journal.dat";
}

std::vector<std::string> read_lines(const std::wstring& path) {
    std::vector<std::string> out;
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return out;
    char buf[2048]{};
    DWORD got = 0;
    if (ReadFile(f, buf, sizeof(buf) - 1, &got, nullptr) && got) {
        size_t start = 0;
        for (size_t i = 0; i <= got; ++i) {
            if (i == got || buf[i] == '\n') {
                if (i > start) out.emplace_back(buf + start, i - start);
                start = i + 1;
            }
        }
    }
    CloseHandle(f);
    return out;
}

bool write_lines(const std::wstring& path, const std::vector<std::string>& lines) {
    std::wstring tmp = path + L".tmp";
    HANDLE f = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    DWORD wrote = 0;
    for (const auto& line : lines) {
        std::string row = line + "\n";
        WriteFile(f, row.data(), static_cast<DWORD>(row.size()), &wrote, nullptr);
    }
    CloseHandle(f);
    return MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING) != 0;
}

bool upsert(const std::string& key, const std::string& value) {
    std::wstring path = journal_path();
    std::vector<std::string> lines = read_lines(path);
    bool replaced = false;
    for (auto& line : lines) {
        if (line.rfind(key + "=", 0) == 0) {
            line = key + "=" + value;
            replaced = true;
        }
    }
    if (!replaced) lines.push_back(key + "=" + value);
    return write_lines(path, lines);
}

bool get_value(const std::vector<std::string>& lines, const std::string& key, std::string& out) {
    for (const auto& line : lines) {
        if (line.rfind(key + "=", 0) == 0) {
            out = line.substr(key.size() + 1);
            return true;
        }
    }
    return false;
}

bool change_orientation(DWORD orientation) {
    DEVMODEW dm{};
    dm.dmSize = sizeof(dm);
    if (!EnumDisplaySettingsW(nullptr, ENUM_CURRENT_SETTINGS, &dm)) return false;
    dm.dmFields = DM_DISPLAYORIENTATION;
    dm.dmDisplayOrientation = orientation;
    return ChangeDisplaySettingsExW(nullptr, &dm, nullptr, CDS_UPDATEREGISTRY, nullptr) ==
           DISP_CHANGE_SUCCESSFUL;
}

DWORD current_orientation() {
    DEVMODEW dm{};
    dm.dmSize = sizeof(dm);
    if (!EnumDisplaySettingsW(nullptr, ENUM_CURRENT_SETTINGS, &dm)) return DMDO_DEFAULT;
    return dm.dmDisplayOrientation;
}

void apply_wallpaper(const std::wstring& path) {
    if (path.empty()) return;
    SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, const_cast<wchar_t*>(path.c_str()),
                          SPIF_UPDATEINIFILE | SPIF_SENDCHANGE);
}

std::wstring read_current_wallpaper() {
    wchar_t old_path[1024]{};
    DWORD size = sizeof(old_path);
    if (RegGetValueW(HKEY_CURRENT_USER, L"Control Panel\\Desktop", L"Wallpaper", RRF_RT_REG_SZ,
                     nullptr, old_path, &size) == ERROR_SUCCESS) {
        return old_path;
    }
    return std::wstring();
}

std::string to_utf8(const std::wstring& w) {
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0,
                                nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), &out[0], n, nullptr,
                        nullptr);
    return out;
}

std::wstring from_utf8(const std::string& s) {
    if (s.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), &out[0], n);
    return out;
}

} // namespace

bool begin_orientation(DWORD& previous_out) {
    previous_out = current_orientation();
    return upsert("orientation", std::to_string(previous_out));
}

bool begin_wallpaper(std::wstring& previous_out) {
    previous_out = read_current_wallpaper();
    return upsert("wallpaper", to_utf8(previous_out));
}

void commit() {
    DeleteFileW(journal_path().c_str());
}

void recover_on_start() {
    const std::wstring path = journal_path();
    const std::vector<std::string> lines = read_lines(path);
    if (lines.empty()) return;

    std::string value;
    if (get_value(lines, "orientation", value) && !value.empty()) {
        change_orientation(static_cast<DWORD>(std::atoi(value.c_str())));
    }
    if (get_value(lines, "wallpaper", value) && !value.empty()) {
        apply_wallpaper(from_utf8(value));
    }
    DeleteFileW(path.c_str());
}

} // namespace prank_journal
