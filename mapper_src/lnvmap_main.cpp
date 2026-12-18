#include <Windows.h>
#include <cstdio>
#include <string>
#include "core/definitions.h"
#include "include/mapper_lib.h"

#ifdef STEALTH_BUILD
#define MAP_LOG(fmt, ...) ((void)0)
#else
#define MAP_LOG(fmt, ...) do { if (rr_mapper_log_enabled()) std::printf(fmt, ##__VA_ARGS__); } while (0)
#endif

static std::wstring dir_of(const std::wstring& p) {
    size_t pos = p.find_last_of(L"\\/");
    return pos == std::wstring::npos ? L"." : p.substr(0, pos);
}

static std::string to_ansi(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_ACP, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string out((size_t)n, '\0');
    WideCharToMultiByte(CP_ACP, 0, w.c_str(), (int)w.size(), out.data(), n, nullptr, nullptr);
    return out;
}

static bool file_exists(const std::wstring& p) {
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

int wmain(int argc, wchar_t** argv) {
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring self_dir = dir_of(self);

    std::wstring sys_path;
    if (argc >= 2) {
        sys_path = argv[1];
    } else {
        sys_path = self_dir + L"\\CoreDrv.sys";
    }

    std::wstring lnv_path;
    if (argc >= 3) {
        lnv_path = argv[2];
    } else {
        std::wstring local_lnv = self_dir + L"\\LnvMSRIO.sys";
        lnv_path = local_lnv;
    }

    if (!file_exists(sys_path)) {
        MAP_LOG("[-] driver image not found: %ls\n", sys_path.c_str());
        return 1;
    }
    if (!file_exists(lnv_path)) {
        MAP_LOG("[-] LnvMSRIO.sys not found: %ls\n", lnv_path.c_str());
        return 1;
    }

    MAP_LOG("[+] initializing mapper...\n");
    int rc = MapperInit(lnv_path.c_str());
    if (rc != MAPPER_OK) {
        MAP_LOG("[-] MapperInit failed (%d). Ensure Administrator privileges and HVCI off.\n", rc);
        return 1;
    }

    std::string sys_ansi = to_ansi(sys_path);
    MAP_LOG("[+] mapping %s...\n", sys_ansi.c_str());
    uint64_t base = MapperMapDriver(sys_ansi.c_str());
    MapperCleanup();

    if (!base) {
        MAP_LOG("[-] MapperMapDriver failed\n");
        return 2;
    }

    MAP_LOG("[+] mapped at 0x%llX\n", (unsigned long long)base);
    return 0;
}
