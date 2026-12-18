#include "mapper_lib.h"

#include "../core/definitions.h"
#include "../core/driver_loader.h"
#include "../core/superfetch.h"
#include "../core/physical_memory.h"
#include "../memory/kernel_memory.h"
#include "../memory/process_memory.h"
#include "../mapper/driver_mapper.h"
#include "../mapper/pattern_scan.h"
#include "../stealth/stealth.h"
#include "../../driver/drv_client.h"

#include <string>
#include <vector>

static bool MapperIsHvciOrVbsActive() {
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (hNtdll) {
        typedef NTSTATUS(NTAPI* pNtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
        auto nqsi = reinterpret_cast<pNtQuerySystemInformation>(
            GetProcAddress(hNtdll, "NtQuerySystemInformation"));
        if (nqsi) {
            struct SYS_CODE_INTEGRITY_INFO {
                ULONG Length;
                ULONG CodeIntegrityOptions;
            } sci{ sizeof(sci), 0 };
            if (nqsi(103 /*SystemCodeIntegrityInformation*/, &sci, sizeof(sci), nullptr) == 0) {
                if ((sci.CodeIntegrityOptions & 0x00003C00u) != 0) {
                    return true;
                }
            }
        }
    }

    auto readRegDword = [](const wchar_t* subkey, const wchar_t* val) -> DWORD {
        HKEY hk = nullptr;
        DWORD data = 0, sz = sizeof(data), type = 0;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExW(hk, val, nullptr, &type, reinterpret_cast<LPBYTE>(&data), &sz) != ERROR_SUCCESS ||
                type != REG_DWORD) {
                data = 0;
            }
            RegCloseKey(hk);
        }
        return data;
    };

    if (readRegDword(L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity", L"Enabled") != 0)
        return true;
    if (readRegDword(L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\KeyGuard\\Status", L"IsSecureKernelRunning") != 0)
        return true;

    return false;
}

MAPPER_API int MapperInit(const wchar_t* driverPath) {
    if (MapperIsHvciOrVbsActive()) {
        return MAPPER_ERR_INIT_FAILED;
    }

    // Null/empty path is allowed when \\.\WinMsrDev is already loaded
    // (zero-disk mode — no BYOVD file drop).
    std::wstring path = driverPath ? driverPath : L"";

    if (!DriverLoader::Load(path)) {
        return MAPPER_ERR_DRIVER_LOAD;
    }

    if (!Superfetch::Initialize()) {
        DriverLoader::Unload();
        return MAPPER_ERR_INIT_FAILED;
    }

    Stealth::Initialize();

    // Resolve system CR3 early so pool phys R/W + PTE NX clears work.
    KernelMemory::GetSystemCR3();

    return MAPPER_OK;
}

MAPPER_API int MapperCleanup() {
    uint64_t mmUnloadedPtr = 0, mmLastPtr = 0;
    if (Superfetch::IsReady()) {
        PatternScan::FindMmUnloadedDrivers(&mmUnloadedPtr, &mmLastPtr);
    }
    /* Keep Superfetch live until DriverLoader::Unload() finishes ResolveLoadedDriverRange
     * and CleanLoadedDriverTraces (PiDDB / HashBucket / MmUnloadedDrivers). */
    DriverLoader::Unload();
    Superfetch::Cleanup();

    /* NtUnloadDriver records the unloaded driver into MmUnloadedDrivers AFTER CleanLoadedDriverTraces.
     * Purge and compact the freshly appended MmUnloadedDrivers entry from CoreDrv.sys right after unload. */
    uint64_t drvStart = 0, drvEnd = 0;
    std::wstring drvName;
    DriverLoader::GetLastUnloadedInfo(&drvStart, &drvEnd, &drvName);
    if (mmUnloadedPtr && (drvStart || !drvName.empty())) {
        DrvClient drv;
        for (int attempt = 0; attempt < 60; ++attempt) {
            if (drv.Open()) {
                DRV_CLEAN_UNLOADED_REQ req{};
                req.mm_unloaded_ptr = mmUnloadedPtr;
                req.mm_last_ptr = mmLastPtr;
                req.start_addr = drvStart;
                req.end_addr = drvEnd;
                for (size_t i = 0; i < 63 && i < drvName.size(); ++i)
                    req.name[i] = static_cast<uint16_t>(drvName[i]);
                uint32_t handled = 0;
                drv.Send(DRV_OP_CLEAN_UNLOADED, &req, sizeof(req), nullptr, 0, &handled);
                drv.Close();
                break;
            }
            Sleep(25);
        }
    }
    return MAPPER_OK;
}

MAPPER_API uint64_t MapperMapDriver(const char* sysPath) {
    if (!sysPath) return 0;
    return DriverMapper::MapDriver(std::string(sysPath));
}

MAPPER_API uint64_t MapperMapDriverFromMemory(const uint8_t* data, size_t size) {
    if (!data || size == 0) return 0;
    std::vector<uint8_t> buf(data, data + size);
    return DriverMapper::MapDriverFromMemory(buf);
}

MAPPER_API int MapperFreeKernelImage(uint64_t kernelBase) {
    if (!kernelBase) return MAPPER_ERR_WRITE_FAILED;
    return KernelMemory::FreeGuardedRegion(kernelBase, 0) ? MAPPER_OK : MAPPER_ERR_WRITE_FAILED;
}

MAPPER_API int MapperKernelRead(uint64_t addr, void* buf, size_t size) {
    if (!buf || size == 0) return MAPPER_ERR_READ_FAILED;
    return KernelMemory::Read(addr, buf, size) ? MAPPER_OK : MAPPER_ERR_READ_FAILED;
}

MAPPER_API int MapperKernelWrite(uint64_t addr, const void* buf, size_t size) {
    if (!buf || size == 0) return MAPPER_ERR_WRITE_FAILED;
    return KernelMemory::Write(addr, buf, size) ? MAPPER_OK : MAPPER_ERR_WRITE_FAILED;
}

MAPPER_API uint64_t MapperGetNtoskrnlBase() {
    return KernelMemory::GetNtoskrnlBase();
}

MAPPER_API uint64_t MapperGetKernelExport(const char* name) {
    if (!name) return 0;
    return KernelMemory::GetKernelExport(name);
}

MAPPER_API int MapperProcessRead(uint32_t pid, uint64_t addr, void* buf, size_t size) {
    if (!buf || size == 0) return MAPPER_ERR_READ_FAILED;
    return ProcessMemory::Read(pid, addr, buf, size) ? MAPPER_OK : MAPPER_ERR_READ_FAILED;
}

MAPPER_API int MapperProcessWrite(uint32_t pid, uint64_t addr, const void* buf, size_t size) {
    if (!buf || size == 0) return MAPPER_ERR_WRITE_FAILED;
    return ProcessMemory::Write(pid, addr, buf, size) ? MAPPER_OK : MAPPER_ERR_WRITE_FAILED;
}

MAPPER_API uint32_t MapperFindProcess(const wchar_t* name) {
    if (!name) return 0;
    return ProcessMemory::FindProcessByName(std::wstring(name));
}

MAPPER_API uint64_t MapperGetModuleBase(uint32_t pid, const wchar_t* moduleName) {
    if (!moduleName) return 0;
    return ProcessMemory::GetModuleBase(pid, std::wstring(moduleName));
}
