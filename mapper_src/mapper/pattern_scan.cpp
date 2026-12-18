#include "pattern_scan.h"
#include <iostream>

uint32_t PatternScan::uniqueProcessIdOffset = 0x440;
uint32_t PatternScan::activeProcessLinksOffset = 0x448;
uint32_t PatternScan::directoryTableBaseOffset = 0x28;
uint32_t PatternScan::imageFileNameOffset = 0x5a8;
bool PatternScan::offsetsResolved = false;

static uint64_t ResolveRipInLocalImage(const wchar_t* moduleFile, uint64_t liveBase,
    const char* const* sections, size_t nSections,
    const uint8_t* pattern, const char* mask, int instrOffset, int instrSize, int dispOffset);

bool PatternScan::PatternMatch(const uint8_t* data, const uint8_t* pattern, const char* mask) {
    for (size_t i = 0; mask[i]; i++) {
        if (mask[i] == 'x' && data[i] != pattern[i]) {
            return false;
        }
    }
    return true;
}

uint64_t PatternScan::ScanPattern(uint64_t startAddr, size_t scanSize,
    const uint8_t* pattern, const char* mask) {

    size_t patternLen = strlen(mask);
    std::vector<uint8_t> buffer(scanSize);

    if (!KernelMemory::Read(startAddr, buffer.data(), scanSize)) {
        return 0;
    }

    for (size_t i = 0; i < scanSize - patternLen; i++) {
        if (PatternMatch(&buffer[i], pattern, mask)) {
            return startAddr + i;
        }
    }

    return 0;
}

uint64_t PatternScan::ScanPatternInSection(const char* sectionName, uint64_t moduleBase,
    const uint8_t* pattern, const char* mask) {

    if (!moduleBase || !sectionName) return 0;

    IMAGE_DOS_HEADER dosHeader;
    if (!KernelMemory::Read(moduleBase, dosHeader)) return 0;

    IMAGE_NT_HEADERS64 ntHeaders;
    if (!KernelMemory::Read(moduleBase + dosHeader.e_lfanew, ntHeaders)) return 0;

    uint64_t sectionAddr = moduleBase + dosHeader.e_lfanew + sizeof(IMAGE_NT_HEADERS64);

    for (WORD i = 0; i < ntHeaders.FileHeader.NumberOfSections; i++) {
        IMAGE_SECTION_HEADER section;
        if (!KernelMemory::Read(sectionAddr + i * sizeof(IMAGE_SECTION_HEADER), section)) continue;

        if (strncmp((char*)section.Name, sectionName, 8) == 0) {
            uint64_t sectionStart = moduleBase + section.VirtualAddress;
            size_t sectionSize = section.Misc.VirtualSize;

            LOG_DEBUG("Scanning section '%s' at 0x%llX (size: 0x%zX)", sectionName, sectionStart, sectionSize);

            uint64_t result = ScanPattern(sectionStart, sectionSize, pattern, mask);
            if (result) return result;
        }
    }

    return 0;
}

uint64_t PatternScan::ResolveRelativeAddress(uint64_t instructionAddr, int offset, int instructionSize) {
    if (!instructionAddr) return 0;

    int32_t relativeOffset = 0;
    if (!KernelMemory::Read(instructionAddr + offset, relativeOffset)) return 0;

    return instructionAddr + instructionSize + relativeOffset;
}

uint64_t PatternScan::ResolveRelativeFromLocal(uint64_t localHit, int offset, int instructionSize,
                                               uint64_t localModuleBase, uint64_t kernelModuleBase) {
    if (!localHit || !localModuleBase || !kernelModuleBase) return 0;
    const int32_t rel = *reinterpret_cast<const int32_t*>(
        reinterpret_cast<const uint8_t*>(localHit) + offset);
    const uint64_t localTarget = localHit + instructionSize + rel;
    const uint64_t rva = localTarget - localModuleBase;
    return kernelModuleBase + rva;
}

uint64_t PatternScan::ScanPatternInLocalModuleSection(const wchar_t* moduleFile, uint64_t liveBase,
    const char* sectionName, const uint8_t* pattern, const char* mask) {

    if (!moduleFile || !liveBase || !sectionName || !pattern || !mask) return 0;

    HMODULE local = LoadLibraryExW(moduleFile, nullptr, DONT_RESOLVE_DLL_REFERENCES);
    if (!local) return 0;

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(local);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        FreeLibrary(local);
        return 0;
    }
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(
        reinterpret_cast<uint8_t*>(local) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        FreeLibrary(local);
        return 0;
    }

    auto* sec = IMAGE_FIRST_SECTION(nt);
    const size_t patternLen = strlen(mask);
    uint64_t result = 0;

    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        char name[9]{};
        memcpy(name, sec[i].Name, 8);
        if (strncmp(name, sectionName, 8) != 0) continue;

        auto* start = reinterpret_cast<uint8_t*>(local) + sec[i].VirtualAddress;
        const size_t size = sec[i].Misc.VirtualSize;
        if (size <= patternLen) break;

        for (size_t off = 0; off + patternLen < size; ++off) {
            if (!PatternMatch(start + off, pattern, mask)) continue;
            const uint64_t rva = (uint64_t)(start + off - reinterpret_cast<uint8_t*>(local));
            result = liveBase + rva;
            break;
        }
        break;
    }

    FreeLibrary(local);
    return result;
}

uint64_t PatternScan::ScanPatternInLocalNtosSection(const char* sectionName,
    const uint8_t* pattern, const char* mask) {
    const uint64_t kernelBase = KernelMemory::GetNtoskrnlBase();
    return ScanPatternInLocalModuleSection(L"ntoskrnl.exe", kernelBase, sectionName, pattern, mask);
}

static uint64_t ScanLocalSections(const char* const* sections, size_t nSections,
    const uint8_t* pattern, const char* mask) {
    for (size_t i = 0; i < nSections; ++i) {
        uint64_t hit = PatternScan::ScanPatternInLocalNtosSection(sections[i], pattern, mask);
        if (hit) return hit;
    }
    return 0;
}

uint64_t PatternScan::FindMmAllocateIndependentPages() {
    uint64_t ntoskrnl = KernelMemory::GetNtoskrnlBase();
    if (ntoskrnl == 0) return 0;

    // Prefer scanning on-disk ntoskrnl — Superfetch often cannot translate
    // kernel .text/PAGE on Win11, which made the old path always fail.
    HMODULE local = LoadLibraryExW(L"ntoskrnl.exe", nullptr, DONT_RESOLVE_DLL_REFERENCES);
    const uint64_t localBase = reinterpret_cast<uint64_t>(local);

    struct Pat {
        const uint8_t* bytes;
        const char* mask;
        int callOffset; // -1 = pattern is the function prologue itself
        bool isPrologue;
    };

    // Call-site patterns (size=0x1000; call MmAllocateIndependentPages)
    static const uint8_t p1[] = { 0x41, 0x8B, 0xD6, 0xB9, 0x00, 0x10, 0x00, 0x00,
                                  0xE8, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8B, 0xD8 };
    static const uint8_t p2[] = { 0x8B, 0xD7, 0xB9, 0x00, 0x10, 0x00, 0x00,
                                  0xE8, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8B, 0xD8 };
    static const uint8_t p3[] = { 0x41, 0x8B, 0xD5, 0xB9, 0x00, 0x10, 0x00, 0x00,
                                  0xE8, 0x00, 0x00, 0x00, 0x00 };
    static const uint8_t p4[] = { 0x8B, 0xD6, 0xB9, 0x00, 0x10, 0x00, 0x00,
                                  0xE8, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8B, 0xD8 };
    static const uint8_t p5[] = { 0x41, 0x8B, 0xD4, 0xB9, 0x00, 0x10, 0x00, 0x00,
                                  0xE8, 0x00, 0x00, 0x00, 0x00 };
    static const uint8_t p6[] = { 0xBA, 0x00, 0x10, 0x00, 0x00, 0x33, 0xC9,
                                  0xE8, 0x00, 0x00, 0x00, 0x00 };
    // MmAllocateIndependentPagesEx prologues (Win10 / Win11)
    static const uint8_t pro1[] = { 0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x10, 0x44, 0x89, 0x48, 0x20 };
    static const uint8_t pro2[] = { 0x4C, 0x8B, 0xDC, 0x49, 0x89, 0x5B, 0x10, 0x45, 0x89, 0x4B, 0x20 };
    static const uint8_t pro3[] = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20,
                                    0x33, 0xFF, 0x8B, 0xFA };

    Pat pats[] = {
        { p1, "xxxxxxxxx????xxx", 8, false },
        { p2, "xxxxxxxx????xxx", 7, false },
        { p3, "xxxxxxxxx????", 8, false },
        { p4, "xxxxxxxx????xxx", 7, false },
        { p5, "xxxxxxxxx????", 8, false },
        { p6, "xxxxxxx????", 7, false },
        { pro1, "xxxxxxxxxxx", -1, true },
        { pro2, "xxxxxxxxxxx", -1, true },
        { pro3, "xxxxxxxxxxxxxx", -1, true },
    };

    const char* sections[] = { ".text", "PAGE", "PAGELK", "INIT" };

    auto tryResolve = [&](uint64_t found, const Pat& pat, bool fromLocal) -> uint64_t {
        if (!found) return 0;
        if (pat.isPrologue) {
            LOG_INFO("MmAllocateIndependentPages (prologue) at: 0x%llX", found);
            return found;
        }
        uint64_t funcAddr = 0;
        if (fromLocal && local) {
            // found is live VA; convert back to local for relative decode
            const uint64_t rva = found - ntoskrnl;
            const uint64_t localHit = localBase + rva;
            funcAddr = ResolveRelativeFromLocal(localHit + pat.callOffset, 1, 5,
                                                localBase, ntoskrnl);
        } else {
            funcAddr = ResolveRelativeAddress(found + pat.callOffset, 1, 5);
        }
        if (funcAddr) {
            LOG_INFO("MmAllocateIndependentPages found at: 0x%llX", funcAddr);
        }
        return funcAddr;
    };

    for (const auto& pat : pats) {
        for (const char* sec : sections) {
            uint64_t found = ScanPatternInLocalNtosSection(sec, pat.bytes, pat.mask);
            uint64_t addr = tryResolve(found, pat, true);
            if (addr) {
                if (local) FreeLibrary(local);
                return addr;
            }
        }
    }

    // Fallback: live kernel read (works when Superfetch has the pages).
    for (const auto& pat : pats) {
        for (const char* sec : sections) {
            uint64_t found = ScanPatternInSection(sec, ntoskrnl, pat.bytes, pat.mask);
            uint64_t addr = tryResolve(found, pat, false);
            if (addr) {
                if (local) FreeLibrary(local);
                return addr;
            }
        }
    }

    if (local) FreeLibrary(local);
    LOG_ERROR("MmAllocateIndependentPages pattern not found");
    return 0;
}

uint64_t PatternScan::FindReadCr3Gadget() {
    uint64_t ntoskrnl = KernelMemory::GetNtoskrnlBase();
    if (ntoskrnl == 0) return 0;

    struct G {
        const uint8_t* bytes;
        const char* mask;
    };

    // mov rax, cr3 ; ret   (+ nop/int3 variants on newer builds)
    static const uint8_t g1[] = { 0x0F, 0x20, 0xD8, 0xC3 };
    static const uint8_t g2[] = { 0x0F, 0x20, 0xD8, 0x90, 0xC3 };
    static const uint8_t g3[] = { 0x0F, 0x20, 0xD8, 0xCC, 0xC3 };
    static const uint8_t g4[] = { 0x0F, 0x20, 0xD8, 0xF3, 0xC3 }; // pause; ret
    static const uint8_t g5[] = { 0x0F, 0x20, 0xD8, 0xC2, 0x00, 0x00 }; // ret 0

    G gadgets[] = {
        { g1, "xxxx" },
        { g2, "xxxxx" },
        { g3, "xxxxx" },
        { g4, "xxxxx" },
        { g5, "xxxxxx" },
    };

    const char* sections[] = { ".text", "PAGELK", "PAGE", "INITKDBG" };

    for (const auto& g : gadgets) {
        uint64_t found = ScanLocalSections(sections, 4, g.bytes, g.mask);
        if (!found) {
            for (const char* sec : sections) {
                found = ScanPatternInSection(sec, ntoskrnl, g.bytes, g.mask);
                if (found) break;
            }
        }
        if (found) {
            LOG_INFO("CR3 gadget found at: 0x%llX", found);
            return found;
        }
    }

    // Last resort: mov rax,cr3 anywhere, ret within 16 bytes (local image).
    HMODULE local = LoadLibraryExW(L"ntoskrnl.exe", nullptr, DONT_RESOLVE_DLL_REFERENCES);
    if (local) {
        static const uint8_t movCr3[] = { 0x0F, 0x20, 0xD8 };
        for (const char* secName : sections) {
            // Find mov in local section, then look for nearby ret
            auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(local);
            auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(
                reinterpret_cast<uint8_t*>(local) + dos->e_lfanew);
            auto* sec = IMAGE_FIRST_SECTION(nt);
            for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
                char name[9]{};
                memcpy(name, sec[i].Name, 8);
                if (strncmp(name, secName, 8) != 0) continue;
                auto* start = reinterpret_cast<uint8_t*>(local) + sec[i].VirtualAddress;
                const size_t size = sec[i].Misc.VirtualSize;
                for (size_t off = 0; off + 3 < size; ++off) {
                    if (start[off] != 0x0F || start[off + 1] != 0x20 || start[off + 2] != 0xD8)
                        continue;
                    for (size_t k = 3; k < 16 && off + k < size; ++k) {
                        if (start[off + k] == 0xC3) {
                            // Only accept if intervening bytes are nop/int3/pause
                            bool ok = true;
                            for (size_t j = 3; j < k; ++j) {
                                const uint8_t b = start[off + j];
                                if (b != 0x90 && b != 0xCC && b != 0xF3) { ok = false; break; }
                            }
                            if (!ok) continue;
                            const uint64_t live = ntoskrnl +
                                (uint64_t)(start + off - reinterpret_cast<uint8_t*>(local));
                            FreeLibrary(local);
                            LOG_INFO("CR3 gadget (nearby ret) found at: 0x%llX", live);
                            return live;
                        }
                    }
                }
            }
        }
        FreeLibrary(local);
    }

    LOG_ERROR("CR3 gadget (mov rax,cr3; ret) not found");
    return 0;
}

uint64_t PatternScan::FindMmFreeIndependentPages() {
    uint64_t ntoskrnl = KernelMemory::GetNtoskrnlBase();
    if (ntoskrnl == 0) return 0;

    static const uint8_t pattern1[] = { 0xBA, 0x00, 0x60, 0x00, 0x00, 0x48, 0x8B, 0xCB,
                                        0xE8, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x8B,
                                        0x00, 0xF0, 0xFF, 0xFF };
    const char* mask1 = "xxxxxxxxx????xxxxxxx";

    static const uint8_t pattern2[] = { 0x8B, 0x15, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8B, 0xCB,
                                        0xE8, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x8B };
    const char* mask2 = "xx????xxxx????xxx";

    const char* secs[] = { "PAGE", ".text", "PAGELK" };
    if (uint64_t fn = ResolveRipInLocalImage(L"ntoskrnl.exe", ntoskrnl, secs, 3, pattern1, mask1, 8, 5, 1)) {
        LOG_INFO("MmFreeIndependentPages found at: 0x%llX", fn);
        return fn;
    }
    if (uint64_t fn = ResolveRipInLocalImage(L"ntoskrnl.exe", ntoskrnl, secs, 3, pattern2, mask2, 9, 5, 1)) {
        LOG_INFO("MmFreeIndependentPages found at: 0x%llX", fn);
        return fn;
    }

    uint64_t found = ScanPatternInSection("PAGE", ntoskrnl, pattern1, mask1);
    int callOffset = 8;

    if (!found) {
        found = ScanPatternInSection("PAGE", ntoskrnl, pattern2, mask2);
        callOffset = 9;

        if (!found) {
            LOG_ERROR("MmFreeIndependentPages pattern not found");
            return 0;
        }
    }

    found += callOffset;

    uint64_t funcAddr = ResolveRelativeAddress(found, 1, 5);
    if (!funcAddr) {
        LOG_ERROR("Failed to resolve MmFreeIndependentPages address");
        return 0;
    }

    LOG_INFO("MmFreeIndependentPages found at: 0x%llX", funcAddr);
    return funcAddr;
}

uint64_t PatternScan::FindMmSetPageProtection() {
    uint64_t ntoskrnl = KernelMemory::GetNtoskrnlBase();
    if (ntoskrnl == 0) return 0;

    static const uint8_t pattern1[] = { 0x0F, 0x45, 0x00, 0x00, 0x8D, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xE8 };
    const char* mask1 = "xx??x???xxx";

    static const uint8_t pattern2[] = { 0x0F, 0x45, 0x00, 0x00, 0x45, 0x8B, 0x00, 0x00, 0x00, 0x00,
                                        0x8D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xE8 };
    const char* mask2 = "xx??xx????x???xxx";

    const char* secs[] = { "PAGELK", "PAGE", ".text" };
    if (uint64_t fn = ResolveRipInLocalImage(L"ntoskrnl.exe", ntoskrnl, secs, 3, pattern1, mask1, 10, 5, 1)) {
        LOG_INFO("MmSetPageProtection found at: 0x%llX", fn);
        return fn;
    }
    if (uint64_t fn = ResolveRipInLocalImage(L"ntoskrnl.exe", ntoskrnl, secs, 3, pattern2, mask2, 13, 5, 1)) {
        LOG_INFO("MmSetPageProtection found at: 0x%llX", fn);
        return fn;
    }

    uint64_t found = ScanPatternInSection("PAGELK", ntoskrnl, pattern1, mask1);
    int callOffset = 10;

    if (!found) {
        found = ScanPatternInSection("PAGELK", ntoskrnl, pattern2, mask2);
        callOffset = 13;

        if (!found) {
            LOG_ERROR("MmSetPageProtection pattern not found");
            return 0;
        }
    }

    found += callOffset;

    uint64_t funcAddr = ResolveRelativeAddress(found, 1, 5);
    if (!funcAddr) {
        LOG_ERROR("Failed to resolve MmSetPageProtection address");
        return 0;
    }

    LOG_INFO("MmSetPageProtection found at: 0x%llX", funcAddr);
    return funcAddr;
}

uint64_t PatternScan::FindPsInitialSystemProcess() {
    static uint64_t cachedResult = 0;
    if (cachedResult != 0) return cachedResult;

    ResolveEPROCESSOffsets();

    uint64_t ntoskrnl = KernelMemory::GetNtoskrnlBase();
    if (ntoskrnl == 0) return 0;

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

        if (strncmp((char*)section.Name, ".data", 5) == 0) {

            uint64_t dataStart = ntoskrnl + section.VirtualAddress;
            uint64_t dataSize = section.Misc.VirtualSize;

            std::vector<uint8_t> dataSection((size_t)dataSize);
            if (!KernelMemory::Read(dataStart, dataSection.data(), (uint32_t)dataSize)) {
                continue;
            }

            for (size_t j = 0; j < dataSize - 8; j += 8) {
                uint64_t ptr = *(uint64_t*)(&dataSection[j]);

                if ((ptr & 0xFFFF000000000000) == 0xFFFF000000000000) {

                    uint64_t pid = 0;
                    if (KernelMemory::Read(ptr + uniqueProcessIdOffset, pid)) {
                        if (pid == 4) {
                            LOG_INFO("Found PsInitialSystemProcess at: 0x%llX -> 0x%llX", dataStart + j, ptr);
                            cachedResult = dataStart + j;
                            return cachedResult;
                        }
                    }
                }
            }
        }
    }

    return 0;
}

uint64_t PatternScan::FindPsActiveProcessHead() {
    static uint64_t cachedResult = 0;
    if (cachedResult != 0) return cachedResult;

    uint64_t psInitialSystem = FindPsInitialSystemProcess();
    if (psInitialSystem == 0) return 0;

    uint64_t systemEprocess = 0;
    if (!KernelMemory::Read(psInitialSystem, systemEprocess)) return 0;

    uint64_t activeProcessHead = systemEprocess + activeProcessLinksOffset;

    LOG_INFO("PsActiveProcessHead (System EPROCESS): 0x%llX", activeProcessHead);
    cachedResult = activeProcessHead;
    return cachedResult;
}

bool PatternScan::ResolveEPROCESSOffsets() {
    if (offsetsResolved) return true;

    LOG_DEBUG("Resolving EPROCESS offsets dynamically...");

    OSVERSIONINFOEXW osvi = { sizeof(OSVERSIONINFOEXW) };
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");

    typedef NTSTATUS(WINAPI* RtlGetVersionPtr)(PRTL_OSVERSIONINFOW);
    RtlGetVersionPtr RtlGetVersion = (RtlGetVersionPtr)GetProcAddress(hNtdll, "RtlGetVersion");

    if (RtlGetVersion) {
        RtlGetVersion((PRTL_OSVERSIONINFOW)&osvi);

        LOG_INFO("Windows Version: %u.%u Build %u",
            osvi.dwMajorVersion, osvi.dwMinorVersion, osvi.dwBuildNumber);

        // 24H2 (26100) / 25H2 (26200) reshuffled EPROCESS — old 0x440 PID
        // offsets break PsInitialSystemProcess validation and process walks.
        if (osvi.dwBuildNumber >= 26100) {
            uniqueProcessIdOffset = 0x1d0;
            activeProcessLinksOffset = 0x1d8;
            directoryTableBaseOffset = 0x28; // KPROCESS still at EPROCESS+0
            imageFileNameOffset = 0x338;
            LOG_INFO("Using 24H2/25H2 EPROCESS offsets (PID=0x1D0)");
        }
        else if (osvi.dwBuildNumber >= 22000) {
            uniqueProcessIdOffset = 0x440;
            activeProcessLinksOffset = 0x448;
            directoryTableBaseOffset = 0x28;
            imageFileNameOffset = 0x5a8;
        }
        else if (osvi.dwBuildNumber >= 19041) {
            uniqueProcessIdOffset = 0x440;
            activeProcessLinksOffset = 0x448;
            directoryTableBaseOffset = 0x28;
            imageFileNameOffset = 0x5a8;
        }
        else if (osvi.dwBuildNumber >= 18362) {
            uniqueProcessIdOffset = 0x2e0;
            activeProcessLinksOffset = 0x2e8;
            directoryTableBaseOffset = 0x28;
            imageFileNameOffset = 0x450;
        }
        else {
            LOG_INFO("Using default EPROCESS offsets");
        }

        offsetsResolved = true;
        LOG_INFO("EPROCESS offsets resolved for Build %u", osvi.dwBuildNumber);
        return true;
    }

    offsetsResolved = true;
    return true;
}

uint64_t PatternScan::FindKernelExportByPattern(const std::string& exportName) {

    uint64_t ntoskrnl = KernelMemory::GetNtoskrnlBase();
    if (ntoskrnl == 0) return 0;

    IMAGE_DOS_HEADER dosHeader;
    if (!KernelMemory::Read(ntoskrnl, dosHeader)) return 0;

    IMAGE_NT_HEADERS64 ntHeaders;
    if (!KernelMemory::Read(ntoskrnl + dosHeader.e_lfanew, ntHeaders)) return 0;

    IMAGE_DATA_DIRECTORY exportDir = ntHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exportDir.VirtualAddress == 0) return 0;

    IMAGE_EXPORT_DIRECTORY exportDirectory;
    if (!KernelMemory::Read(ntoskrnl + exportDir.VirtualAddress, exportDirectory)) return 0;

    std::vector<uint32_t> functions(exportDirectory.NumberOfFunctions);
    std::vector<uint32_t> names(exportDirectory.NumberOfNames);
    std::vector<uint16_t> ordinals(exportDirectory.NumberOfNames);

    if (!KernelMemory::Read(ntoskrnl + exportDirectory.AddressOfFunctions,
        functions.data(), functions.size() * sizeof(uint32_t))) return 0;

    if (!KernelMemory::Read(ntoskrnl + exportDirectory.AddressOfNames,
        names.data(), names.size() * sizeof(uint32_t))) return 0;

    if (!KernelMemory::Read(ntoskrnl + exportDirectory.AddressOfNameOrdinals,
        ordinals.data(), ordinals.size() * sizeof(uint16_t))) return 0;

    for (uint32_t i = 0; i < exportDirectory.NumberOfNames; i++) {
        char name[256] = { 0 };
        if (!KernelMemory::Read(ntoskrnl + names[i], name, sizeof(name) - 1)) {
            continue;
        }

        if (_stricmp(name, exportName.c_str()) == 0) {
            uint16_t ordinal = ordinals[i];
            uint32_t functionRVA = functions[ordinal];
            return ntoskrnl + functionRVA;
        }
    }

    return 0;
}

struct LocalImageMatch {
    uint64_t resolved = 0;
    uint64_t hitLocal = 0;
};

static LocalImageMatch ResolveRipInLocalImageEx(
    const wchar_t* moduleFile, uint64_t liveBase,
    const char* const* sections, size_t nSections,
    const uint8_t* pattern, const char* mask, int instrOffset, int instrSize, int dispOffset,
    size_t occurrence = 0, uint64_t minHitRva = 0, uint64_t maxHitRva = UINT64_MAX) {

    LocalImageMatch out{};
    if (!moduleFile || !liveBase || !pattern || !mask) return out;
    HMODULE local = LoadLibraryExW(moduleFile, nullptr, DONT_RESOLVE_DLL_REFERENCES);
    if (!local) return out;

    auto* base = reinterpret_cast<const uint8_t*>(local);
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) { FreeLibrary(local); return out; }
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) { FreeLibrary(local); return out; }
    auto* sec = IMAGE_FIRST_SECTION(nt);
    const size_t patLen = strlen(mask);

    size_t seen = 0;
    for (size_t s = 0; s < nSections && !out.resolved; ++s) {
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            char sname[9]{};
            memcpy(sname, sec[i].Name, 8);
            if (strncmp(sname, sections[s], 8) != 0) continue;
            const uint8_t* sb = base + sec[i].VirtualAddress;
            const size_t ssz = sec[i].Misc.VirtualSize;
            if (ssz <= patLen) break;
            for (size_t off = 0; off + patLen < ssz; ++off) {
                const uint64_t curRva = (uint64_t)sec[i].VirtualAddress + off;
                if (curRva < minHitRva || curRva > maxHitRva) continue;
                bool ok = true;
                for (size_t j = 0; j < patLen; ++j) {
                    if (mask[j] == 'x' && sb[off + j] != pattern[j]) { ok = false; break; }
                }
                if (!ok) continue;
                const int64_t hitOff = (int64_t)curRva;
                if (hitOff + instrOffset < 0 || hitOff + instrOffset + instrSize > (int64_t)nt->OptionalHeader.SizeOfImage)
                    continue;
                if (seen++ < occurrence) continue;
                const uint64_t localInstr = reinterpret_cast<uint64_t>(sb + off + instrOffset);
                out.resolved = PatternScan::ResolveRelativeFromLocal(localInstr, dispOffset, instrSize,
                    reinterpret_cast<uint64_t>(base), liveBase);
                out.hitLocal = curRva;
                break;
            }
            break;
        }
    }

    FreeLibrary(local);
    return out;
}

static uint64_t ResolveRipInLocalImage(const wchar_t* moduleFile, uint64_t liveBase,
    const char* const* sections, size_t nSections,
    const uint8_t* pattern, const char* mask, int instrOffset, int instrSize, int dispOffset) {
    return ResolveRipInLocalImageEx(moduleFile, liveBase, sections, nSections,
        pattern, mask, instrOffset, instrSize, dispOffset).resolved;
}

bool PatternScan::FindPiDDBCache(uint64_t* outTable, uint64_t* outLock) {
    if (outTable) *outTable = 0;
    if (outLock) *outLock = 0;
    const uint64_t ntoskrnl = KernelMemory::GetNtoskrnlBase();
    if (!ntoskrnl) return false;

    const char* sections[] = { "PAGE", ".text", "PAGELK" };

    static const uint8_t tWin11[] = { 0x48,0x8B,0xF9,0x33,0xC0,0x48,0x8D,0x0D,0,0,0,0 };
    static const uint8_t tWin10[] = { 0x66,0x03,0xD2,0x48,0x8D,0x0D,0,0,0,0 };

    LocalImageMatch tMatch = ResolveRipInLocalImageEx(L"ntoskrnl.exe", ntoskrnl, sections, 3,
                                                      tWin11, "xxxxxxxx????", 5, 7, 3);
    if (!tMatch.resolved) {
        tMatch = ResolveRipInLocalImageEx(L"ntoskrnl.exe", ntoskrnl, sections, 3,
                                          tWin10, "xxxxxx????", 3, 7, 3);
    }

    static const uint8_t lWin11[] = {
        0x65,0x48,0x8B,0x04,0x25,0x88,0x01,0x00,0x00,
        0x48,0x8D,0x0D,0,0,0,0,
        0xB2,0x01,0x66,0xFF,0x88,0xE4,0x01,0x00,0x00
    };
    static const uint8_t lWin10[] = {
        0x8B,0xD8,0x85,0xC0,0x0F,0x88,0,0,0,0,
        0x65,0x48,0x8B,0x04,0x25,0x88,0x01,0x00,0x00,
        0x66,0xFF,0x88,0,0,0,0,0xB2,0x01,
        0x48,0x8D,0x0D,0,0,0,0
    };

    /* PiDDBLock acquisition in PpCheckInDriverDatabase sits directly above
     * PiLookupInDDBCache/PiDDBCacheTable; scoping the search window prevents
     * matching unrelated critical-region ERESOURCE patterns elsewhere in PAGE. */
    uint64_t lock = 0;
    if (tMatch.hitLocal) {
        const uint64_t minRva = tMatch.hitLocal > 0x400 ? (tMatch.hitLocal - 0x400) : 0;
        const uint64_t maxRva = tMatch.hitLocal + 0x200;
        lock = ResolveRipInLocalImageEx(L"ntoskrnl.exe", ntoskrnl, sections, 3,
                                        lWin11, "xxxxxxxxxxxx????xxxxxxxxx", 9, 7, 3,
                                        0, minRva, maxRva).resolved;
        if (!lock) {
            lock = ResolveRipInLocalImageEx(L"ntoskrnl.exe", ntoskrnl, sections, 3,
                                            lWin10, "xxxxxx????xxxxxxxxxxxx????xxxxx????", 28, 7, 3,
                                            0, minRva, maxRva).resolved;
        }
    }
    if (outTable) *outTable = tMatch.resolved;
    if (outLock) *outLock = lock;
    return tMatch.resolved != 0 && lock != 0;
}

bool PatternScan::FindKernelHashBucketList(uint64_t* outList, uint64_t* outLock, uint64_t* outSecondaryList) {
    if (outList) *outList = 0;
    if (outLock) *outLock = 0;
    if (outSecondaryList) *outSecondaryList = 0;
    const uint64_t ciBase = KernelMemory::GetKernelModuleBase("CI.dll");
    if (!ciBase) return false;

    const char* sections[] = { "PAGE", ".text" };
    static const uint8_t pWin11[] = {
        0x48,0x8D,0x0D,0,0,0,0,
        0x48,0xFF,0x15,0,0,0,0,
        0x0F,0x1F,0x44,0x00,0x00,
        0x48,0x8B,0x1D,0,0,0,0,
        0xEB,0,0xF7,0x43,0x40
    };
    const char* mWin11 = "xxx????xxx????xxxxxxxx????x?xxx";

    LocalImageMatch mLock = ResolveRipInLocalImageEx(L"ci.dll", ciBase, sections, 2, pWin11, mWin11, 0, 7, 3);
    LocalImageMatch mList = ResolveRipInLocalImageEx(L"ci.dll", ciBase, sections, 2, pWin11, mWin11, 19, 7, 3);

    uint64_t lock = mLock.resolved;
    uint64_t list = mList.resolved;
    uint64_t listInstrRva = mList.hitLocal ? (mList.hitLocal + 19) : 0;

    static const uint8_t pList[] = { 0x48,0x8B,0x1D,0,0,0,0,0xEB,0,0xF7,0x43,0x40 };
    if (!list) {
        mList = ResolveRipInLocalImageEx(L"ci.dll", ciBase, sections, 2, pList, "xxx????x?xxx", 0, 7, 3);
        list = mList.resolved;
        listInstrRva = mList.hitLocal;
    }

    uint64_t secList = 0;
    if (outSecondaryList && list && listInstrRva) {
        const uint64_t minRva = listInstrRva + 1;
        const uint64_t maxRva = listInstrRva + 0x100;
        secList = ResolveRipInLocalImageEx(L"ci.dll", ciBase, sections, 2, pList, "xxx????x?xxx",
                                           0, 7, 3, 0, minRva, maxRva).resolved;
        if (secList == list) secList = 0;
    }

    if (outList) *outList = list;
    if (outLock) *outLock = lock;
    if (outSecondaryList) *outSecondaryList = secList;
    return list != 0;
}

bool PatternScan::FindMmUnloadedDrivers(uint64_t* outArrayPtr, uint64_t* outLastPtr) {
    if (outArrayPtr) *outArrayPtr = 0;
    if (outLastPtr) *outLastPtr = 0;
    const uint64_t ntoskrnl = KernelMemory::GetNtoskrnlBase();
    if (!ntoskrnl) return false;

    const char* textSec[] = { ".text" };
    static const uint8_t pLocate[] = {
        0x4C,0x8B,0x0D,0,0,0,0,
        0x4C,0x8B,0xC1,0x4D,0x85,0xC9,0x74,0,
        0x44,0x8B,0x15,0,0,0,0
    };
    const uint64_t ptrLocate = ResolveRipInLocalImage(L"ntoskrnl.exe", ntoskrnl, textSec, 1,
                                                      pLocate, "xxx????xxxxxxx?xxx????", 0, 7, 3);
    const uint64_t lastLocate = ResolveRipInLocalImage(L"ntoskrnl.exe", ntoskrnl, textSec, 1,
                                                       pLocate, "xxx????xxxxxxx?xxx????", 15, 7, 3);
    if (ptrLocate) {
        if (outArrayPtr) *outArrayPtr = ptrLocate;
        if (outLastPtr) *outLastPtr = lastLocate;
        return true;
    }

    const char* sections[] = { "PAGE", ".text" };
    static const uint8_t p1[] = { 0x4C,0x8B,0x0D,0,0,0,0,0x4D,0x85,0xC9,0x75,0,0xBA,0xD0,0x07,0x00,0x00 };
    LocalImageMatch m1 = ResolveRipInLocalImageEx(L"ntoskrnl.exe", ntoskrnl, sections, 2,
                                                  p1, "xxx????xxxx?xxxxx", 0, 7, 3);
    uint64_t ptr = m1.resolved;
    uint64_t last = 0;
    if (ptr && m1.hitLocal) {
        static const uint8_t pLast[] = { 0x8B,0x05,0,0,0,0,0x83,0xF8,0x32 };
        last = ResolveRipInLocalImageEx(L"ntoskrnl.exe", ntoskrnl, sections, 2,
                                        pLast, "xx????xxx", 0, 6, 2,
                                        0, m1.hitLocal, m1.hitLocal + 0x100).resolved;
    }
    if (!ptr) {
        static const uint8_t p2[] = { 0x4C,0x8B,0x15,0,0,0,0,0x4C,0x8B,0xC0 };
        ptr = ResolveRipInLocalImage(L"ntoskrnl.exe", ntoskrnl, sections, 2,
                                     p2, "xxx????xxx", 0, 7, 3);
    }
    if (outArrayPtr) *outArrayPtr = ptr;
    if (outLastPtr) *outLastPtr = last;
    return ptr != 0;
}
