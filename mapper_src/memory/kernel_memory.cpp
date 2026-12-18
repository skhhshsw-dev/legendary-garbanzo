#include "kernel_memory.h"
#include "../stealth/stealth.h"
#include "../mapper/pattern_scan.h"
#include "../core/superfetch.h"
#include "../core/physical_memory.h"
#include <iostream>
#include <Psapi.h>

#pragma comment(lib, "psapi.lib")

static uint64_t s_RtlCopyMemory = 0;
static uint64_t GetKernelExportObfuscated(Stealth::KernelAPI api);

bool KernelMemory::Read(uint64_t virtualAddr, void* buffer, size_t size) {
    if (!buffer || size == 0 || virtualAddr < 0xFFFF800000000000ULL) {
        return false;
    }

    if (s_RtlCopyMemory == 0) {
        s_RtlCopyMemory = GetKernelExportObfuscated(Stealth::KernelAPI::RtlCopyMemory);
        if (s_RtlCopyMemory == 0) s_RtlCopyMemory = GetKernelExport("RtlCopyMemory");
    }
    static uint64_t s_MmIsAddressValid = 0;
    if (s_MmIsAddressValid == 0) {
        s_MmIsAddressValid = GetKernelExport("MmIsAddressValid");
    }
    if (s_RtlCopyMemory == 0 || s_MmIsAddressValid == 0) {
        return false;
    }

    uint8_t* bufferPtr = (uint8_t*)buffer;
    size_t remaining = size;
    size_t offset = 0;

    while (remaining > 0) {
        uint64_t currentVA = virtualAddr + offset;
        size_t chunkSize = PAGE_SIZE - PAGE_OFFSET(currentVA);
        if (chunkSize > remaining) {
            chunkSize = remaining;
        }

        uint64_t valid = 0;
        if (!CallKernelFunction(&valid, s_MmIsAddressValid, currentVA) || (valid & 0xFFu) == 0) {
            return false;
        }

        if (!CallKernelFunction<void>(nullptr, s_RtlCopyMemory,
                                      (uint64_t)(bufferPtr + offset), currentVA, (uint64_t)chunkSize)) {
            return false;
        }

        offset += chunkSize;
        remaining -= chunkSize;
    }

    return true;
}

bool KernelMemory::Write(uint64_t virtualAddr, const void* buffer, size_t size) {
    if (!buffer || size == 0 || virtualAddr < 0xFFFF800000000000ULL) {
        return false;
    }

    if (s_RtlCopyMemory == 0) {
        s_RtlCopyMemory = GetKernelExportObfuscated(Stealth::KernelAPI::RtlCopyMemory);
        if (s_RtlCopyMemory == 0) s_RtlCopyMemory = GetKernelExport("RtlCopyMemory");
    }
    static uint64_t s_MmIsAddressValid = 0;
    if (s_MmIsAddressValid == 0) {
        s_MmIsAddressValid = GetKernelExport("MmIsAddressValid");
    }
    if (s_RtlCopyMemory == 0 || s_MmIsAddressValid == 0) {
        return false;
    }

    const uint8_t* bufferPtr = (const uint8_t*)buffer;
    size_t remaining = size;
    size_t offset = 0;

    while (remaining > 0) {
        uint64_t currentVA = virtualAddr + offset;
        size_t chunkSize = PAGE_SIZE - PAGE_OFFSET(currentVA);
        if (chunkSize > remaining) {
            chunkSize = remaining;
        }

        uint64_t valid = 0;
        if (!CallKernelFunction(&valid, s_MmIsAddressValid, currentVA) || (valid & 0xFFu) == 0) {
            return false;
        }

        if (!CallKernelFunction<void>(nullptr, s_RtlCopyMemory,
                                      currentVA, (uint64_t)(bufferPtr + offset), (uint64_t)chunkSize)) {
            return false;
        }

        offset += chunkSize;
        remaining -= chunkSize;
    }

    return true;
}

uint64_t KernelMemory::GetNtoskrnlBase() {
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) return 0;

    typedef NTSTATUS(NTAPI* pNtQuerySystemInformation)(
        ULONG SystemInformationClass,
        PVOID SystemInformation,
        ULONG SystemInformationLength,
        PULONG ReturnLength
    );

    auto apiName = Stealth::GetKernelAPIName(Stealth::KernelAPI::NtQuerySystemInformation);
    pNtQuerySystemInformation NtQuerySystemInformation =
        (pNtQuerySystemInformation)GetProcAddress(hNtdll, apiName.c_str());

    if (!NtQuerySystemInformation) return 0;

    const ULONG SystemModuleInformation = 11;

    ULONG bufferSize = 0;
    NtQuerySystemInformation(SystemModuleInformation, nullptr, 0, &bufferSize);

    if (bufferSize == 0) return 0;

    std::vector<uint8_t> buffer(bufferSize);
    NTSTATUS status = NtQuerySystemInformation(SystemModuleInformation, buffer.data(), bufferSize, &bufferSize);

    if (!NT_SUCCESS(status)) return 0;

    struct RTL_PROCESS_MODULE_INFORMATION {
        HANDLE Section;
        PVOID MappedBase;
        PVOID ImageBase;
        ULONG ImageSize;
        ULONG Flags;
        USHORT LoadOrderIndex;
        USHORT InitOrderIndex;
        USHORT LoadCount;
        USHORT OffsetToFileName;
        UCHAR FullPathName[256];
    };

    struct RTL_PROCESS_MODULES {
        ULONG NumberOfModules;
        RTL_PROCESS_MODULE_INFORMATION Modules[1];
    };

    RTL_PROCESS_MODULES* modules = (RTL_PROCESS_MODULES*)buffer.data();

    if (modules->NumberOfModules > 0) {
        return (uint64_t)modules->Modules[0].ImageBase;
    }

    return 0;
}

uint64_t KernelMemory::GetKernelModuleBase(const char* moduleName) {
    if (!moduleName || !*moduleName) return 0;
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) return 0;

    typedef NTSTATUS(NTAPI* pNtQuerySystemInformation)(
        ULONG SystemInformationClass,
        PVOID SystemInformation,
        ULONG SystemInformationLength,
        PULONG ReturnLength
    );

    auto apiName = Stealth::GetKernelAPIName(Stealth::KernelAPI::NtQuerySystemInformation);
    auto fn = (pNtQuerySystemInformation)GetProcAddress(hNtdll, apiName.c_str());
    if (!fn) return 0;

    ULONG bufferSize = 0;
    fn(11 /*SystemModuleInformation*/, nullptr, 0, &bufferSize);
    if (bufferSize == 0) return 0;

    std::vector<uint8_t> buffer(bufferSize);
    if (!NT_SUCCESS(fn(11, buffer.data(), bufferSize, &bufferSize))) return 0;

    struct RTL_PROCESS_MODULE_INFORMATION {
        HANDLE Section;
        PVOID MappedBase;
        PVOID ImageBase;
        ULONG ImageSize;
        ULONG Flags;
        USHORT LoadOrderIndex;
        USHORT InitOrderIndex;
        USHORT LoadCount;
        USHORT OffsetToFileName;
        UCHAR FullPathName[256];
    };
    struct RTL_PROCESS_MODULES {
        ULONG NumberOfModules;
        RTL_PROCESS_MODULE_INFORMATION Modules[1];
    };

    auto* modules = (RTL_PROCESS_MODULES*)buffer.data();
    for (ULONG i = 0; i < modules->NumberOfModules; ++i) {
        const char* path = (const char*)modules->Modules[i].FullPathName;
        const char* file = path + modules->Modules[i].OffsetToFileName;
        if (_stricmp(file, moduleName) == 0 || _stricmp(path, moduleName) == 0) {
            return (uint64_t)modules->Modules[i].ImageBase;
        }
    }
    return 0;
}

uint64_t KernelMemory::s_ntoskrnlBase = 0;
uint64_t KernelMemory::s_NtAddAtomKernel = 0;
uint64_t KernelMemory::s_ExAllocatePoolWithTag = 0;
uint64_t KernelMemory::s_ExFreePool = 0;

uint64_t KernelMemory::GetKernelExport(const char* exportName) {
    uint64_t ntoskrnl = GetNtoskrnlBase();
    if (ntoskrnl == 0 || !exportName) return 0;

    // Prefer on-disk ntoskrnl — does not need Superfetch VA translation.
    HMODULE local = LoadLibraryExW(L"ntoskrnl.exe", nullptr, DONT_RESOLVE_DLL_REFERENCES);
    if (local) {
        auto* p = reinterpret_cast<uint8_t*>(GetProcAddress(local, exportName));
        if (p) {
            const uint64_t rva = (uint64_t)(p - reinterpret_cast<uint8_t*>(local));
            FreeLibrary(local);
            return ntoskrnl + rva;
        }
        FreeLibrary(local);
    }

    IMAGE_DOS_HEADER dosHeader;
    if (!Read(ntoskrnl, dosHeader)) return 0;
    if (dosHeader.e_magic != IMAGE_DOS_SIGNATURE) return 0;

    IMAGE_NT_HEADERS64 ntHeaders;
    if (!Read(ntoskrnl + dosHeader.e_lfanew, ntHeaders)) return 0;
    if (ntHeaders.Signature != IMAGE_NT_SIGNATURE) return 0;

    auto& exportDir = ntHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exportDir.VirtualAddress == 0 || exportDir.Size == 0) return 0;

    IMAGE_EXPORT_DIRECTORY exportDirectory;
    if (!Read(ntoskrnl + exportDir.VirtualAddress, exportDirectory)) return 0;

    std::vector<uint32_t> nameRVAs(exportDirectory.NumberOfNames);
    std::vector<uint16_t> ordinals(exportDirectory.NumberOfNames);
    std::vector<uint32_t> functions(exportDirectory.NumberOfFunctions);

    if (!Read(ntoskrnl + exportDirectory.AddressOfNames, nameRVAs.data(), nameRVAs.size() * sizeof(uint32_t)))
        return 0;
    if (!Read(ntoskrnl + exportDirectory.AddressOfNameOrdinals, ordinals.data(), ordinals.size() * sizeof(uint16_t)))
        return 0;
    if (!Read(ntoskrnl + exportDirectory.AddressOfFunctions, functions.data(), functions.size() * sizeof(uint32_t)))
        return 0;

    for (uint32_t i = 0; i < exportDirectory.NumberOfNames; i++) {
        char name[256] = {0};
        if (!Read(ntoskrnl + nameRVAs[i], name, sizeof(name) - 1))
            continue;

        if (strcmp(name, exportName) == 0) {
            uint16_t ordinal = ordinals[i];
            if (ordinal < exportDirectory.NumberOfFunctions) {
                return ntoskrnl + functions[ordinal];
            }
        }
    }

    return 0;
}

static uint64_t GetKernelExportObfuscated(Stealth::KernelAPI api) {
    auto name = Stealth::GetKernelAPIName(api);
    return KernelMemory::GetKernelExport(name.c_str());
}

// Resolve kernel VA -> PA strictly via Superfetch's VA->PA map.
// Never scan arbitrary kernel PFNs or page tables through LnvMSRIO: MmMapIoSpace
// returns NULL on conflicting/large/system PFNs and rep movsb BSODs (+0x1EA1).
static uint64_t ResolveKernelVaPhysical(uint64_t kernelVa) {
    uint64_t pa = Superfetch::TranslateVA(kernelVa);
    if (pa && Superfetch::IsValidPhysicalAddress(pa)) return pa;
    LOG_ERROR("CallKernel: kernel VA 0x%llX not in Superfetch translations", kernelVa);
    return 0;
}

static bool ReadKernelBytes(uint64_t va, void* buf, size_t n) {
    const uint64_t pa = ResolveKernelVaPhysical(va);
    if (!pa) return false;
    return PhysicalMemory::Read(pa, buf, n);
}

static bool WriteKernelBytes(uint64_t va, const void* buf, size_t n) {
    const uint64_t pa = ResolveKernelVaPhysical(va);
    if (!pa) return false;
    return PhysicalMemory::Write(pa, buf, n);
}

bool KernelMemory::CallKernelFunctionInternal(uint64_t kernelFunctionAddr, uint64_t* result,
                                               uint64_t arg1, uint64_t arg2,
                                               uint64_t arg3, uint64_t arg4) {
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) { LOG_ERROR("CallKernel: No ntdll"); return false; }

    auto ntAddAtomName = Stealth::GetKernelAPIName(Stealth::KernelAPI::NtAddAtom);
    auto SyscallUser = (NTSTATUS(NTAPI*)(ULONG, PVOID, ULONG, PULONG))GetProcAddress(hNtdll, ntAddAtomName.c_str());
    if (!SyscallUser) { LOG_ERROR("CallKernel: No NtAddAtom in ntdll"); return false; }

    if (s_NtAddAtomKernel == 0) {
        s_NtAddAtomKernel = GetKernelExportObfuscated(Stealth::KernelAPI::NtAddAtom);
        if (s_NtAddAtomKernel == 0) {
            LOG_ERROR("CallKernel: GetKernelExport('NtAddAtom') returned 0!");
            return false;
        }
    }

    constexpr uint8_t shellcodeLen = 12;
    uint8_t jmpShellcode[12] = {
        0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xE0
    };

    *(uint32_t*)&jmpShellcode[2] = (uint32_t)(kernelFunctionAddr & 0xFFFFFFFF);
    *(uint32_t*)&jmpShellcode[6] = (uint32_t)(kernelFunctionAddr >> 32);

    uint8_t originalBytes[32] = {};
    // 1) Live kernel read  2) on-disk ntos prologue  3) phys signature
    bool gotOriginal = ReadKernelBytes(s_NtAddAtomKernel, originalBytes, shellcodeLen);
    if (!gotOriginal) {
        HMODULE local = LoadLibraryExW(L"ntoskrnl.exe", nullptr, DONT_RESOLVE_DLL_REFERENCES);
        if (local) {
            const uint64_t ntos = GetNtoskrnlBase();
            const uint64_t rva = s_NtAddAtomKernel - ntos;
            auto* p = reinterpret_cast<uint8_t*>(local) + rva;
            memcpy(originalBytes, p, shellcodeLen);
            gotOriginal = true;
            FreeLibrary(local);
            LOG_INFO("CallKernel: using on-disk NtAddAtom prologue as original bytes");
        }
    }
    if (!gotOriginal) {
        LOG_ERROR("CallKernel: Read original bytes failed!");
        return false;
    }

    if ((originalBytes[0] == 0x48 && originalBytes[1] == 0xB8) ||
        (originalBytes[0] == 0x90 && originalBytes[1] == 0x68) ||
        (originalBytes[0] == 0x68))
    {
        LOG_ERROR("CallKernel: Hook detected! 0x%02X 0x%02X", originalBytes[0], originalBytes[1]);
        return false;
    }

    if (!WriteKernelBytes(s_NtAddAtomKernel, jmpShellcode, shellcodeLen)) {
        LOG_ERROR("CallKernel: KernelMemory::Write failed for shellcode");
        return false;
    }

    typedef uint64_t (NTAPI* KernelFunctionType)(uint64_t, uint64_t, uint64_t, uint64_t);
    auto kernelFunc = reinterpret_cast<KernelFunctionType>(SyscallUser);

    // Pass args through as-is. Do NOT force a sentinel into arg4 — that
    // corrupts real 3/4-arg kernel calls (and DriverEntry's stack frame).
    *result = kernelFunc(arg1, arg2, arg3, arg4);

    if (!WriteKernelBytes(s_NtAddAtomKernel, originalBytes, shellcodeLen)) {
        LOG_ERROR("CallKernel: Failed initial restore of original bytes!");
        Sleep(10);
        if (!WriteKernelBytes(s_NtAddAtomKernel, originalBytes, shellcodeLen)) {
            LOG_ERROR("CallKernel: Critical! Failed loop restore of original bytes!");
        }
    }

    SecureZeroMemory(jmpShellcode, sizeof(jmpShellcode));

    return true;
}

// Walk kernel page tables for `va` and return the physical address of the
// leaf PTE/PDE that maps it. `leafIsLarge` is set for 2MB/1GB pages.
static bool GetLeafPtePhys(uint64_t cr3, uint64_t va, uint64_t& outPtePhys, bool& leafIsLarge) {
    outPtePhys = 0;
    leafIsLarge = false;

    uint64_t pml4_pa = cr3 & PA_MASK;
    if (pml4_pa == 0 || !Superfetch::IsValidPhysicalAddress(pml4_pa)) return false;

    uint64_t pml4e = 0;
    uint64_t pml4e_pa = pml4_pa + ((va >> 39) & 0x1FF) * 8;
    if (!PhysicalMemory::SafeRead(pml4e_pa, &pml4e, 8) || !(pml4e & PTE_PRESENT)) return false;

    uint64_t pdpt_pa = pml4e & PA_MASK;
    uint64_t pdpte = 0;
    uint64_t pdpte_pa = pdpt_pa + ((va >> 30) & 0x1FF) * 8;
    if (!PhysicalMemory::SafeRead(pdpte_pa, &pdpte, 8) || !(pdpte & PTE_PRESENT)) return false;
    if (pdpte & PTE_LARGE) {
        outPtePhys = pdpte_pa;
        leafIsLarge = true;
        return true;
    }

    uint64_t pd_pa = pdpte & PA_MASK;
    uint64_t pde = 0;
    uint64_t pde_pa = pd_pa + ((va >> 21) & 0x1FF) * 8;
    if (!PhysicalMemory::SafeRead(pde_pa, &pde, 8) || !(pde & PTE_PRESENT)) return false;
    if (pde & PTE_LARGE) {
        outPtePhys = pde_pa;
        leafIsLarge = true;
        return true;
    }

    uint64_t pt_pa = pde & PA_MASK;
    outPtePhys = pt_pa + ((va >> 12) & 0x1FF) * 8;
    leafIsLarge = false;
    return Superfetch::IsValidPhysicalAddress(outPtePhys);
}

bool KernelMemory::MakeExecutable(uint64_t va, size_t size) {
    if (!va || size == 0) return false;

    // Phys PTE clears via LnvMSRIO BSODs on this machine (MmMapIoSpace NULL →
    // rep movs). Only use MmSetPageProtection — works for independent pages.
    if (SetGuardedProtection(va, size, 0x40 /*PAGE_EXECUTE_READWRITE*/)) {
        FlushCache();
        return true;
    }
    LOG_ERROR("MakeExecutable: MmSetPageProtection failed for 0x%llX (phys PTE path disabled)", va);
    return false;
}

// Independent-page allocations: address → size (for MmFreeIndependentPages).
static std::unordered_map<uint64_t, uint64_t> s_independentAllocs;
static uint64_t s_MmAllocateIndependentPages = 0;
static uint64_t s_MmFreeIndependentPages = 0;
static uint64_t s_MmSetPageProtection = 0;
static bool s_guardedUsesPool = false;

uint64_t KernelMemory::AllocatePool(uint64_t size) {
    if (size == 0) return 0;

    size_t execSize = (size + 0xFFFULL) & ~0xFFFULL;
    if (execSize == 0) execSize = 0x1000;

    // 1) MmAllocateIndependentPages + MmSetPageProtection — no LnvMSRIO.
    if (s_MmAllocateIndependentPages == 0 && !s_guardedUsesPool) {
        s_MmAllocateIndependentPages = PatternScan::FindMmAllocateIndependentPages();
        if (s_MmAllocateIndependentPages == 0) {
            s_guardedUsesPool = true;
            LOG_ERROR("AllocatePool: MmAllocateIndependentPages not found");
        }
    }

    if (s_MmAllocateIndependentPages) {
        uint64_t addr = 0;
        if (CallKernelFunction(&addr, s_MmAllocateIndependentPages,
                               (uint64_t)execSize, (uint64_t)(ULONG)-1) &&
            addr != 0)
        {
            if (SetGuardedProtection(addr, execSize, 0x40 /*PAGE_EXECUTE_READWRITE*/)) {
                s_independentAllocs[addr] = execSize;
                LOG_INFO("AllocatePool: independent RX 0x%llX (0x%zX)", addr, execSize);
                return addr;
            }
            LOG_ERROR("AllocatePool: MmSetPageProtection failed on independent pages 0x%llX", addr);
            FreeGuardedRegion(addr, execSize);
        }
    }

    // 2) ExAllocatePool2 (exported on 2004+) — resolve via local ntos export.
    {
        static uint64_t s_ExAllocatePool2 = 0;
        if (s_ExAllocatePool2 == 0)
            s_ExAllocatePool2 = GetKernelExport("ExAllocatePool2");
        if (s_ExAllocatePool2) {
            uint32_t tag = Stealth::GetRandomPoolTag();
            // POOL_FLAG_NON_PAGED_EXECUTE = 0x80
            constexpr uint64_t POOL_FLAG_NON_PAGED_EXECUTE = 0x80ull;
            uint64_t allocatedPool = 0;
            if (CallKernelFunction(&allocatedPool, s_ExAllocatePool2,
                                   POOL_FLAG_NON_PAGED_EXECUTE, execSize, (uint64_t)tag) &&
                allocatedPool != 0)
            {
                if (SetGuardedProtection(allocatedPool, execSize, 0x40)) {
                    LOG_INFO("AllocatePool: ExAllocatePool2 RX at 0x%llX", allocatedPool);
                    return allocatedPool;
                }
                LOG_ERROR("AllocatePool: ExAllocatePool2 0x%llX protect failed", allocatedPool);
                if (s_ExFreePool == 0)
                    s_ExFreePool = GetKernelExportObfuscated(Stealth::KernelAPI::ExFreePool);
                if (s_ExFreePool)
                    CallKernelFunction<void>(nullptr, s_ExFreePool, allocatedPool);
            }
        }
    }

    // 3) Legacy ExAllocatePoolWithTag fallback.
    if (s_ExAllocatePoolWithTag == 0) {
        s_ExAllocatePoolWithTag = GetKernelExportObfuscated(Stealth::KernelAPI::ExAllocatePoolWithTag);
        if (s_ExAllocatePoolWithTag == 0)
            s_ExAllocatePoolWithTag = GetKernelExport("ExAllocatePoolWithTag");
        if (s_ExAllocatePoolWithTag == 0) return 0;
    }

    uint32_t tag = Stealth::GetRandomPoolTag();
    constexpr uint64_t NonPagedPoolExecute = 0x200;
    uint64_t allocatedPool = 0;
    if (!CallKernelFunction(&allocatedPool, s_ExAllocatePoolWithTag,
                            NonPagedPoolExecute, execSize, (uint64_t)tag) ||
        allocatedPool == 0)
    {
        return 0;
    }

    if (SetGuardedProtection(allocatedPool, execSize, 0x40)) {
        LOG_INFO("AllocatePool: pool + MmSetPageProtection OK at 0x%llX", allocatedPool);
        return allocatedPool;
    }

    LOG_ERROR("AllocatePool: pool 0x%llX not executable (phys NX clear disabled) — freeing",
              allocatedPool);
    if (s_ExFreePool == 0) {
        s_ExFreePool = GetKernelExportObfuscated(Stealth::KernelAPI::ExFreePool);
    }
    if (s_ExFreePool) {
        CallKernelFunction<void>(nullptr, s_ExFreePool, allocatedPool);
    }
    return 0;
}

bool KernelMemory::FreePool(uint64_t address) {
    if (address == 0) return false;

    FlushCache();

    auto it = s_independentAllocs.find(address);
    if (it != s_independentAllocs.end()) {
        uint64_t sz = it->second;
        s_independentAllocs.erase(it);
        return FreeGuardedRegion(address, sz);
    }

    if (s_ExFreePool == 0) {
        s_ExFreePool = GetKernelExportObfuscated(Stealth::KernelAPI::ExFreePool);
        if (s_ExFreePool == 0) return false;
    }

    return CallKernelFunction<void>(nullptr, s_ExFreePool, address);
}

static uint64_t s_MmGetPhysicalAddress = 0;

uint64_t KernelMemory::GetPhysicalAddress(uint64_t virtualAddr) {
    // Prefer page-table walk (no callgate). Requires system CR3.
    if (s_systemCR3 != 0) {
        uint64_t walked = TranslateVACached(virtualAddr);
        if (walked != 0 && Superfetch::IsValidPhysicalAddress(walked)) {
            return walked;
        }
    }

    if (s_MmGetPhysicalAddress == 0) {
        s_MmGetPhysicalAddress = GetKernelExportObfuscated(Stealth::KernelAPI::MmGetPhysicalAddress);
        if (s_MmGetPhysicalAddress == 0) return 0;
    }

    uint64_t physAddr = 0;
    if (!CallKernelFunction(&physAddr, s_MmGetPhysicalAddress, virtualAddr)) {
        return 0;
    }

    // Callgate can return NTSTATUS-looking garbage if the hook misfires —
    // never hand that to LnvMSRIO (NULL map → BSOD).
    if (!Superfetch::IsValidPhysicalAddress(physAddr)) {
        return 0;
    }

    return physAddr;
}

bool KernelMemory::WriteToPool(uint64_t poolAddr, const void* buffer, size_t size) {
    if (!buffer || size == 0 || poolAddr == 0) return false;

    Stealth::Throttle();

    // RtlCopyMemory via callgate — avoids LnvMSRIO (MmGetPhysicalAddress PAs BSOD).
    if (s_RtlCopyMemory == 0) {
        s_RtlCopyMemory = GetKernelExportObfuscated(Stealth::KernelAPI::RtlCopyMemory);
        if (s_RtlCopyMemory == 0) {
            LOG_ERROR("WriteToPool: RtlCopyMemory not found");
            return false;
        }
    }

    const uint8_t* src = (const uint8_t*)buffer;
    size_t written = 0;
    while (written < size) {
        size_t toWrite = min(size - written, (size_t)0x1000);
        if (!CallKernelFunction<void>(nullptr, s_RtlCopyMemory,
                                      poolAddr + written,
                                      (uint64_t)(src + written),
                                      (uint64_t)toWrite))
        {
            return false;
        }
        written += toWrite;
    }
    return true;
}

bool KernelMemory::ReadFromPool(uint64_t poolAddr, void* buffer, size_t size) {
    if (!buffer || size == 0 || poolAddr == 0) return false;

    Stealth::Throttle();

    if (s_RtlCopyMemory == 0) {
        s_RtlCopyMemory = GetKernelExportObfuscated(Stealth::KernelAPI::RtlCopyMemory);
        if (s_RtlCopyMemory == 0) return false;
    }

    uint8_t* dest = (uint8_t*)buffer;
    size_t bytesRead = 0;
    while (bytesRead < size) {
        size_t toRead = min(size - bytesRead, (size_t)0x1000);
        if (!CallKernelFunction<void>(nullptr, s_RtlCopyMemory,
                                      (uint64_t)(dest + bytesRead),
                                      poolAddr + bytesRead,
                                      (uint64_t)toRead))
        {
            return false;
        }
        bytesRead += toRead;
    }
    return true;
}

#define PML4_SHIFT    39
#define PDPT_SHIFT    30
#define PD_SHIFT      21
#define PT_SHIFT      12
#define TABLE_MASK    0x1FF

uint64_t KernelMemory::s_systemCR3 = 0;
std::unordered_map<uint64_t, uint64_t> KernelMemory::s_pageCache;
std::mutex KernelMemory::s_cacheMutex;
uint64_t KernelMemory::s_cacheHits = 0;
uint64_t KernelMemory::s_cacheMisses = 0;

static uint64_t s_readCr3Gadget = 0;

uint64_t KernelMemory::GetSystemCR3() {
    if (s_systemCR3 != 0) return s_systemCR3;

    // mov rax, cr3; ret — no LnvMSRIO (MmGetPhysicalAddress+phys BSODs on this box).
    if (s_readCr3Gadget == 0) {
        s_readCr3Gadget = PatternScan::FindReadCr3Gadget();
    }
    if (s_readCr3Gadget) {
        uint64_t cr3 = 0;
        if (CallKernelFunction(&cr3, s_readCr3Gadget) &&
            Superfetch::IsValidPhysicalAddress(cr3 & PA_MASK))
        {
            s_systemCR3 = cr3;
            LOG_INFO("GetSystemCR3: gadget CR3=0x%llX", cr3);
            return s_systemCR3;
        }
        LOG_ERROR("GetSystemCR3: CR3 gadget returned unusable value 0x%llX", cr3);
    }

    // Callgate fallback: RtlCopyMemory into usermode (no Superfetch translate).
    if (s_RtlCopyMemory == 0) {
        s_RtlCopyMemory = GetKernelExportObfuscated(Stealth::KernelAPI::RtlCopyMemory);
        if (s_RtlCopyMemory == 0)
            s_RtlCopyMemory = GetKernelExport("RtlCopyMemory");
    }
    auto apiName = Stealth::GetKernelAPIName(Stealth::KernelAPI::PsInitialSystemProcess);
    uint64_t pspVa = GetKernelExport(apiName.c_str());
    if (!pspVa) pspVa = GetKernelExport("PsInitialSystemProcess");

    if (s_RtlCopyMemory && pspVa) {
        uint64_t systemEprocess = 0;
        if (CallKernelFunction<void>(nullptr, s_RtlCopyMemory,
                                     (uint64_t)&systemEprocess, pspVa, 8ull) &&
            systemEprocess)
        {
            uint64_t cr3 = 0;
            if (CallKernelFunction<void>(nullptr, s_RtlCopyMemory,
                                         (uint64_t)&cr3, systemEprocess + 0x28, 8ull) &&
                Superfetch::IsValidPhysicalAddress(cr3 & PA_MASK))
            {
                s_systemCR3 = cr3;
                LOG_INFO("GetSystemCR3: System DTB=0x%llX (callgate)", cr3);
                return s_systemCR3;
            }
            LOG_ERROR("GetSystemCR3: callgate could not read System DTB");
        } else {
            LOG_ERROR("GetSystemCR3: callgate could not read PsInitialSystemProcess");
        }
    }

    // Legacy Superfetch translate (often empty for kernel pages on Win11).
    uint64_t ntoskrnl = GetNtoskrnlBase();
    if (ntoskrnl == 0 || !pspVa) return 0;

    uint64_t systemEprocess = 0;
    if (!Read(pspVa, systemEprocess) || !systemEprocess) {
        LOG_ERROR("GetSystemCR3: Superfetch cannot read PsInitialSystemProcess");
        return 0;
    }

    uint64_t cr3 = 0;
    if (!Read(systemEprocess + 0x28, cr3) ||
        !Superfetch::IsValidPhysicalAddress(cr3 & PA_MASK))
    {
        LOG_ERROR("GetSystemCR3: Superfetch cannot read System DTB");
        return 0;
    }

    s_systemCR3 = cr3;
    LOG_INFO("GetSystemCR3: System DTB=0x%llX (Superfetch)", cr3);
    return s_systemCR3;
}

uint64_t KernelMemory::GetProcessCR3(uint32_t pid) {
    uint64_t ntoskrnl = GetNtoskrnlBase();
    if (ntoskrnl == 0) return 0;

    HMODULE hNtoskrnl = LoadLibraryExW(L"ntoskrnl.exe", NULL, DONT_RESOLVE_DLL_REFERENCES);
    if (!hNtoskrnl) return 0;

    auto apiName = Stealth::GetKernelAPIName(Stealth::KernelAPI::PsInitialSystemProcess);
    uint64_t offset = (uint64_t)GetProcAddress(hNtoskrnl, apiName.c_str());
    FreeLibrary(hNtoskrnl);
    if (offset == 0) return 0;

    offset = offset - (uint64_t)hNtoskrnl + ntoskrnl;

    uint64_t systemEprocess = 0;
    if (!Read(offset, systemEprocess)) return 0;

    PatternScan::ResolveEPROCESSOffsets();
    const uint64_t LINKS_OFFSET = PatternScan::GetActiveProcessLinksOffset();
    const uint64_t PID_OFFSET = PatternScan::GetUniqueProcessIdOffset();
    const uint64_t DTB_OFFSET = PatternScan::GetDirectoryTableBaseOffset();

    uint64_t currentProcess = systemEprocess;
    int count = 0;

    do {
        uint64_t currentPid = 0;
        if (Read(currentProcess + PID_OFFSET, currentPid) && currentPid == pid) {
            uint64_t cr3 = 0;
            Read(currentProcess + DTB_OFFSET, cr3);
            cr3 &= ~0x2ULL;
            return cr3;
        }

        uint64_t nextLink = 0;
        if (!Read(currentProcess + LINKS_OFFSET, nextLink)) break;
        currentProcess = nextLink - LINKS_OFFSET;
        count++;

    } while (currentProcess != systemEprocess && currentProcess != 0 && count < 500);

    return 0;
}

uint64_t KernelMemory::WalkPageTables(uint64_t cr3, uint64_t virtualAddr) {
    uint64_t pml4_pa = cr3 & PA_MASK;
    if (pml4_pa == 0 || !Superfetch::IsValidPhysicalAddress(pml4_pa)) return 0;

    uint64_t pml4_idx = (virtualAddr >> PML4_SHIFT) & TABLE_MASK;
    uint64_t pml4e_pa = pml4_pa + pml4_idx * 8;

    uint64_t pml4e = 0;
    if (!PhysicalMemory::SafeRead(pml4e_pa, &pml4e, 8)) return 0;
    if (!(pml4e & PTE_PRESENT)) return 0;

    uint64_t pdpt_pa = pml4e & PA_MASK;
    if (!Superfetch::IsValidPhysicalAddress(pdpt_pa)) return 0;
    uint64_t pdpt_idx = (virtualAddr >> PDPT_SHIFT) & TABLE_MASK;
    uint64_t pdpte_pa = pdpt_pa + pdpt_idx * 8;

    uint64_t pdpte = 0;
    if (!PhysicalMemory::SafeRead(pdpte_pa, &pdpte, 8)) return 0;
    if (!(pdpte & PTE_PRESENT)) return 0;

    if (pdpte & PTE_LARGE) {
        uint64_t result = (pdpte & 0x000FFFFFC0000000ULL) + (virtualAddr & 0x3FFFFFFF);
        if (!Superfetch::IsValidPhysicalAddress(result)) return 0;
        return result;
    }

    uint64_t pd_pa = pdpte & PA_MASK;
    if (!Superfetch::IsValidPhysicalAddress(pd_pa)) return 0;
    uint64_t pd_idx = (virtualAddr >> PD_SHIFT) & TABLE_MASK;
    uint64_t pde_pa = pd_pa + pd_idx * 8;

    uint64_t pde = 0;
    if (!PhysicalMemory::SafeRead(pde_pa, &pde, 8)) return 0;
    if (!(pde & PTE_PRESENT)) return 0;

    if (pde & PTE_LARGE) {
        uint64_t result = (pde & 0x000FFFFFFFE00000ULL) + (virtualAddr & 0x1FFFFF);
        if (!Superfetch::IsValidPhysicalAddress(result)) return 0;
        return result;
    }

    uint64_t pt_pa = pde & PA_MASK;
    if (!Superfetch::IsValidPhysicalAddress(pt_pa)) return 0;
    uint64_t pt_idx = (virtualAddr >> PT_SHIFT) & TABLE_MASK;
    uint64_t pte_pa = pt_pa + pt_idx * 8;

    uint64_t pte = 0;
    if (!PhysicalMemory::SafeRead(pte_pa, &pte, 8)) return 0;
    if (!(pte & PTE_PRESENT)) return 0;

    uint64_t result = (pte & PA_MASK) + (virtualAddr & 0xFFF);
    if (!Superfetch::IsValidPhysicalAddress(result)) return 0;

    return result;
}

uint64_t KernelMemory::TranslateVACached(uint64_t virtualAddr) {
    uint64_t pageVA = virtualAddr & ~0xFFFULL;
    uint64_t pageOffset = virtualAddr & 0xFFF;

    {
        std::lock_guard<std::mutex> lock(s_cacheMutex);
        auto it = s_pageCache.find(pageVA);
        if (it != s_pageCache.end()) {
            s_cacheHits++;
            return it->second + pageOffset;
        }
    }

    uint64_t cr3 = GetSystemCR3();
    if (cr3 == 0) return 0;

    uint64_t pa = WalkPageTables(cr3, pageVA);
    if (pa == 0) return 0;

    uint64_t pagePA = pa & ~0xFFFULL;

    {
        std::lock_guard<std::mutex> lock(s_cacheMutex);
        s_pageCache[pageVA] = pagePA;
        s_cacheMisses++;
    }

    return pagePA + pageOffset;
}

void KernelMemory::FlushCache() {
    std::lock_guard<std::mutex> lock(s_cacheMutex);
    s_pageCache.clear();
    s_cacheHits = 0;
    s_cacheMisses = 0;
}

void KernelMemory::GetCacheStats(uint64_t& hits, uint64_t& misses) {
    std::lock_guard<std::mutex> lock(s_cacheMutex);
    hits = s_cacheHits;
    misses = s_cacheMisses;
}

uint64_t KernelMemory::AllocateGuardedRegion(uint64_t size) {
    if (size == 0) return 0;

    if (s_MmAllocateIndependentPages == 0 && !s_guardedUsesPool) {
        s_MmAllocateIndependentPages = PatternScan::FindMmAllocateIndependentPages();

        if (s_MmAllocateIndependentPages == 0) {
            s_guardedUsesPool = true;
        }
    }

    if (s_guardedUsesPool) {
        uint32_t stealthTag = Stealth::GetRandomPoolTag();

        if (s_ExAllocatePoolWithTag == 0) {
            s_ExAllocatePoolWithTag = GetKernelExportObfuscated(Stealth::KernelAPI::ExAllocatePoolWithTag);
            if (s_ExAllocatePoolWithTag == 0) return 0;
        }

        uint64_t allocated = 0;
        constexpr uint64_t NonPagedPoolExecute = 0x200;
        if (!CallKernelFunction(&allocated, s_ExAllocatePoolWithTag, NonPagedPoolExecute, size, (uint64_t)stealthTag))
            return 0;

        return allocated;
    }

    const size_t execSize = (size + 0xFFFull) & ~0xFFFull;
    uint64_t allocated = 0;
    if (!CallKernelFunction(&allocated, s_MmAllocateIndependentPages,
                            (uint64_t)execSize, (uint64_t)(ULONG)-1) || !allocated)
    {
        return 0;
    }

    if (!SetGuardedProtection(allocated, execSize, 0x04 /*PAGE_READWRITE*/)) {
        LOG_ERROR("AllocateGuardedRegion: MmSetPageProtection(RW) failed for 0x%llX", allocated);
        if (s_MmFreeIndependentPages == 0)
            s_MmFreeIndependentPages = PatternScan::FindMmFreeIndependentPages();
        if (s_MmFreeIndependentPages) {
            uint64_t r = 0;
            CallKernelFunction(&r, s_MmFreeIndependentPages, allocated, (uint64_t)execSize);
        }
        return 0;
    }

    s_independentAllocs[allocated] = execSize;
    return allocated;
}

bool KernelMemory::FreeGuardedRegion(uint64_t address, uint64_t size) {
    if (address == 0) return false;

    const size_t execSize = ((size ? size : 0x1000ULL) + 0xFFFull) & ~0xFFFull;
    auto it = s_independentAllocs.find(address);
    const bool isIndep = (it != s_independentAllocs.end()) || !s_guardedUsesPool;
    const uint64_t freeSize = (it != s_independentAllocs.end()) ? it->second : execSize;
    if (it != s_independentAllocs.end()) s_independentAllocs.erase(it);

    if (SetGuardedProtection(address, freeSize, 0x04 /*PAGE_READWRITE*/)) {
        Stealth::WipeShellcode(address, (size_t)freeSize);
    }

    if (!isIndep) {
        return FreePool(address);
    }

    if (s_MmFreeIndependentPages == 0) {
        s_MmFreeIndependentPages = PatternScan::FindMmFreeIndependentPages();
        if (s_MmFreeIndependentPages == 0) {
            LOG_ERROR("FreeGuardedRegion: MmFreeIndependentPages unavailable for 0x%llX (refusing ExFreePool)", address);
            return false;
        }
    }

    uint64_t result = 0;
    return CallKernelFunction(&result, s_MmFreeIndependentPages, address, freeSize);
}

bool KernelMemory::SetGuardedProtection(uint64_t address, uint64_t size, uint32_t protection) {
    if (address == 0 || size == 0) return false;

    if (s_MmSetPageProtection == 0) {
        s_MmSetPageProtection = PatternScan::FindMmSetPageProtection();
        if (s_MmSetPageProtection == 0) return false;
    }

    uint64_t result = 0;
    if (!CallKernelFunction(&result, s_MmSetPageProtection, address, size, (uint64_t)protection)) {
        return false;
    }

    return result != 0;
}
