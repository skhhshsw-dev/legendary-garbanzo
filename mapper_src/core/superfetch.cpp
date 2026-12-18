#include "superfetch.h"
#include "../stealth/stealth.h"
#include <vector>

bool Superfetch::initialized = false;
std::vector<Superfetch::MemoryRange> Superfetch::memoryRanges;
std::unordered_map<uint64_t, uint64_t> Superfetch::translations;
size_t Superfetch::kernelTranslationCount = 0;
pNtQuerySystemInformation Superfetch::NtQuerySystemInformation = nullptr;
pRtlAdjustPrivilege Superfetch::RtlAdjustPrivilege = nullptr;

bool Superfetch::LoadNtFunctions() {
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) {
        hNtdll = LoadLibraryW(L"ntdll.dll");
        if (!hNtdll) return false;
    }

    auto nqsiName = Stealth::GetKernelAPIName(Stealth::KernelAPI::NtQuerySystemInformation);
    auto rapName = Stealth::GetKernelAPIName(Stealth::KernelAPI::RtlAdjustPrivilege);

    NtQuerySystemInformation = (pNtQuerySystemInformation)GetProcAddress(hNtdll, nqsiName.c_str());
    RtlAdjustPrivilege = (pRtlAdjustPrivilege)GetProcAddress(hNtdll, rapName.c_str());

    if (!NtQuerySystemInformation || !RtlAdjustPrivilege) return false;

    return true;
}

bool Superfetch::AcquirePrivileges() {
    if (!RtlAdjustPrivilege) return false;

    ULONG wasEnabled = 0;

    NTSTATUS status = RtlAdjustPrivilege(SE_PROF_SINGLE_PROCESS_PRIVILEGE, TRUE, FALSE, &wasEnabled);
    if (!NT_SUCCESS(status)) return false;

    wasEnabled = 0;
    status = RtlAdjustPrivilege(SE_DEBUG_PRIVILEGE, TRUE, FALSE, &wasEnabled);
    if (!NT_SUCCESS(status)) return false;

    return true;
}

NTSTATUS Superfetch::QuerySuperfetchInfo(SUPERFETCH_INFORMATION_CLASS infoClass,
    void* buffer, uint32_t length, uint32_t* returnLength) {

    if (!NtQuerySystemInformation) return STATUS_INFO_LENGTH_MISMATCH;

    SUPERFETCH_INFORMATION superfetchInfo = { 0 };
    superfetchInfo.Version = SUPERFETCH_VERSION;
    superfetchInfo.Magic = SUPERFETCH_MAGIC;
    superfetchInfo.InfoClass = infoClass;
    superfetchInfo.Data = buffer;
    superfetchInfo.Length = length;

    ULONG retLen = 0;
    NTSTATUS status = NtQuerySystemInformation(
        SystemSuperfetchInformation,
        &superfetchInfo,
        sizeof(superfetchInfo),
        returnLength ? &retLen : NULL
    );

    if (returnLength) {
        *returnLength = retLen;
    }

    return status;
}

bool Superfetch::QueryMemoryRangesV1() {
    std::vector<uint8_t> buffer(0x10000, 0);
    *(uint32_t*)buffer.data() = 1;

    NTSTATUS status = QuerySuperfetchInfo(SuperfetchMemoryRangesQuery, buffer.data(), (uint32_t)buffer.size(), nullptr);

    if (!NT_SUCCESS(status)) return false;

    uint32_t rangeCount = *(uint32_t*)(buffer.data() + 4);
    PF_PHYSICAL_MEMORY_RANGE* ranges = (PF_PHYSICAL_MEMORY_RANGE*)(buffer.data() + 8);

    memoryRanges.clear();
    for (uint32_t i = 0; i < rangeCount; i++) {
        MemoryRange range;
        range.BasePfn = ranges[i].BasePfn;
        range.PageCount = ranges[i].PageCount;
        memoryRanges.push_back(range);
    }

    return true;
}

bool Superfetch::QueryMemoryRangesV2() {
    std::vector<uint8_t> buffer(0x10000, 0);
    *(uint64_t*)buffer.data() = 2;

    NTSTATUS status = QuerySuperfetchInfo(SuperfetchMemoryRangesQuery, buffer.data(), (uint32_t)buffer.size(), nullptr);

    if (!NT_SUCCESS(status)) return false;

    uint64_t rangeCount = *(uint64_t*)(buffer.data() + 8);
    PF_PHYSICAL_MEMORY_RANGE* ranges = (PF_PHYSICAL_MEMORY_RANGE*)(buffer.data() + 16);

    memoryRanges.clear();
    for (uint64_t i = 0; i < rangeCount; i++) {
        MemoryRange range;
        range.BasePfn = ranges[i].BasePfn;
        range.PageCount = ranges[i].PageCount;
        memoryRanges.push_back(range);
    }

    return true;
}

bool Superfetch::BuildTranslationTable() {
    translations.clear();
    kernelTranslationCount = 0;
    size_t totalTranslations = 0;

    // Older code only queried the first 50k PFNs of each range. On Win11
    // 24H2/25H2, ntoskrnl pages usually sit far above that — TranslateVA
    // then fails for NtAddAtom and CallKernel dies with "Read original bytes".
    constexpr uint64_t kChunk = 4096;

    for (const auto& range : memoryRanges) {
        const uint64_t basePfn = range.BasePfn;
        const uint64_t pageCount = range.PageCount;

        for (uint64_t offset = 0; offset < pageCount; offset += kChunk) {
            const uint64_t count = (pageCount - offset > kChunk)
                ? kChunk
                : (pageCount - offset);

            const size_t bufferSize =
                sizeof(PF_PFN_PRIO_REQUEST) + (sizeof(MMPFN_IDENTITY) * (size_t)count);
            std::vector<uint8_t> buffer(bufferSize, 0);

            auto* request = (PF_PFN_PRIO_REQUEST*)buffer.data();
            request->Version = 1;
            request->RequestFlags = 1;
            request->PfnCount = count;

            auto* pageData =
                (MMPFN_IDENTITY*)((uint8_t*)request + sizeof(PF_PFN_PRIO_REQUEST));
            for (uint64_t i = 0; i < count; i++) {
                pageData[i].PageFrameIndex = (size_t)(basePfn + offset + i);
                pageData[i].VirtualAddress = nullptr;
            }

            NTSTATUS status = QuerySuperfetchInfo(
                SuperfetchPfnQuery, request, (uint32_t)bufferSize, nullptr);
            if (!NT_SUCCESS(status)) {
                // Some builds want slightly different flags — retry once.
                request->RequestFlags = 3;
                for (uint64_t i = 0; i < count; i++) {
                    pageData[i].PageFrameIndex = (size_t)(basePfn + offset + i);
                    pageData[i].VirtualAddress = nullptr;
                }
                status = QuerySuperfetchInfo(
                    SuperfetchPfnQuery, request, (uint32_t)bufferSize, nullptr);
                if (!NT_SUCCESS(status))
                    continue;
            }

            for (uint64_t i = 0; i < count; i++) {
                if (!pageData[i].VirtualAddress)
                    continue;
                const uint64_t va =
                    PAGE_ALIGN((uint64_t)pageData[i].VirtualAddress);
                const uint64_t pa = (basePfn + offset + i) << 12;
                translations[va] = pa;
                ++totalTranslations;
                if (va >= 0xFFFF800000000000ULL)
                    ++kernelTranslationCount;
            }
        }
    }

    LOG_INFO("Superfetch VA->PA entries: %zu (kernel: %zu)",
             totalTranslations, kernelTranslationCount);
    return totalTranslations > 0;
}

bool Superfetch::Initialize() {
    if (initialized) return true;

    if (!LoadNtFunctions()) return false;
    if (!AcquirePrivileges()) return false;

    // Fault NtAddAtom (PAGE section) into physical RAM before snapshotting PFN translations.
    if (HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll")) {
        auto ntAddAtomName = Stealth::GetKernelAPIName(Stealth::KernelAPI::NtAddAtom);
        typedef NTSTATUS(NTAPI* pNtAddAtom)(PVOID, ULONG, PUSHORT);
        auto fnAtom = reinterpret_cast<pNtAddAtom>(GetProcAddress(hNtdll, ntAddAtomName.c_str()));
        if (fnAtom) fnAtom(nullptr, 0, nullptr);
    }

    if (!QueryMemoryRangesV2()) {
        if (!QueryMemoryRangesV1()) return false;
    }

    if (!BuildTranslationTable()) return false;

    initialized = true;
    return true;
}

void Superfetch::Cleanup() {
    memoryRanges.clear();
    translations.clear();
    initialized = false;
}

uint64_t Superfetch::TranslateVA(uint64_t virtualAddr) {
    if (!initialized) return 0;

    uint64_t alignedAddr = PAGE_ALIGN(virtualAddr);
    uint64_t pageOffset = PAGE_OFFSET(virtualAddr);

    auto it = translations.find(alignedAddr);
    if (it != translations.end()) {
        return it->second + pageOffset;
    }

    return 0;
}

bool Superfetch::IsReady() {
    return initialized;
}

size_t Superfetch::GetTranslationCount() {
    return translations.size();
}

size_t Superfetch::GetKernelTranslationCount() {
    return kernelTranslationCount;
}

void Superfetch::AddTranslation(uint64_t vaPage, uint64_t paPage) {
    if (!vaPage || !paPage) return;
    vaPage = PAGE_ALIGN(vaPage);
    paPage = PAGE_ALIGN(paPage);
    if (translations.find(vaPage) == translations.end() &&
        vaPage >= 0xFFFF800000000000ULL)
    {
        ++kernelTranslationCount;
    }
    translations[vaPage] = paPage;
}

const std::unordered_map<uint64_t, uint64_t>& Superfetch::GetTranslations() {
    return translations;
}

const std::vector<Superfetch::MemoryRange>& Superfetch::GetMemoryRanges() {
    return memoryRanges;
}

bool Superfetch::IsValidPhysicalAddress(uint64_t physAddr) {
    // Never allow page 0 — LnvMSRIO maps PA and memcpy; PA 0 BSODs.
    if (physAddr < 0x1000) {
        return false;
    }

    if (!initialized || memoryRanges.empty()) {
        return physAddr < 0x10000000000ULL;
    }

    uint64_t pfn = physAddr >> 12;
    // PFN 0 is in most first ranges; still reject — not safe for this IOCTL.
    if (pfn == 0) {
        return false;
    }

    for (const auto& range : memoryRanges) {
        if (pfn >= range.BasePfn && pfn < (range.BasePfn + range.PageCount)) {
            return true;
        }
    }

    return false;
}

uint64_t Superfetch::GetMaxPhysicalAddress() {
    uint64_t maxAddr = 0;
    for (const auto& range : memoryRanges) {
        uint64_t rangeEnd = (range.BasePfn + range.PageCount) << 12;
        if (rangeEnd > maxAddr) maxAddr = rangeEnd;
    }
    return maxAddr > 0 ? maxAddr : 0x100000000ULL;
}
