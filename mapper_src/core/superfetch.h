#pragma once

#include "definitions.h"
#include <unordered_map>

class Superfetch {
public:
    struct MemoryRange {
        uint64_t BasePfn;
        uint64_t PageCount;
    };

    static bool Initialize();

    static void Cleanup();

    static uint64_t TranslateVA(uint64_t virtualAddr);

    static bool IsReady();

    static size_t GetTranslationCount();
    static size_t GetKernelTranslationCount();

    static bool IsValidPhysicalAddress(uint64_t physAddr);

    static uint64_t GetMaxPhysicalAddress();

    static void AddTranslation(uint64_t vaPage, uint64_t paPage);
    static const std::unordered_map<uint64_t, uint64_t>& GetTranslations();
    static const std::vector<MemoryRange>& GetMemoryRanges();

private:
    static bool LoadNtFunctions();
    static bool AcquirePrivileges();
    static bool QueryMemoryRangesV1();
    static bool QueryMemoryRangesV2();
    static bool BuildTranslationTable();
    static NTSTATUS QuerySuperfetchInfo(SUPERFETCH_INFORMATION_CLASS infoClass,
        void* buffer, uint32_t length, uint32_t* returnLength);

    static bool initialized;
    static std::vector<MemoryRange> memoryRanges;
    static std::unordered_map<uint64_t, uint64_t> translations;
    static size_t kernelTranslationCount;

    static pNtQuerySystemInformation NtQuerySystemInformation;
    static pRtlAdjustPrivilege RtlAdjustPrivilege;
};
