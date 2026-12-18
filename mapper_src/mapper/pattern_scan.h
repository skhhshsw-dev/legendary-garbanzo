#pragma once

#include "../core/definitions.h"
#include "../memory/kernel_memory.h"
#include <vector>

class PatternScan {
public:

    static uint64_t ScanPattern(uint64_t startAddr, size_t scanSize,
        const uint8_t* pattern, const char* mask);

    static uint64_t ScanPatternInSection(const char* sectionName, uint64_t moduleBase,
        const uint8_t* pattern, const char* mask);

    // Scan the on-disk ntoskrnl image in usermode (no Superfetch). Returns
    // the LIVE kernel VA (runtime ntos base + RVA), or 0.
    static uint64_t ScanPatternInLocalNtosSection(const char* sectionName,
        const uint8_t* pattern, const char* mask);

    static uint64_t ScanPatternInLocalModuleSection(const wchar_t* moduleFile, uint64_t liveBase,
        const char* sectionName, const uint8_t* pattern, const char* mask);

    static uint64_t ResolveRelativeAddress(uint64_t instructionAddr, int offset, int instructionSize);
    // Resolve E8/E9 from a hit inside the local ntos image to a live kernel VA.
    static uint64_t ResolveRelativeFromLocal(uint64_t localHit, int offset, int instructionSize,
                                             uint64_t localModuleBase, uint64_t kernelModuleBase);

    static uint64_t FindMmAllocateIndependentPages();
    static uint64_t FindMmFreeIndependentPages();
    static uint64_t FindMmSetPageProtection();

    // mov rax, cr3; ret  — returns CR3 in RAX via CallKernelFunction (no phys IOCTL)
    static uint64_t FindReadCr3Gadget();

    static bool FindPiDDBCache(uint64_t* outTable, uint64_t* outLock);
    static bool FindKernelHashBucketList(uint64_t* outList, uint64_t* outLock, uint64_t* outSecondaryList = nullptr);
    static bool FindMmUnloadedDrivers(uint64_t* outArrayPtr, uint64_t* outLastPtr = nullptr);

    static uint64_t FindKernelExportByPattern(const std::string& exportName);

    static uint64_t FindPsInitialSystemProcess();

    static uint64_t FindPsActiveProcessHead();

    static bool ResolveEPROCESSOffsets();

    static uint32_t GetUniqueProcessIdOffset() { return uniqueProcessIdOffset; }
    static uint32_t GetActiveProcessLinksOffset() { return activeProcessLinksOffset; }
    static uint32_t GetDirectoryTableBaseOffset() { return directoryTableBaseOffset; }
    static uint32_t GetImageFileNameOffset() { return imageFileNameOffset; }

private:
    static bool PatternMatch(const uint8_t* data, const uint8_t* pattern, const char* mask);

    static uint32_t uniqueProcessIdOffset;
    static uint32_t activeProcessLinksOffset;
    static uint32_t directoryTableBaseOffset;
    static uint32_t imageFileNameOffset;
    static bool offsetsResolved;
};
