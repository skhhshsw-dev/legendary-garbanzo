#pragma once

#include "../core/definitions.h"
#include "../core/superfetch.h"
#include "../core/physical_memory.h"
#include <type_traits>
#include <unordered_map>
#include <mutex>

class KernelMemory {
public:

    static bool Read(uint64_t virtualAddr, void* buffer, size_t size);

    static bool Write(uint64_t virtualAddr, const void* buffer, size_t size);

    template<typename T>
    static bool Read(uint64_t virtualAddr, T& value) {
        return Read(virtualAddr, &value, sizeof(T));
    }

    template<typename T>
    static bool Write(uint64_t virtualAddr, const T& value) {
        return Write(virtualAddr, &value, sizeof(T));
    }

    static uint64_t GetNtoskrnlBase();

    static uint64_t GetKernelModuleBase(const char* moduleName);

    static uint64_t GetKernelExport(const char* exportName);

    static uint64_t AllocatePool(uint64_t size);

    // Clear the NX bit on every PTE covering [va, va+size).
    // Required on Win10+ where NonPagedPool* often lands as non-executable.
    static bool MakeExecutable(uint64_t va, size_t size);

    static bool FreePool(uint64_t address);

    static uint64_t GetPhysicalAddress(uint64_t virtualAddr);

    static bool WriteToPool(uint64_t poolAddr, const void* buffer, size_t size);
    static bool ReadFromPool(uint64_t poolAddr, void* buffer, size_t size);

    static uint64_t TranslateVACached(uint64_t virtualAddr);

    static uint64_t GetSystemCR3();

    static uint64_t GetProcessCR3(uint32_t pid);

    static void FlushCache();

    static void GetCacheStats(uint64_t& hits, uint64_t& misses);

    static uint64_t AllocateGuardedRegion(uint64_t size);

    static bool FreeGuardedRegion(uint64_t address, uint64_t size);

    static bool SetGuardedProtection(uint64_t address, uint64_t size, uint32_t protection);

    template<typename T, typename... Args>
    static bool CallKernelFunction(T* result, uint64_t kernelFunctionAddr, Args... args) {
        static_assert(sizeof...(Args) <= 4, "CallKernelFunction supports max 4 arguments");

        constexpr bool isVoid = std::is_same_v<T, void>;

        if constexpr (!isVoid) {
            if (!result) return false;
        }

        if (!kernelFunctionAddr) return false;

        uint64_t retVal = 0;
        bool success = CallKernelFunctionInternal(kernelFunctionAddr, &retVal,
                                                   static_cast<uint64_t>(args)...);

        if constexpr (!isVoid) {
            *result = static_cast<T>(retVal);
        }

        return success;
    }

    static uint64_t WalkPageTables(uint64_t cr3, uint64_t virtualAddr);

private:

    static bool CallKernelFunctionInternal(uint64_t kernelFunctionAddr, uint64_t* result,
                                           uint64_t arg1 = 0, uint64_t arg2 = 0,
                                           uint64_t arg3 = 0, uint64_t arg4 = 0);

    static uint64_t s_ntoskrnlBase;
    static uint64_t s_NtAddAtomKernel;
    static uint64_t s_ExAllocatePoolWithTag;
    static uint64_t s_ExFreePool;

    static uint64_t s_systemCR3;
    static std::unordered_map<uint64_t, uint64_t> s_pageCache;
    static std::mutex s_cacheMutex;
    static uint64_t s_cacheHits;
    static uint64_t s_cacheMisses;
};
