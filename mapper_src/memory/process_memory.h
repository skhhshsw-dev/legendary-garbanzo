#pragma once

#include "../core/definitions.h"
#include <string>

struct ProcessInfo;

class ProcessMemory {
public:

    struct ProcessInfo {
        uint64_t eprocess;
        uint64_t cr3;
        uint32_t pid;
    };

    static bool Read(uint32_t pid, uint64_t virtualAddr, void* buffer, size_t size);

    static bool Write(uint32_t pid, uint64_t virtualAddr, const void* buffer, size_t size);

    template<typename T>
    static bool Read(uint32_t pid, uint64_t virtualAddr, T& value) {
        return Read(pid, virtualAddr, &value, sizeof(T));
    }

    template<typename T>
    static bool Write(uint32_t pid, uint64_t virtualAddr, const T& value) {
        return Write(pid, virtualAddr, &value, sizeof(T));
    }

    static uint32_t FindProcessByName(const std::wstring& processName);

    static bool FindProcess(uint32_t pid, ProcessInfo& info);

    static uint64_t GetModuleBase(uint32_t pid, const std::wstring& moduleName);

private:
    static uint64_t TranslateAddress(uint64_t cr3, uint64_t virtualAddr);
    static uint64_t WalkPageTables(uint64_t cr3, uint64_t virtualAddr);
};
