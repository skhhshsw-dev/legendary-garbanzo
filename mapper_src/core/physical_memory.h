#pragma once

#include "definitions.h"
#include "driver_loader.h"

class PhysicalMemory {
public:

    static bool Read(uint64_t physAddr, void* buffer, size_t size);

    static bool Write(uint64_t physAddr, const void* buffer, size_t size);

    static bool SafeRead(uint64_t physAddr, void* buffer, size_t size);

    template<typename T>
    static bool Read(uint64_t physAddr, T& value) {
        return Read(physAddr, &value, sizeof(T));
    }

    template<typename T>
    static bool Write(uint64_t physAddr, const T& value) {
        return Write(physAddr, &value, sizeof(T));
    }
};
