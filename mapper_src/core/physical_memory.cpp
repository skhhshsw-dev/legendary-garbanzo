#include "physical_memory.h"
#include "superfetch.h"
#include <iostream>

static bool PhysRangeOk(uint64_t physAddr, size_t size) {
    if (!DriverLoader::IsLoaded() || size == 0 || size > 0x1000) {
        return false;
    }
    // LnvMSRIO: MmMapIoSpace(pa, n) with no NULL check -> rep movs BSOD (rsi=0).
    if (physAddr < 0x1000) {
        return false;
    }
    // Never cross a 4KB page boundary in a single LnvMSRIO IOCTL.
    if ((physAddr & 0xFFFULL) + size > 0x1000ULL) {
        return false;
    }
    if (physAddr + size < physAddr) {
        return false; // overflow
    }
    if (!Superfetch::IsValidPhysicalAddress(physAddr)) {
        return false;
    }
    if (size > 1 && !Superfetch::IsValidPhysicalAddress(physAddr + size - 1)) {
        return false;
    }
    return true;
}

static bool ReadSinglePage(uint64_t physAddr, void* buffer, size_t size) {
    if (!buffer || !PhysRangeOk(physAddr, size)) {
        return false;
    }

    HANDLE hDevice = DriverLoader::GetDeviceHandle();
    if (hDevice == INVALID_HANDLE_VALUE) {
        return false;
    }

    PhysMemReadInput input = { 0 };
    input.PhysicalAddress = physAddr;
    input.AccessSize = 1;
    input.Count = (uint32_t)size;

    DWORD bytesReturned = 0;
    BOOL result = DeviceIoControl(
        hDevice,
        IOCTL_PHYS_READ,
        &input,
        sizeof(input),
        buffer,
        (DWORD)size,
        &bytesReturned,
        nullptr
    );

    return result && bytesReturned == size;
}

bool PhysicalMemory::Read(uint64_t physAddr, void* buffer, size_t size) {
    if (!buffer || size == 0 || size > 0x10000) {
        return false;
    }
    uint8_t* dst = static_cast<uint8_t*>(buffer);
    size_t offset = 0;
    while (offset < size) {
        uint64_t curPa = physAddr + offset;
        size_t chunk = 0x1000ULL - (curPa & 0xFFFULL);
        if (chunk > size - offset) chunk = size - offset;
        if (!ReadSinglePage(curPa, dst + offset, chunk)) {
            return false;
        }
        offset += chunk;
    }
    return true;
}

bool PhysicalMemory::SafeRead(uint64_t physAddr, void* buffer, size_t size) {
    return Read(physAddr, buffer, size);
}

static bool WriteSinglePage(uint64_t physAddr, const void* buffer, size_t size) {
    if (!buffer || !PhysRangeOk(physAddr, size)) {
        return false;
    }

    HANDLE hDevice = DriverLoader::GetDeviceHandle();
    if (hDevice == INVALID_HANDLE_VALUE) {
        return false;
    }

    size_t totalSize = sizeof(PhysMemWriteInput) + size;
    std::vector<uint8_t> inputBuffer(totalSize);

    PhysMemWriteInput* input = (PhysMemWriteInput*)inputBuffer.data();
    input->PhysicalAddress = physAddr;
    input->AccessSize = 1;
    input->Count = (uint32_t)size;

    memcpy(inputBuffer.data() + sizeof(PhysMemWriteInput), buffer, size);

    DWORD bytesReturned = 0;
    BOOL result = DeviceIoControl(
        hDevice,
        IOCTL_PHYS_WRITE,
        inputBuffer.data(),
        (DWORD)totalSize,
        NULL,
        0,
        &bytesReturned,
        NULL
    );

    return result != FALSE;
}

bool PhysicalMemory::Write(uint64_t physAddr, const void* buffer, size_t size) {
    if (!buffer || size == 0 || size > 0x10000) {
        return false;
    }
    const uint8_t* src = static_cast<const uint8_t*>(buffer);
    size_t offset = 0;
    while (offset < size) {
        uint64_t curPa = physAddr + offset;
        size_t chunk = 0x1000ULL - (curPa & 0xFFFULL);
        if (chunk > size - offset) chunk = size - offset;
        if (!WriteSinglePage(curPa, src + offset, chunk)) {
            return false;
        }
        offset += chunk;
    }
    return true;
}
