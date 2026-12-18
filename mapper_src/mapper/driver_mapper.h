#pragma once

#include "../core/definitions.h"
#include "../memory/kernel_memory.h"
#include <string>
#include <vector>

class DriverMapper {
public:

    static uint64_t MapDriver(const std::string& driverPath);

    static uint64_t MapDriverFromMemory(const std::vector<uint8_t>& driverData);

private:
    struct PEInfo {
        IMAGE_DOS_HEADER dosHeader;
        IMAGE_NT_HEADERS64 ntHeaders;
        std::vector<IMAGE_SECTION_HEADER> sections;
        uint64_t imageSize;
        uint64_t entryPoint;
    };

    static bool ParsePE(const std::vector<uint8_t>& data, PEInfo& info);
    static uint64_t AllocateKernelMemory(size_t size);
    static bool MapSections(uint64_t kernelBase, const std::vector<uint8_t>& imageData, const PEInfo& info);
    static bool ProcessRelocations(uint64_t kernelBase, const std::vector<uint8_t>& imageData, const PEInfo& info);
    static bool ResolveImports(uint64_t kernelBase, const std::vector<uint8_t>& imageData, const PEInfo& info);
    static uint64_t GetKernelModuleBase(const std::string& moduleName);
    static uint64_t GetKernelExport(uint64_t moduleBase, const std::string& exportName);
    static bool CallEntryPoint(uint64_t kernelBase, uint64_t entryPoint, size_t imageSize);

    static std::vector<uint8_t> BuildShellcode(uint64_t targetAddr, uint64_t originalAddr, uint64_t beaconAddr,
                                               uint64_t arg1 = 0, uint64_t arg2 = 0);

    static uint64_t FindSafeHijackTarget(uint64_t ntoskrnl);
    static bool ExecuteDirect(uint64_t entryPointAddr);
    static bool ExecuteFallback(uint64_t entryPointAddr);

    static bool ExecuteViaHalDispatch(uint64_t shellcodeAddr, const std::vector<uint8_t>& shellcode, uint64_t ntoskrnl, uint64_t beaconAddr);
    static bool ExecuteViaAPC(uint64_t shellcodeAddr, const std::vector<uint8_t>& shellcode, uint64_t ntoskrnl);
    static bool ExecuteViaTimerDPC(uint64_t shellcodeAddr, const std::vector<uint8_t>& shellcode, uint64_t ntoskrnl);
    static bool ExecuteViaETW(uint64_t shellcodeAddr, const std::vector<uint8_t>& shellcode, uint64_t ntoskrnl);
    static bool ExecuteViaWorkItem(uint64_t shellcodeAddr, const std::vector<uint8_t>& shellcode, uint64_t ntoskrnl);
};
