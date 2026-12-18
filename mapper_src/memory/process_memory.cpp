#include "process_memory.h"
#include "kernel_memory.h"

#include "../stealth/stealth.h"
#include <vector>
#include <TlHelp32.h>

static uint64_t s_PsLookupProcessByProcessId = 0;
static uint64_t s_ObDereferenceObject = 0;
static uint64_t s_PsGetProcessPeb = 0;
static uint64_t s_MmCopyVirtualMemory = 0;
static uint64_t s_IoGetCurrentProcess = 0;

static uint64_t s_readShellcode = 0;
static uint64_t s_writeShellcode = 0;
static size_t s_readShellcodeSize = 0;
static size_t s_writeShellcodeSize = 0;
static uint8_t s_shellcodeXorKey = 0;

static bool ResolveKernelFunctions() {
    if (s_PsLookupProcessByProcessId == 0) {
        auto name = Stealth::GetKernelAPIName(Stealth::KernelAPI::PsLookupProcessByProcessId);
        s_PsLookupProcessByProcessId = KernelMemory::GetKernelExport(name.c_str());
    }
    if (s_ObDereferenceObject == 0) {
        auto name = Stealth::GetKernelAPIName(Stealth::KernelAPI::ObDereferenceObject);
        s_ObDereferenceObject = KernelMemory::GetKernelExport(name.c_str());
    }
    if (s_PsGetProcessPeb == 0) {
        auto name = Stealth::GetKernelAPIName(Stealth::KernelAPI::PsGetProcessPeb);
        s_PsGetProcessPeb = KernelMemory::GetKernelExport(name.c_str());
    }
    if (s_IoGetCurrentProcess == 0) {
        auto name = Stealth::GetKernelAPIName(Stealth::KernelAPI::IoGetCurrentProcess);
        s_IoGetCurrentProcess = KernelMemory::GetKernelExport(name.c_str());
    }
    if (s_MmCopyVirtualMemory == 0) {
        auto name = Stealth::GetKernelAPIName(Stealth::KernelAPI::MmCopyVirtualMemory);
        s_MmCopyVirtualMemory = KernelMemory::GetKernelExport(name.c_str());
    }

    return (s_PsLookupProcessByProcessId && s_ObDereferenceObject && s_PsGetProcessPeb && s_MmCopyVirtualMemory);
}

static bool DeployShellcodes() {
    if (s_readShellcode != 0 && s_writeShellcode != 0) return true;

    s_shellcodeXorKey = Stealth::GenerateRandomKey();

    uint8_t readCode[] = {
        0x53, 0x56, 0x48, 0x83, 0xEC, 0x48, 0x48, 0x89, 0xCE,
        0x48, 0xB8, 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0xFF, 0xD0, 0x48, 0x89, 0xC3,
        0x48, 0x8B, 0x0E, 0x48, 0x8B, 0x56, 0x08, 0x4C, 0x8B, 0xC3, 0x4C, 0x8B, 0x4E, 0x10,
        0x48, 0x8B, 0x46, 0x18, 0x48, 0x89, 0x44, 0x24, 0x20,
        0x48, 0xC7, 0x44, 0x24, 0x28, 0x00,0x00,0x00,0x00,
        0x48, 0x8D, 0x46, 0x28, 0x48, 0x89, 0x44, 0x24, 0x30,
        0x48, 0xB8, 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0xFF, 0xD0, 0x48, 0x89, 0x46, 0x20,
        0x48, 0x83, 0xC4, 0x48, 0x5E, 0x5B, 0xC3
    };
    *(uint64_t*)(&readCode[11]) = s_IoGetCurrentProcess;
    *(uint64_t*)(&readCode[67]) = s_MmCopyVirtualMemory;
    s_readShellcodeSize = sizeof(readCode);

    s_readShellcode = KernelMemory::AllocatePool(sizeof(readCode));
    if (s_readShellcode) KernelMemory::WriteToPool(s_readShellcode, readCode, sizeof(readCode));

    SecureZeroMemory(readCode, sizeof(readCode));

    uint8_t writeCode[] = {
        0x53, 0x56, 0x48, 0x83, 0xEC, 0x48, 0x48, 0x89, 0xCE,
        0x48, 0xB8, 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0xFF, 0xD0, 0x48, 0x89, 0xC3,
        0x48, 0x89, 0xD9, 0x48, 0x8B, 0x56, 0x10, 0x4C, 0x8B, 0x06, 0x4C, 0x8B, 0x4E, 0x08,
        0x48, 0x8B, 0x46, 0x18, 0x48, 0x89, 0x44, 0x24, 0x20,
        0x48, 0xC7, 0x44, 0x24, 0x28, 0x00,0x00,0x00,0x00,
        0x48, 0x8D, 0x46, 0x28, 0x48, 0x89, 0x44, 0x24, 0x30,
        0x48, 0xB8, 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0xFF, 0xD0, 0x48, 0x89, 0x46, 0x20,
        0x48, 0x83, 0xC4, 0x48, 0x5E, 0x5B, 0xC3
    };
    *(uint64_t*)(&writeCode[11]) = s_IoGetCurrentProcess;
    *(uint64_t*)(&writeCode[67]) = s_MmCopyVirtualMemory;
    s_writeShellcodeSize = sizeof(writeCode);

    s_writeShellcode = KernelMemory::AllocatePool(sizeof(writeCode));
    if (s_writeShellcode) KernelMemory::WriteToPool(s_writeShellcode, writeCode, sizeof(writeCode));

    SecureZeroMemory(writeCode, sizeof(writeCode));

    return (s_readShellcode && s_writeShellcode);
}

static bool InvokeShellcode(uint64_t shellcode, uint64_t eprocess, uint64_t procAddr, void* buf, size_t size) {
    if (!shellcode || size == 0 || size > 0x1000) return false;

    Stealth::Throttle();

    size_t paramSize = 0x30;
    uint64_t kMem = KernelMemory::AllocatePool(paramSize + size);
    if (!kMem) return false;

    uint64_t kData = kMem + paramSize;
    uint8_t params[0x30] = {0};

    *(uint64_t*)(params + 0x00) = eprocess;
    *(uint64_t*)(params + 0x08) = procAddr;
    *(uint64_t*)(params + 0x10) = kData;
    *(uint64_t*)(params + 0x18) = size;

    if (shellcode == s_writeShellcode) {
        KernelMemory::WriteToPool(kData, buf, size);
    }

    KernelMemory::WriteToPool(kMem, params, paramSize);

    uint64_t status = 0;
    KernelMemory::CallKernelFunction(&status, shellcode, kMem);

    uint64_t ntStatus = 0;
    KernelMemory::ReadFromPool(kMem + 0x20, &ntStatus, 8);

    bool success = (ntStatus == 0);

    if (success && shellcode == s_readShellcode) {
        KernelMemory::ReadFromPool(kData, buf, size);
    }

    Stealth::ZeroAndFree(kMem, paramSize + size);

    SecureZeroMemory(params, sizeof(params));

    return success;
}

bool ProcessMemory::FindProcess(uint32_t pid, ProcessMemory::ProcessInfo& info) {
    if (!ResolveKernelFunctions()) return false;
    if (!DeployShellcodes()) return false;

    uint64_t outPtr = KernelMemory::AllocatePool(8);
    uint64_t status = 0;

    KernelMemory::CallKernelFunction(&status, s_PsLookupProcessByProcessId, (uint64_t)pid, outPtr);

    uint64_t eprocess = 0;
    KernelMemory::ReadFromPool(outPtr, &eprocess, 8);
    Stealth::ZeroAndFree(outPtr, 8);

    if (!eprocess) return false;

    info.pid = pid;
    info.eprocess = eprocess;

    KernelMemory::CallKernelFunction<void>(nullptr, s_ObDereferenceObject, eprocess);

    return true;
}

bool ProcessMemory::Read(uint32_t pid, uint64_t virtualAddr, void* buffer, size_t size) {
    ProcessMemory::ProcessInfo info;
    if (!FindProcess(pid, info)) return false;

    return InvokeShellcode(s_readShellcode, info.eprocess, virtualAddr, buffer, size);
}

bool ProcessMemory::Write(uint32_t pid, uint64_t virtualAddr, const void* buffer, size_t size) {
    ProcessMemory::ProcessInfo info;
    if (!FindProcess(pid, info)) return false;

    return InvokeShellcode(s_writeShellcode, info.eprocess, virtualAddr, (void*)buffer, size);
}

uint64_t ProcessMemory::GetModuleBase(uint32_t pid, const std::wstring& moduleName) {
    ProcessMemory::ProcessInfo info;
    if (!FindProcess(pid, info)) return 0;

    uint64_t peb = 0;
    KernelMemory::CallKernelFunction(&peb, s_PsGetProcessPeb, info.eprocess);
    if (!peb) return 0;

    uint64_t ldr = 0;
    if (!Read(pid, peb + 0x18, &ldr, 8)) return 0;
    if (!ldr) return 0;

    uint64_t listHead = ldr + 0x20;
    uint64_t currentEntry = 0;
    if (!Read(pid, listHead, &currentEntry, 8)) return 0;

    for (int i = 0; i < 100; i++) {
        if (currentEntry == listHead || currentEntry == 0) break;

        uint16_t nameLen = 0;
        uint64_t nameBufferPtr = 0;

        Read(pid, currentEntry + 0x48, &nameLen, 2);
        Read(pid, currentEntry + 0x50, &nameBufferPtr, 8);

        if (nameLen > 0 && nameLen < 256 && nameBufferPtr) {
            wchar_t nameBuf[128] = {0};
            Read(pid, nameBufferPtr, nameBuf, nameLen);

            if (_wcsicmp(nameBuf, moduleName.c_str()) == 0) {
                uint64_t dllBase = 0;
                Read(pid, currentEntry + 0x20, &dllBase, 8);
                return dllBase;
            }
        }

        Read(pid, currentEntry, &currentEntry, 8);
    }

    return 0;
}

uint32_t ProcessMemory::FindProcessByName(const std::wstring& processName) {
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32W);

    if (Process32FirstW(hSnapshot, &pe32)) {
        do {
            if (_wcsicmp(pe32.szExeFile, processName.c_str()) == 0) {
                CloseHandle(hSnapshot);
                return pe32.th32ProcessID;
            }
        } while (Process32NextW(hSnapshot, &pe32));
    }

    CloseHandle(hSnapshot);
    return 0;
}
