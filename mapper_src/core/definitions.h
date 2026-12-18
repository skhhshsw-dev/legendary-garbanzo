#pragma once

#include <windows.h>
#include <winternl.h>
#include <cstdint>
#include <vector>

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) ((NTSTATUS)(Status) >= 0)
#endif

#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023L)
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)

#define SE_LOAD_DRIVER_PRIVILEGE 10
#define SE_DEBUG_PRIVILEGE 20
#define SE_PROF_SINGLE_PROCESS_PRIVILEGE 13

#define IOCTL_PHYS_READ   0x9C406104
#define IOCTL_PHYS_WRITE  0x9C40A108

#define DEVICE_NAME L"\\\\.\\WinMsrDev"
#define DRIVER_NAME L"WdfHid"
#define SERVICE_PATH L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\WdfHid"

#pragma pack(push, 1)

struct PhysMemReadInput {
    uint64_t PhysicalAddress;
    uint32_t AccessSize;
    uint32_t Count;
};

struct PhysMemWriteInput {
    uint64_t PhysicalAddress;
    uint32_t AccessSize;
    uint32_t Count;

};

#pragma pack(pop)

#define SUPERFETCH_VERSION 45
#define SUPERFETCH_MAGIC 0x6B756843

#define SystemSuperfetchInformation ((SYSTEM_INFORMATION_CLASS)79)

enum SUPERFETCH_INFORMATION_CLASS {
    SuperfetchRetrieveTrace = 1,
    SuperfetchSystemParameters = 2,
    SuperfetchLogEvent = 3,
    SuperfetchGenerateTrace = 4,
    SuperfetchPrefetch = 5,
    SuperfetchPfnQuery = 6,
    SuperfetchMemoryRangesQuery = 17,
    SuperfetchTracingControl = 10,
    SuperfetchInformationClassMax = 11
};

#pragma pack(push, 1)

#pragma pack(pop)
struct SUPERFETCH_INFORMATION {
    uint32_t Version;
    uint32_t Magic;
    SUPERFETCH_INFORMATION_CLASS InfoClass;
    uint32_t Padding1;
    void* Data;
    uint32_t Length;
    uint32_t Padding2;

};
#pragma pack(push, 1)

struct PF_PHYSICAL_MEMORY_RANGE {
    uint64_t BasePfn;
    uint64_t PageCount;
};

struct PF_MEMORY_RANGE_INFO_V1 {
    uint64_t Version;
    uint64_t RangeCount;

};

struct PF_MEMORY_RANGE_INFO_V2 {
    uint64_t Version;
    uint64_t Flags;
    uint64_t RangeCount;
    uint64_t Padding;

};

struct MMPFN_IDENTITY {
    uint64_t Flags;
    size_t PageFrameIndex;
    void* VirtualAddress;
};

struct SYSTEM_MEMORY_LIST_INFORMATION {
    size_t ZeroPageCount;
    size_t FreePageCount;
    size_t ModifiedPageCount;
    size_t ModifiedNoWritePageCount;
    size_t BadPageCount;
    size_t PageCountByPriority[8];
    size_t RepurposedPagesByPriority[8];
    size_t ModifiedPageCountPageFile;
};

struct PF_PFN_PRIO_REQUEST {
    uint32_t Version;
    uint32_t RequestFlags;
    uint64_t PfnCount;
    SYSTEM_MEMORY_LIST_INFORMATION MemInfo;

};

#pragma pack(pop)

#pragma pack(push, 1)

#define PTE_PRESENT     0x1
#define PTE_WRITE       0x2
#define PTE_USER        0x4
#ifndef PTE_LARGE_PAGE
#define PTE_LARGE_PAGE  0x80
#endif

struct PageTableEntry {
    union {
        uint64_t Value;
        struct {
            uint64_t Present : 1;
            uint64_t Write : 1;
            uint64_t User : 1;
            uint64_t WriteThrough : 1;
            uint64_t CacheDisable : 1;
            uint64_t Accessed : 1;
            uint64_t Dirty : 1;
            uint64_t LargePage : 1;
            uint64_t Global : 1;
            uint64_t CopyOnWrite : 1;
            uint64_t Prototype : 1;
            uint64_t Reserved : 1;
            uint64_t PageFrameNumber : 36;
            uint64_t Reserved2 : 4;
            uint64_t SoftwareWsIndex : 11;
            uint64_t NoExecute : 1;
        };
    };

    uint64_t GetPhysicalAddress() const {
        return PageFrameNumber << 12;
    }

    bool IsValid() const {
        return Present != 0;
    }

    bool IsLargePage() const {
        return LargePage != 0;
    }
};

#pragma pack(pop)

typedef NTSTATUS(NTAPI* pNtLoadDriver)(PUNICODE_STRING DriverServiceName);
typedef NTSTATUS(NTAPI* pNtUnloadDriver)(PUNICODE_STRING DriverServiceName);
typedef VOID(NTAPI* pRtlInitUnicodeString)(PUNICODE_STRING DestinationString, PCWSTR SourceString);
typedef NTSTATUS(NTAPI* pRtlAdjustPrivilege)(ULONG Privilege, BOOLEAN Enable, BOOLEAN CurrentThread, PULONG WasEnabled);
typedef NTSTATUS(NTAPI* pNtQuerySystemInformation)(SYSTEM_INFORMATION_CLASS SystemInformationClass, PVOID SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength);

#pragma pack(push, 1)

struct IMAGE_RELOC {
    uint16_t Offset : 12;
    uint16_t Type : 4;
};

#pragma pack(pop)

#define IMAGE_REL_BASED_ABSOLUTE    0
#define IMAGE_REL_BASED_HIGH        1
#define IMAGE_REL_BASED_LOW         2
#define IMAGE_REL_BASED_HIGHLOW     3
#define IMAGE_REL_BASED_HIGHADJ     4
#define IMAGE_REL_BASED_DIR64       10

#define PAGE_SIZE 0x1000
#define PAGE_ALIGN(addr) ((addr) & ~(PAGE_SIZE - 1))
#define PAGE_OFFSET(addr) ((addr) & (PAGE_SIZE - 1))

#define PML4_INDEX(va) (((va) >> 39) & 0x1FF)
#define PDPT_INDEX(va) (((va) >> 30) & 0x1FF)
#define PD_INDEX(va)   (((va) >> 21) & 0x1FF)
#define PT_INDEX(va)   (((va) >> 12) & 0x1FF)

static inline bool rr_mapper_log_enabled() {
    static LONG cached = -1;
    LONG v = InterlockedCompareExchange(&cached, -1, -1);
    if (v < 0) {
        char buf[8] = {};
        v = GetEnvironmentVariableA("RR_LOG", buf, (DWORD)sizeof(buf)) > 0 ? 1 : 0;
        InterlockedExchange(&cached, v);
    }
    return v != 0;
}

#ifdef STEALTH_BUILD
    #define LOG_INFO(fmt, ...) ((void)0)
    #define LOG_ERROR(fmt, ...) ((void)0)
    #define LOG_DEBUG(fmt, ...) ((void)0)
#else
    #define LOG_INFO(fmt, ...) do { if (rr_mapper_log_enabled()) printf("[+] " fmt "\n", ##__VA_ARGS__); } while (0)
    #define LOG_ERROR(fmt, ...) do { if (rr_mapper_log_enabled()) printf("[!] " fmt "\n", ##__VA_ARGS__); } while (0)
    #define LOG_DEBUG(fmt, ...) do { if (rr_mapper_log_enabled()) printf("[*] " fmt "\n", ##__VA_ARGS__); } while (0)
#endif

#define PA_MASK 0x000FFFFFFFFFF000ULL
#define PTE_LARGE (1ULL << 7)
#define PTE_NX    (1ULL << 63)
