#pragma once

#include <cstdint>
#include <cstddef>

#ifdef MAPPER_LIB_EXPORTS
  #define MAPPER_API extern "C" __declspec(dllexport)
#else
  #define MAPPER_API extern "C"
#endif

enum MapperStatus {
  MAPPER_OK                    = 0,
  MAPPER_ERR_INIT_FAILED       = 1,
  MAPPER_ERR_DRIVER_LOAD       = 2,
  MAPPER_ERR_PROCESS_NOT_FOUND = 3,
  MAPPER_ERR_READ_FAILED       = 4,
  MAPPER_ERR_WRITE_FAILED      = 5,
  MAPPER_ERR_NOT_INITIALIZED   = 6,
  MAPPER_ERR_MAP_FAILED        = 7,
};

MAPPER_API int MapperInit(const wchar_t* driverPath);

MAPPER_API int MapperCleanup();

MAPPER_API uint64_t MapperMapDriver(const char* sysPath);

MAPPER_API uint64_t MapperMapDriverFromMemory(const uint8_t* data, size_t size);

MAPPER_API int      MapperFreeKernelImage(uint64_t kernelBase);

MAPPER_API int      MapperKernelRead(uint64_t addr, void* buf, size_t size);
MAPPER_API int      MapperKernelWrite(uint64_t addr, const void* buf, size_t size);
MAPPER_API uint64_t MapperGetNtoskrnlBase();
MAPPER_API uint64_t MapperGetKernelExport(const char* name);

MAPPER_API int      MapperProcessRead(uint32_t pid, uint64_t addr, void* buf, size_t size);
MAPPER_API int      MapperProcessWrite(uint32_t pid, uint64_t addr, const void* buf, size_t size);
MAPPER_API uint32_t MapperFindProcess(const wchar_t* name);
MAPPER_API uint64_t MapperGetModuleBase(uint32_t pid, const wchar_t* moduleName);
