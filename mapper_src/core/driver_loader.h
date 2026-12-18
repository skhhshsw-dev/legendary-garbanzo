#pragma once

#include "definitions.h"
#include <string>

class DriverLoader {
public:

    static bool Load(const std::wstring& driverPath);

    static void Unload();

    static bool IsLoaded();

    static HANDLE GetDeviceHandle();
    static void GetLastUnloadedInfo(uint64_t* startOut, uint64_t* endOut, std::wstring* nameOut);

private:
    static bool LoadNtFunctions();
    static bool EnableLoadDriverPrivilege();
    static bool CreateDriverService(const std::wstring& driverPath);
    static void DeleteDriverService();
    static bool LoadDriverInternal();
    static void UnloadDriverInternal();
    static bool OpenDevice();
    static void CloseDevice();

    static HANDLE hDevice;
    static bool driverLoaded;
    static bool serviceCreated;
    static std::wstring s_serviceName;
    static std::wstring s_serviceRegPath;
    static std::wstring s_loadedFileName;
    static std::wstring s_tempDriverPath;
    static uint32_t s_loadedTimeStamp;
    static uint64_t s_lastStart;
    static uint64_t s_lastEnd;
    static std::wstring s_lastName;

    static pNtLoadDriver NtLoadDriver;
    static pNtUnloadDriver NtUnloadDriver;
    static pRtlInitUnicodeString RtlInitUnicodeString;
    static pRtlAdjustPrivilege RtlAdjustPrivilege;
};
