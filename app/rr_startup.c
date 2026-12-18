#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "memory/rr_mem.h"
#include "rr_startup.h"

extern int rr_startup_embedded_driver(void);

static wchar_t exe_directory[32768];
static FILE* status_file;
static int status_console;
static RR_STATUS_SINK status_sink;

void rr_status_set_sink(RR_STATUS_SINK sink) {
    status_sink = sink;
}

void rr_status_open(void) {
    DWORD length = GetModuleFileNameW(NULL, exe_directory, _countof(exe_directory));
    wchar_t* slash = length && length < _countof(exe_directory) ? wcsrchr(exe_directory, L'\\') : NULL;
    if (!slash) {
        exe_directory[0] = 0;
        return;
    }
    slash[1] = 0;

    if (AttachConsole(ATTACH_PARENT_PROCESS) || GetLastError() == ERROR_ACCESS_DENIED)
        status_console = freopen("CONOUT$", "w", stdout) != NULL;
    else if (GetStdHandle(STD_OUTPUT_HANDLE) != INVALID_HANDLE_VALUE && GetStdHandle(STD_OUTPUT_HANDLE) != NULL)
        status_console = 1;

    char dbg[8] = {0};
    if (GetEnvironmentVariableA("RR_LOG", dbg, (DWORD)sizeof(dbg)) > 0) {
        wchar_t path[_countof(exe_directory)];
        if (swprintf_s(path, _countof(path), L"%lshost.log", exe_directory) > 0)
            status_file = _wfopen(path, L"w");
    }
}

void rr_status(const char* format, ...) {
    if (!status_console && !status_file && !status_sink) return;
    SYSTEMTIME now;
    GetLocalTime(&now);
    char message[2048];
    va_list args;
    va_start(args, format);
    _vsnprintf_s(message, sizeof(message), _TRUNCATE, format, args);
    va_end(args);
    char line[2200];
    snprintf(line, sizeof(line), "[%02u:%02u:%02u] %s",
             (unsigned)now.wHour, (unsigned)now.wMinute, (unsigned)now.wSecond, message);
    if (status_sink) status_sink(line);
    if (status_console || status_file) {
        char host_line[2260];
        snprintf(host_line, sizeof(host_line), "[host] [ %04u-%02u-%02u ] [ %02u:%02u:%02u ] > %s\n",
                 (unsigned)now.wYear, (unsigned)now.wMonth, (unsigned)now.wDay,
                 (unsigned)now.wHour, (unsigned)now.wMinute, (unsigned)now.wSecond, message);
        if (status_console) {
            fputs(host_line, stdout);
            fflush(stdout);
        }
        if (status_file) {
            fputs(host_line, status_file);
            fflush(status_file);
        }
    }
}

static void read_mapper_output(HANDLE pipe) {
    char chunk[2048], line[1024];
    DWORD received;
    size_t length = 0;
    while (ReadFile(pipe, chunk, sizeof(chunk), &received, NULL) && received) {
        for (DWORD i = 0; i < received; ++i) {
            const char c = chunk[i];
            if (c == '\n') {
                line[length] = 0;
                if (length && line[0] != '=') rr_status("%s", line);
                length = 0;
            } else if (c != '\r' && length < sizeof(line) - 1) {
                line[length++] = c;
            }
        }
    }
    if (length) {
        line[length] = 0;
        rr_status("%s", line);
    }
}

static int file_exists_w(const wchar_t* path) {
    DWORD attr = GetFileAttributesW(path);
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

static int resolve_driver_assets(wchar_t* mapper_out, size_t mapper_cap,
                                 wchar_t* sys_out, size_t sys_cap,
                                 wchar_t* lnv_out, size_t lnv_cap,
                                 int* use_lnv) {
    (void)mapper_out; (void)mapper_cap; (void)sys_out; (void)sys_cap;
    (void)lnv_out; (void)lnv_cap; (void)use_lnv;
    return 0;
}

static int run_mapper(const wchar_t* mapper, const wchar_t* sys_path, const wchar_t* lnv_path, int use_lnv) {
    wchar_t command[32768];
    int ok_fmt = use_lnv
        ? swprintf_s(command, _countof(command), L"\"%ls\" \"%ls\" \"%ls\"", mapper, sys_path, lnv_path)
        : swprintf_s(command, _countof(command), L"\"%ls\" \"%ls\"", mapper, sys_path);
    if (ok_fmt < 0) {
        rr_status("Mapper command line too long.");
        return 0;
    }

    wchar_t workdir[32768];
    wcsncpy_s(workdir, _countof(workdir), mapper, _TRUNCATE);
    wchar_t* slash = wcsrchr(workdir, L'\\');
    if (slash) slash[1] = 0;
    else wcsncpy_s(workdir, _countof(workdir), exe_directory, _TRUNCATE);

    SECURITY_ATTRIBUTES inherit = { sizeof(inherit), NULL, TRUE };
    HANDLE reader = NULL, writer = NULL;
    if (!CreatePipe(&reader, &writer, &inherit, 0)) {
        rr_status("Could not capture mapper output (Win32 %lu).", GetLastError());
        return 0;
    }
    HANDLE input = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               &inherit, OPEN_EXISTING, 0, NULL);
    STARTUPINFOW startup = {0};
    PROCESS_INFORMATION process = {0};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = input;
    startup.hStdOutput = startup.hStdError = writer;
    BOOL started = input != INVALID_HANDLE_VALUE && SetHandleInformation(reader, HANDLE_FLAG_INHERIT, 0) &&
        CreateProcessW(mapper, command, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL,
                       workdir[0] ? workdir : NULL, &startup, &process);
    DWORD error = started ? ERROR_SUCCESS : GetLastError();
    CloseHandle(writer);
    if (input != INVALID_HANDLE_VALUE) CloseHandle(input);
    if (!started) {
        CloseHandle(reader);
        rr_status("Could not launch mapper (Win32 %lu).", error);
        return 0;
    }
    CloseHandle(process.hThread);
    read_mapper_output(reader);
    CloseHandle(reader);
    DWORD code = 1;
    if (WaitForSingleObject(process.hProcess, INFINITE) != WAIT_OBJECT_0 ||
        !GetExitCodeProcess(process.hProcess, &code)) code = 1;
    CloseHandle(process.hProcess);
    if (code) rr_status("Mapping failed (mapper exit %lu).", code);
    return code == 0;
}

static int wait_for_driver(void) {
    for (int attempt = 0; attempt < 40; ++attempt) {
        if (rr_drv_probe()) {
            rr_status("Helper transport active.");
            return 1;
        }
        Sleep(250);
    }
    rr_status("Helper transport timed out.");
    return 0;
}

int rr_startup_driver(void) {
    HANDLE lock = CreateMutexW(NULL, FALSE, L"Local\\DxgiSvcHostLock");
    if (!lock) {
        rr_status("Could not create mapper lock (Win32 %lu).", GetLastError());
        return 0;
    }
    DWORD wait = WaitForSingleObject(lock, 0);
    if (wait == WAIT_TIMEOUT) {
        rr_status("Waiting for another launch to finish its driver check...");
        wait = WaitForSingleObject(lock, INFINITE);
    }
    if (wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED) {
        rr_status("Could not acquire the mapper lock.");
        CloseHandle(lock);
        return 0;
    }

    rr_status("Checking helper driver...");
    int ready = rr_drv_probe();
    if (ready) {
        rr_status("Helper driver active.");
    } else if (rr_startup_embedded_driver()) {
        ready = wait_for_driver();
    } else {
        static wchar_t mapper[32768];
        static wchar_t sys_path[32768];
        static wchar_t lnv_path[32768];
        int use_lnv = 0;
        if (resolve_driver_assets(mapper, _countof(mapper), sys_path, _countof(sys_path),
                                  lnv_path, _countof(lnv_path), &use_lnv)) {
            if (run_mapper(mapper, sys_path, lnv_path, use_lnv)) ready = wait_for_driver();
        }
    }

    ReleaseMutex(lock);
    CloseHandle(lock);
    return ready;
}
