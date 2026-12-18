#pragma once
// ---------------------------------------------------------------------------
// mailbox_client.h — usermode side of the driver's device-less transport.
//
// Drop-in replacement for the DeviceIoControl call in your client:
//
//     BEFORE:  DeviceIoControl(hDrv, Read_code, &req, sizeof(req), &req, sizeof(req), &ret, 0)
//     AFTER:   MailboxClient mb;
//              if (!mb.Open()) { ...; }
//              mb.Send(Read_code, &req, sizeof(req), sizeof(req), &ret);
//
// Same request structs, same codes (rwh_identity.h), same semantics. The
// mailbox carries `handled` back for the calls that return data in the buffer.
// ---------------------------------------------------------------------------
#include <windows.h>

#include <cstring>
#include <string>

#include "rwh_identity.h"
#include "rwh_mailbox.h"

class MailboxClient
{
public:
    ~MailboxClient() { Close(); }

    bool Open()
    {
        Close();

        wchar_t name[64];
        rwh_mbx::user_name(name);

        map_ = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, name);
        if (!map_) return false;

        msg_ = (rwh_mbx::Msg*)MapViewOfFile(map_, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(rwh_mbx::Msg));
        if (!msg_) {
            CloseHandle(map_);
            map_ = nullptr;
            return false;
        }

        if (msg_->magic != rwh_mbx::kMagic || msg_->version != rwh_mbx::kVersion) {
            Close();
            return false;
        }
        return true;
    }

    void Close()
    {
        if (msg_) {
            UnmapViewOfFile(msg_);
            msg_ = nullptr;
        }
        if (map_) {
            CloseHandle(map_);
            map_ = nullptr;
        }
    }

    bool Live() const { return msg_ && msg_->magic == rwh_mbx::kMagic; }

    // Returns true only when the driver completed the request successfully.
    // `handled`, out: bytes the driver produced in data[] (0 for void calls).
    bool Send(unsigned long code, void* buf, unsigned inLen, unsigned outLen, unsigned* handled = nullptr)
    {
        if (!msg_) return false;
        if (inLen > rwh_mbx::kXfer) return false;

        // Wait out a request somebody else left in flight.
        const ULONGLONG deadline = GetTickCount64() + 2000;
        while ((LONG)msg_->seq != (LONG)msg_->seq_out) {
            YieldProcessor();
            if (GetTickCount64() > deadline) return false;
        }

        if (buf && inLen) std::memcpy(msg_->data, buf, inLen);
        msg_->pid = GetCurrentProcessId(); // READ/WRITE copy through this pid's address space
        msg_->code = code;
        msg_->inLen = inLen;
        msg_->outLen = outLen;
        msg_->handled = 0;
        msg_->status = 0;

        InterlockedIncrement((volatile LONG*)&msg_->seq);
        const LONG target = msg_->seq;

        while ((LONG)InterlockedCompareExchange((volatile LONG*)&msg_->seq_out, 0, 0) != target) {
            YieldProcessor();
            if (GetTickCount64() > deadline) return false;
        }

        if (handled) *handled = msg_->handled;
        if (msg_->status < 0) return false;
        if (buf && msg_->handled && msg_->handled <= rwh_mbx::kXfer)
            std::memcpy(buf, msg_->data, msg_->handled);
        return true;
    }

    // Convenience for the code/struct pairs used by this driver.
    template <typename T>
    bool Call(unsigned long code, T& req)
    {
        unsigned handled = 0;
        return Send(code, &req, (unsigned)sizeof(T), (unsigned)sizeof(T), &handled);
    }

private:
    HANDLE map_ = nullptr;
    rwh_mbx::Msg* msg_ = nullptr;
};
