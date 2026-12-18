#pragma once
// ---------------------------------------------------------------------------
// rwh_mailbox.h — SHARED by the kernel driver and every usermode client.
//
// Transport: one named section, one packed struct, one sequence counter. No
// device object, no symbolic link, no IRP, no dedicated driver thread.
//
//   client: writes request into data[], sets code/inLen/outLen, seq++
//   driver: KTIMER -> KDPC notices seq != seq_out -> queues a system work item
//           -> IoControl::Execute(code, data, inLen, outLen) -> seq_out = seq
//
// data[] carries the *same* request structs the IOCTL path uses, so a client
// migrates by replacing DeviceIoControl() with MailboxSend(), nothing else.
//
// The section name and the request codes both come from rwh_identity.h, so a
// seed change renames everything at once.
// ---------------------------------------------------------------------------
#include "rwh_identity.h"

namespace rwh_mbx
{
    constexpr long kMagic = 0x424D4252; // 'RBMB'
    constexpr unsigned kXfer = 0x40000; // 256 KiB, max request/response
    constexpr unsigned kVersion = 1;

    struct Msg
    {
        volatile long magic;
        volatile long seq;
        volatile long seq_out;
        unsigned int version;
        unsigned int key;    // runtime key, driver stamps it at load
        unsigned int pid;    // requester pid: READ/WRITE need the caller context
                             // they were written for, and a work item has none
        unsigned int code;   // one of the *_code IOCTL values
        unsigned int inLen;
        unsigned int outLen;
        unsigned int handled; // out: bytes the driver produced
        long status;          // out: NTSTATUS
        unsigned int reserved;
        unsigned char data[kXfer];
    };

    inline void suffix(wchar_t out[9])
    {
        char s[9];
        rwh_id::suffix8(s);
        for (int i = 0; i < 9; ++i) out[i] = (wchar_t)(unsigned char)s[i];
    }

    // kernel side: \BaseNamedObjects\Mbx<8hex>
    inline void kernel_name(wchar_t out[64])
    {
        wchar_t sfx[9];
        int i = 0;
        suffix(sfx);
        const wchar_t* p = L"\\BaseNamedObjects\\Mbx";
        while (*p) out[i++] = *p++;
        for (int j = 0; j < 8; ++j) out[i++] = sfx[j];
        out[i] = 0;
    }

    // usermode side: Global\Mbx<8hex>
    inline void user_name(wchar_t out[64])
    {
        wchar_t sfx[9];
        int i = 0;
        suffix(sfx);
        const wchar_t* p = L"Global\\Mbx";
        while (*p) out[i++] = *p++;
        for (int j = 0; j < 8; ++j) out[i++] = sfx[j];
        out[i] = 0;
    }
} // namespace rwh_mbx
