#pragma once
/* Usermode shared-memory client for CoreDrv.sys (driver/drv_proto.h). */
#include <windows.h>
#include <cstring>
#include "drv_proto.h"

class DrvClient {
public:
    ~DrvClient() { Close(); }

    bool Open() {
        Close();
        wchar_t name[80]{};
        drv_decode_section_name(reinterpret_cast<uint16_t*>(name), 0);
        map_ = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, name);
        if (!map_) {
            SecureZeroMemory(name, sizeof(name));
            return false;
        }

        shm_ = static_cast<DRV_SHM*>(
            MapViewOfFile(map_, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(DRV_SHM)));
        if (!shm_) {
            CloseHandle(map_);
            map_ = nullptr;
            SecureZeroMemory(name, sizeof(name));
            return false;
        }

        const uint32_t xmask = drv_session_xor(0);
        const uint32_t ver = shm_->version ^ xmask;
        if (shm_->magic != static_cast<int32_t>(drv_session_magic(0))) {
            Close();
            SecureZeroMemory(name, sizeof(name));
            return false;
        }
        if (ver != DRV_VERSION) {
            const bool old_core = (ver >= 10u && ver < DRV_VERSION);
            if (old_core) {
                Send(DRV_OP_UNLOAD, nullptr, 0, nullptr, 0);
            }
            Close();
            if (old_core) {
                /* Wait for exiting CoreDrv worker to finish closing its section object before remap */
                for (int i = 0; i < 25; ++i) {
                    Sleep(100);
                    HANDLE chk = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, name);
                    if (!chk) break;
                    CloseHandle(chk);
                }
            }
            SecureZeroMemory(name, sizeof(name));
            return false;
        }
        SecureZeroMemory(name, sizeof(name));
        /* Mapped view retains a kernel VAD object ref; drop user Section handle immediately. */
        CloseHandle(map_);
        map_ = nullptr;
        return true;
    }

    void Close() {
        if (shm_) {
            UnmapViewOfFile(shm_);
            shm_ = nullptr;
        }
        if (map_) {
            CloseHandle(map_);
            map_ = nullptr;
        }
    }

    bool Live() const {
        return shm_ && shm_->magic == static_cast<int32_t>(drv_session_magic(0));
    }

    bool Send(uint32_t op, const void* in_buf, uint32_t in_len,
              void* out_buf, uint32_t out_cap, uint32_t* handled_out = nullptr) {
        if (!shm_ || in_len > DRV_MAX_XFER) return false;

        const ULONGLONG t0 = GetTickCount64();
        const ULONGLONG deadline = t0 + 15000ULL;
        uint32_t spin = 0;
        while (InterlockedCompareExchange(reinterpret_cast<volatile LONG*>(&shm_->seq), 0, 0) !=
               InterlockedCompareExchange(reinterpret_cast<volatile LONG*>(&shm_->seq_out), 0, 0)) {
            YieldProcessor();
            if (++spin >= 2048u) {
                spin = 0;
                const ULONGLONG now = GetTickCount64();
                if (now > deadline) return false;
                if (now - t0 > 1ULL) Sleep(0);
            }
        }

        const uint32_t xmask = drv_session_xor(0);
        const uint32_t next_seq = static_cast<uint32_t>(shm_->seq + 1);
        if (in_buf && in_len) {
            std::memcpy(shm_->data, in_buf, in_len);
            drv_xor_payload(shm_->data, in_len, xmask, next_seq);
        }
        shm_->op = op ^ xmask;
        shm_->in_len = in_len ^ xmask;
        shm_->out_len = out_cap ^ xmask;
        shm_->handled = xmask;
        shm_->status = static_cast<int32_t>(xmask);
        MemoryBarrier();

        const LONG target = InterlockedIncrement(reinterpret_cast<volatile LONG*>(&shm_->seq));
        spin = 0;
        while (InterlockedCompareExchange(reinterpret_cast<volatile LONG*>(&shm_->seq_out), 0, 0) != target) {
            YieldProcessor();
            if (++spin >= 2048u) {
                spin = 0;
                const ULONGLONG now = GetTickCount64();
                if (now > deadline) return false;
                if (now - t0 > 1ULL) Sleep(0);
            }
        }
        MemoryBarrier();

        const uint32_t real_handled = shm_->handled ^ xmask;
        if (handled_out) *handled_out = real_handled;
        const int32_t real_status = static_cast<int32_t>(static_cast<uint32_t>(shm_->status) ^ xmask);
        const uint32_t valid_out = (real_handled <= DRV_MAX_XFER) ? real_handled : 0u;
        const uint32_t copy_n = (valid_out < out_cap) ? valid_out : out_cap;
        if (real_status >= 0 && out_buf && copy_n) {
            drv_xor_payload(shm_->data, valid_out, xmask, static_cast<uint32_t>(target) ^ 0xA5A55A5Au);
            std::memcpy(out_buf, shm_->data, copy_n);
        }
        const uint32_t wipe_n = (in_len > valid_out) ? in_len : valid_out;
        if (wipe_n) SecureZeroMemory(shm_->data, wipe_n);
        shm_->op = 0;
        shm_->in_len = 0;
        shm_->out_len = 0;
        shm_->handled = 0;
        shm_->status = 0;
        return real_status >= 0;
    }

    uint8_t* RawData() { return shm_ ? shm_->data : nullptr; }

    void Scrub(uint32_t len) {
        if (!shm_ || !len) return;
        const uint32_t n = (len <= DRV_MAX_XFER) ? len : DRV_MAX_XFER;
        SecureZeroMemory(shm_->data, n);
    }

    bool SendInPlace(uint32_t op, uint32_t in_len, uint32_t out_cap, uint32_t* handled_out = nullptr) {
        if (!shm_ || in_len > DRV_MAX_XFER) return false;

        const ULONGLONG t0 = GetTickCount64();
        const ULONGLONG deadline = t0 + 15000ULL;
        uint32_t spin = 0;
        while (InterlockedCompareExchange(reinterpret_cast<volatile LONG*>(&shm_->seq), 0, 0) !=
               InterlockedCompareExchange(reinterpret_cast<volatile LONG*>(&shm_->seq_out), 0, 0)) {
            YieldProcessor();
            if (++spin >= 2048u) {
                spin = 0;
                const ULONGLONG now = GetTickCount64();
                if (now > deadline) return false;
                if (now - t0 > 1ULL) Sleep(0);
            }
        }

        const uint32_t xmask = drv_session_xor(0);
        const uint32_t next_seq = static_cast<uint32_t>(shm_->seq + 1);
        if (in_len) {
            drv_xor_payload(shm_->data, in_len, xmask, next_seq);
        }
        shm_->op = op ^ xmask;
        shm_->in_len = in_len ^ xmask;
        shm_->out_len = out_cap ^ xmask;
        shm_->handled = xmask;
        shm_->status = static_cast<int32_t>(xmask);
        MemoryBarrier();

        const LONG target = InterlockedIncrement(reinterpret_cast<volatile LONG*>(&shm_->seq));
        spin = 0;
        while (InterlockedCompareExchange(reinterpret_cast<volatile LONG*>(&shm_->seq_out), 0, 0) != target) {
            YieldProcessor();
            if (++spin >= 2048u) {
                spin = 0;
                const ULONGLONG now = GetTickCount64();
                if (now > deadline) return false;
                if (now - t0 > 1ULL) Sleep(0);
            }
        }
        MemoryBarrier();

        const uint32_t real_handled = shm_->handled ^ xmask;
        if (handled_out) *handled_out = real_handled;
        const int32_t real_status = static_cast<int32_t>(static_cast<uint32_t>(shm_->status) ^ xmask);
        const uint32_t valid_out = (real_handled <= DRV_MAX_XFER) ? real_handled : 0u;
        if (real_status >= 0 && out_cap && valid_out) {
            drv_xor_payload(shm_->data, valid_out, xmask, static_cast<uint32_t>(target) ^ 0xA5A55A5Au);
        } else {
            const uint32_t wipe_n = (in_len > valid_out) ? in_len : valid_out;
            if (wipe_n) SecureZeroMemory(shm_->data, wipe_n);
        }
        shm_->op = 0;
        shm_->in_len = 0;
        shm_->out_len = 0;
        shm_->handled = 0;
        shm_->status = 0;
        return real_status >= 0;
    }

private:
    HANDLE   map_ = nullptr;
    DRV_SHM* shm_ = nullptr;
};
