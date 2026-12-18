#pragma once
// ---------------------------------------------------------------------------
// rwh_identity.h — SHARED by the kernel driver and the usermode client.
//
// Change the seed constants to rotate, per build:
//   - device / symbolic-link / driver object names
//   - every IOCTL control code
//   - the kernel pool tag
//
// Both sides MUST compile an identical copy of this file. A mismatch means
// the client knocks on a device that does not exist and sends codes the
// driver does not recognise.
// ---------------------------------------------------------------------------
#include <cstdint>

namespace rwh_id {

constexpr std::uint64_t mix(std::uint64_t x) {
    x += 0x9E3779B97F4A7C15ull;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}

constexpr std::uint64_t seed() {
    std::uint64_t s = 0x243F6A8885A308D3ull;
    s = mix(s ^ 0xA1B2C3D4E5F60718ull);
    s = mix(s ^ 0x0F1E2D3C4B5A6978ull);
    s = mix(s ^ 0xDEADBEEFCAFEBABEull);
    return s;
}

// Distinct IOCTL function codes, one 0x40 slot apart so they never collide.
constexpr unsigned long fn_code(unsigned k) {
    return 0x100ul + (unsigned long)k * 0x40ul +
           (unsigned long)(mix(seed() ^ (0x5100ull + k)) % 0x30ull);
}

inline constexpr unsigned long fn_base    = fn_code(0);
inline constexpr unsigned long fn_cr3     = fn_code(1);
inline constexpr unsigned long fn_read    = fn_code(2);
inline constexpr unsigned long fn_write   = fn_code(3);
inline constexpr unsigned long fn_pattern = fn_code(4);
inline constexpr unsigned long fn_module  = fn_code(5);
inline constexpr unsigned long fn_mouse   = fn_code(6);
inline constexpr unsigned long fn_strip   = fn_code(7);
inline constexpr unsigned long fn_patch   = fn_code(8);

// Four printable characters, deterministic per build.
constexpr unsigned long pool_tag() {
    std::uint64_t h = mix(seed() ^ 0x504F4F4Cull); // 'POOL'
    constexpr char set[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    unsigned long t = 0;
    for (int i = 0; i < 4; ++i)
        t |= (unsigned long)(unsigned char)set[(h >> (i * 8)) % 26] << (i * 8);
    return t;
}

// 8 uppercase hex characters used as the device/driver name suffix.
inline void suffix8(char out[9]) {
    std::uint64_t v = mix(seed() ^ 0x44455649ull); // 'DEVI'
    for (int i = 0; i < 8; ++i) {
        unsigned d = (unsigned)((v >> (28 - 4 * i)) & 0xFull);
        out[i] = (char)(d < 10 ? ('0' + d) : ('A' + d - 10));
    }
    out[8] = '\0';
}

} // namespace rwh_id
