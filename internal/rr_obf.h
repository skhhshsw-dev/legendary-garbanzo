/* rr_obf.h - Compile-time XOR string wrapper + PE EAT FNV-1a export resolver. */
#ifndef RR_OBF_H
#define RR_OBF_H

#include <windows.h>
#include <stdint.h>
#include <stddef.h>

namespace rr_obf {

template<size_t N, uint32_t Seed>
struct EncStrA {
    char buf[N];
    constexpr EncStrA(const char (&lit)[N]) : buf{} {
        for (size_t i = 0; i < N; ++i) {
            const uint8_t k = static_cast<uint8_t>(((Seed >> ((i & 3) * 8)) + (i * 43u) + 0x5Au) & 0xFFu);
            buf[i] = static_cast<char>(static_cast<uint8_t>(lit[i]) ^ k);
        }
    }
};

static __declspec(noinline) uint8_t obf_rt_zero_a(void) {
    static volatile uint8_t z = 0;
    return z;
}

template<size_t N, uint32_t Seed>
struct DecStrA {
    char buf[N];
    __forceinline DecStrA(const EncStrA<N, Seed>& enc) {
        const volatile char* src = enc.buf;
        const uint8_t z = obf_rt_zero_a();
        for (size_t i = 0; i < N; ++i) {
            const uint8_t k = static_cast<uint8_t>((((Seed >> ((i & 3) * 8)) + (i * 43u) + 0x5Au) & 0xFFu) ^ z);
            buf[i] = static_cast<char>(static_cast<uint8_t>(src[i]) ^ k);
        }
    }
    __forceinline ~DecStrA() {
        volatile char* p = buf;
        for (size_t i = 0; i < N; ++i) p[i] = 0;
    }
    __forceinline const char* c_str() const { return buf; }
};

template<size_t N, uint32_t Seed>
__forceinline DecStrA<N, Seed> decode(const EncStrA<N, Seed>& enc) {
    return DecStrA<N, Seed>(enc);
}

template<size_t N, uint32_t Seed>
struct EncStrW {
    wchar_t buf[N];
    constexpr EncStrW(const wchar_t (&lit)[N]) : buf{} {
        for (size_t i = 0; i < N; ++i) {
            const uint16_t k = static_cast<uint16_t>(((Seed >> ((i & 1) * 16)) + (i * 73u) + 0xA55Au) & 0xFFFFu);
            buf[i] = static_cast<wchar_t>(static_cast<uint16_t>(lit[i]) ^ k);
        }
    }
};

template<size_t N, uint32_t Seed>
struct DecStrW {
    wchar_t buf[N];
    __forceinline DecStrW(const EncStrW<N, Seed>& enc) {
        const volatile wchar_t* src = enc.buf;
        const uint16_t z = static_cast<uint16_t>(obf_rt_zero_a());
        for (size_t i = 0; i < N; ++i) {
            const uint16_t k = static_cast<uint16_t>((((Seed >> ((i & 1) * 16)) + (i * 73u) + 0xA55Au) & 0xFFFFu) ^ z);
            buf[i] = static_cast<wchar_t>(static_cast<uint16_t>(src[i]) ^ k);
        }
    }
    __forceinline ~DecStrW() {
        volatile wchar_t* p = buf;
        for (size_t i = 0; i < N; ++i) p[i] = 0;
    }
    __forceinline const wchar_t* c_str() const { return buf; }
};

template<size_t N, uint32_t Seed>
__forceinline DecStrW<N, Seed> decode_w(const EncStrW<N, Seed>& enc) {
    return DecStrW<N, Seed>(enc);
}

static __forceinline uint64_t fnv1a_cstr(const char* s) {
    uint64_t h = 14695981039346656037ULL;
    for (; *s; ++s) {
        h ^= static_cast<uint8_t>(*s);
        h *= 1099511628211ULL;
    }
    return h;
}

static constexpr uint64_t fnv1a_const(const char* s) {
    uint64_t h = 14695981039346656037ULL;
    for (; *s; ++s) {
        h ^= static_cast<uint8_t>(*s);
        h *= 1099511628211ULL;
    }
    return h;
}

static constexpr uint64_t fnv1a_lower_const(const char* s) {
    uint64_t h = 14695981039346656037ULL;
    for (; *s; ++s) {
        char c = *s;
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        h ^= static_cast<uint8_t>(c);
        h *= 1099511628211ULL;
    }
    return h;
}

static __forceinline void* proc_by_hash(HMODULE mod, uint64_t want_masked, uint64_t mask) {
    if (!mod) return NULL;
    const uint8_t* base = reinterpret_cast<const uint8_t*>(mod);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress || !dir.Size) return NULL;
    const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + dir.VirtualAddress);
    const uint32_t* names = reinterpret_cast<const uint32_t*>(base + exp->AddressOfNames);
    const uint16_t* ords = reinterpret_cast<const uint16_t*>(base + exp->AddressOfNameOrdinals);
    const uint32_t* funcs = reinterpret_cast<const uint32_t*>(base + exp->AddressOfFunctions);
    for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
        const char* nm = reinterpret_cast<const char*>(base + names[i]);
        if ((fnv1a_cstr(nm) ^ mask) == want_masked) {
            const uint32_t rva = funcs[ords[i]];
            if (rva >= dir.VirtualAddress && rva < dir.VirtualAddress + dir.Size)
                return NULL;
            return const_cast<uint8_t*>(base + rva);
        }
    }
    return NULL;
}

} /* namespace rr_obf */

#define SLTN_OBF_SEED(line) (static_cast<uint32_t>((line) * 2654435761u) ^ 0x9E3779B9u)
#define SLTN_STR(lit) ([&]() { \
    static constexpr ::rr_obf::EncStrA<sizeof(lit), SLTN_OBF_SEED(__LINE__)> _e(lit); \
    return ::rr_obf::decode(_e); \
}().c_str())
#define SLTN_WSTR(lit) ([&]() { \
    static constexpr ::rr_obf::EncStrW<sizeof(lit) / sizeof(wchar_t), SLTN_OBF_SEED(__LINE__)> _e(lit); \
    return ::rr_obf::decode_w(_e); \
}().c_str())

#endif /* RR_OBF_H */
