#pragma once
#include "structures.h"
#include <algorithm>
#include <stdexcept>
#include <string>

// A nonzero tag stores the actual length and the hexadecimal digit. Zero
// denotes an absent side, so even a run of zeroes has a nonzero tag.
namespace runs {
constexpr int method = 3;
constexpr unsigned minimum = 10;

__host__ __device__ inline int category(unsigned digit) {
    if (digit <= 3) return int(digit);
    if (digit == 6) return 4;
    if (digit == 8) return 5;
    return digit >= 10 && digit <= 15 ? int(digit) - 4 : -1;
}

__host__ __device__ inline unsigned tag(unsigned digit, unsigned length) {
    return (length << 4) | digit;
}

__host__ __device__ inline unsigned eligible(unsigned t, bool suffix, uint32_t full) {
    if (!t) return 0;
    unsigned length = t >> 4;
    if (length != minimum) return length;
    int index = category(t & 15);
    if (index < 0 || (full & (1u << (index + (suffix ? 12 : 0))))) return 0;
    return length;
}

struct Match {
    unsigned prefix, suffix;
    // Both tags fit in a positive signed 32-bit score slot, including length 40.
    __host__ __device__ int packed() const { return int((prefix << 10) | suffix); }
    __host__ __device__ bool wanted(uint32_t full) const {
        return eligible(prefix, false, full) || eligible(suffix, true, full);
    }
};

// Inspect an already-computed address. The common case ends at the outer
// word. Examine the remaining digits only when the first ten agree.
__host__ __device__ inline unsigned edge(Address a, bool suffix) {
    const uint32_t outer = suffix ? a.e : a.a;
    const unsigned digit = outer & 15u;
    const uint32_t repeated = digit * 0x11111111u;
    if (outer != repeated || category(digit) < 0) return 0;
    const uint32_t adjacent = suffix ? a.d : a.b;
    if ((adjacent ^ repeated) & (suffix ? 0xffu : 0xff000000u)) return 0;
    unsigned n = minimum;
    for (; n < 40; ++n) {
        const unsigned pos = suffix ? 39 - n : n;
        const uint32_t word = pos < 8 ? a.a : pos < 16 ? a.b : pos < 24 ? a.c : pos < 32 ? a.d : a.e;
        if (((word >> (4 * (7 - pos % 8))) & 15u) != digit) break;
    }
    return tag(digit, n);
}

__host__ __device__ inline Match classify(Address a) {
    return {edge(a, false), edge(a, true)};
}

// The raw count remains unmodified for overflow reporting. Do not transfer
// unused slots or stale records when the device has no matches.
template<class Copy>
inline void read_batch(uint64_t* buffer, size_t capacity, Copy copy) {
    copy(0, 2);
    const auto count = std::min<uint64_t>(buffer[0], capacity);
    if (!count) return;
    for (size_t field = 0; field < 3; ++field) copy(2 + field * capacity, count);
}

// Intentionally separate from the device word comparisons. The caller
// supplies the full CPU-recomputed address, without the 0x marker.
inline Match check_hex(const std::string& text) {
    if (text.size() != 40) throw std::invalid_argument("expected 40 address digits");
    unsigned digits[40];
    for (unsigned i = 0; i < 40; ++i) {
        char c = text[i];
        if (c >= 'A' && c <= 'F') c += 'a' - 'A';
        if (c >= '0' && c <= '9') digits[i] = c - '0';
        else if (c >= 'a' && c <= 'f') digits[i] = c - 'a' + 10;
        else throw std::invalid_argument("invalid address digit");
    }
    auto span = [&](bool suffix) {
        const unsigned d = digits[suffix ? 39 : 0];
        if (category(d) < 0) return 0u;
        unsigned n = 1;
        while (n < 40 && digits[suffix ? 39 - n : n] == d) ++n;
        return n >= minimum ? tag(d, n) : 0u;
    };
    return {span(false), span(true)};
}

inline std::string labels(Match hit) {
    std::string result;
    auto add = [&](char side, unsigned t) {
        if (!t) return;
        if (!result.empty()) result += ',';
        result += side;
        result += ':';
        result += "0123456789ABCDEF"[t & 15];
        result += ':';
        result += std::to_string(t >> 4);
    };
    add('P', hit.prefix);
    add('S', hit.suffix);
    return result;
}

// One winner per base across all received batches. Prefer the longer
// eligible edge, then the other edge, then the smaller full address.
struct Winner {
    unsigned rank = 0;
    std::string address, classes;
    _uint256 tweak{};
    bool negated = false;
    int device = 0;

    void consider(const std::string& hex, int packed, uint32_t full, const _uint256& value,
                  bool inv, int id) {
        auto hit = check_hex(hex);
        if (!hit.wanted(full) || hit.packed() != packed)
            throw std::invalid_argument("run classification mismatch");
        auto p = eligible(hit.prefix, false, full);
        auto s = eligible(hit.suffix, true, full);
        unsigned next = std::max(p, s) * 41 + std::min(p, s);
        if (next < rank || (next == rank && hex >= address)) return;
        rank = next;
        address = hex;
        classes = labels(hit);
        tweak = value;
        negated = inv;
        device = id;
    }
};
} // namespace runs
