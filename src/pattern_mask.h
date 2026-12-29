#pragma once
#include "structures.h"
#include <string>
#include <stdexcept>

struct PatternMask {
    uint32_t mask[5];
    uint32_t target[5];
};
// CLI already normalizes/validates hex. Keep this helper defensive and testable.
inline PatternMask make_pattern_mask(const std::string& prefix, const std::string& suffix) {
    if(prefix.size()+suffix.size()>40) throw std::invalid_argument("pattern too long");
    PatternMask p{};
    auto put=[&](size_t pos,char c) {
        int nibble=(c>='0'&&c<='9')?c-'0':(c>='a'&&c<='f')?c-'a'+10:-1;
        if(nibble<0) throw std::invalid_argument("invalid pattern character");
        unsigned shift=static_cast<unsigned>((7-pos%8)*4);
        p.mask[pos/8]|=0xFu<<shift;
        p.target[pos/8]|=static_cast<uint32_t>(nibble)<<shift;
    };
    for(size_t i=0;i<prefix.size();++i) put(i,prefix[i]);
    for(size_t i=0;i<suffix.size();++i) put(40-suffix.size()+i,suffix[i]);
    return p;
}
__host__ __device__ inline bool matches_pattern(Address a,const PatternMask& p) {
    return (a.a&p.mask[0])==p.target[0] &&
           (a.b&p.mask[1])==p.target[1] &&
           (a.c&p.mask[2])==p.target[2] &&
           (a.d&p.mask[3])==p.target[3] &&
           (a.e&p.mask[4])==p.target[4];
}
