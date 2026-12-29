#pragma once
#include "cpu_curve_math.h"
#include <string>
#include <stdexcept>

inline _uint256 parse_uint256_hex(const std::string& hex) {
    if (hex.size()!=64) throw std::invalid_argument("expected 32-byte hex coordinate");
    uint32_t words[8]{};
    for (size_t i=0; i<hex.size(); ++i) {
        char c=hex[i];
        int n=(c>='0'&&c<='9')?c-'0':(c>='a'&&c<='f')?c-'a'+10:-1;
        if (n<0) throw std::invalid_argument("invalid coordinate");
        words[i/8]=(words[i/8]<<4)|static_cast<uint32_t>(n);
    }
    return _uint256{words[0],words[1],words[2],words[3],words[4],words[5],words[6],words[7]};
}
inline bool on_curve(CurvePoint q) {
    if(gte_256(q.x,P)||gte_256(q.y,P)) return false;
    const auto x3=cpu_mul_256_mod_p(cpu_mul_256_mod_p(q.x,q.x),q.x);
    // y^2 - x^3 = 7 mod p
    return eqeq_256(cpu_sub_256_mod_p(cpu_mul_256_mod_p(q.y,q.y),x3), uint32_to_uint256(7));
}
inline CurvePoint parse_public_key(const std::string& hex) {
    if(hex.size()!=130||hex.substr(0,2)!="04") throw std::invalid_argument("uncompressed public key required");
    CurvePoint q{parse_uint256_hex(hex.substr(2,64)),parse_uint256_hex(hex.substr(66,64))};
    if(!on_curve(q)) throw std::invalid_argument("public key is not on secp256k1");
    return q;
}
// The existing affine cpu_point_add assumes equal x means doubling. Explicitly
// reject infinity rather than treating opposite points as a double.
inline CurvePoint checked_point_add(CurvePoint a, CurvePoint b) {
    if(eqeq_256(a.x,b.x)&&!eqeq_256(a.y,b.y))
        throw std::invalid_argument("point sum at infinity");
    return cpu_point_add(a,b);
}
inline CurvePoint split_point(CurvePoint base, _uint256 tweak, bool negated) {
    CurvePoint q=checked_point_add(base,cpu_point_multiply(G,tweak));
    if(negated) q.y=cpu_sub_256(P,q.y);
    return q;
}
