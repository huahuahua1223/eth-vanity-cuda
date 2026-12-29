#include <cassert>
#include <iostream>
#define __device__
#define __host__
#include "../src/run_options.h"
#include "../src/split_key.h"
#include "../src/cpu_keccak.h"
#include "../src/pattern_mask.h"

RunOptions parse(std::initializer_list<const char*> args) {
    std::vector<std::string> strs(args.begin(),args.end());
    std::vector<char*> vec;
    for(auto &s:strs) vec.push_back(s.data());
    return parse_options(static_cast<int>(vec.size()),vec.data());
}
template<typename F> void rejects(F f) {
    try { f(); assert(false); } catch(const std::invalid_argument&) {}
}
int main() {
    auto o=parse({"test","--contract","--device","0","--device","1","--prefix","0x9AB","--suffix","F","--output","x","--allow-plaintext-private-key","--max-results","12"});
    assert(o.mode==1&&o.score==2&&o.prefix=="9ab"&&o.suffix=="f"&&o.devices.size()==2&&o.max_results==12);
    rejects([]{parse({"test","--device"});});
    rejects([]{parse({"test","--device","0","--device","0","--prefix","9"});});
    rejects([]{parse({"test","--device","0","--prefix","X"});});
    rejects([]{parse({"test","--device","0","--prefix","9","--work-scale","32"});});
    rejects([]{parse({"test","--device","0","--prefix","9","--output","x"});});
    rejects([]{parse({"test","--device","0","--prefix","0000000000000000000000000000000000000000","--suffix","9","--output","x","--allow-plaintext-private-key"});});
    rejects([]{parse({"test","--device","0","--zeros","--prefix","9"});});
    Address test{0x01234567,0x89abcdef,0x01234567,0x89abcdef,0x01234567};
    const std::string full="0123456789abcdef0123456789abcdef01234567";
    for (size_t pre=0;pre<=40;pre++) for(size_t suf=0;suf<=40-pre;suf++) {
        auto prefix=full.substr(0,pre), suffix=full.substr(40-suf);
        assert(matches_pattern(test,make_pattern_mask(prefix,suffix)));
        if(pre) { auto bad=prefix; bad[pre-1]=bad[pre-1]=='0'?'1':'0'; assert(!matches_pattern(test,make_pattern_mask(bad,suffix))); }
        if(suf) { auto bad=suffix; bad[0]=bad[0]=='f'?'e':'f'; assert(!matches_pattern(test,make_pattern_mask(prefix,bad))); }
    }
    auto point=parse_public_key("0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8");
    assert(on_curve(point));
    auto split=split_point(point,uint32_to_uint256(2),false);
    auto pub3=cpu_point_multiply(G,uint32_to_uint256(3));
    assert(eqeq_256(split.x,pub3.x)&&eqeq_256(split.y,pub3.y));
    auto neg=split_point(point,uint32_to_uint256(2),true);
    assert(eqeq_256(neg.x,pub3.x)&&eqeq_256(neg.y,cpu_sub_256(P,pub3.y)));
    auto format=[](Address a){ char out[41]{}; snprintf(out,sizeof(out),"%08x%08x%08x%08x%08x",a.a,a.b,a.c,a.d,a.e); return std::string(out);};
    assert(format(cpu_calculate_contract_address(cpu_calculate_address(split.x,split.y)))=="82c839fa4a41e158f613ec8a1a84be3c816d370f");
    assert(format(cpu_calculate_contract_address(cpu_calculate_address(neg.x,neg.y)))=="25361fd363c8625f24dbb3b0e31fa77834d2fc2e");
    // Independently generated viem Keccak vectors at sponge block boundaries.
    const std::pair<int,const char*> hashes[] = {
        {0,"c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"},
        {1,"468fc9c005382579139846222b7b0aebc9182ba073b2455938a86d9753bfb078"},
        {135,"932fedc0e854cc4d32eec69e896c7449570052b3aaceacff7b13745325e4cf47"},
        {136,"302db73a4c8cc8ecc9004fec3a6525d9d6a2dd4b098b1bf62d1b897acff18c9d"},
        {137,"0235d14cb2563be9d300a26aa4dd02e37e51b802b1b204691db2de6a329d7948"},
        {272,"0245c297e7ae739cbe32c757a55bdb3064c9e0fdf25941d9496ac21e5efeed35"}
    };
    for (auto &v:hashes) {
        std::vector<uint8_t> bytes(v.first,0xab);
        auto h=cpu_full_keccak(bytes.data(),bytes.size());
        char hex[65]{};
        snprintf(hex,sizeof(hex),"%08x%08x%08x%08x%08x%08x%08x%08x",h.a,h.b,h.c,h.d,h.e,h.f,h.g,h.h);
        assert(std::string(hex)==v.second);
    }
    uint8_t bytecode[]{0x60,0x00};
    Address origin{0x11111111,0x11111111,0x11111111,0x11111111,0x11111111};
    assert(format(cpu_calculate_contract_address2(origin,uint32_to_uint256(2),cpu_full_keccak(bytecode,2)))=="e54ce4e01cd646eb90bb06c3e84b30caacbef5dd");
    rejects([]{cpu_eeuclid_256_mod_p(_uint256{});});
    rejects([]{cpu_point_multiply(G,_uint256{});});
    auto bad=point; bad.y=uint32_to_uint256(1);
    assert(!on_curve(bad));
    rejects([&]{checked_point_add(point,CurvePoint{point.x,cpu_sub_256(P,point.y)});});
    std::cerr<<"host checks passed\n";
}
