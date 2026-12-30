#include <cassert>
#include <iostream>
#define __device__
#define __host__
#include "../src/run_options.h"
#include "../src/split_key.h"
#include "../src/cpu_keccak.h"
#include "../src/pattern_mask.h"

using Args = std::vector<std::string>;
constexpr const char* generator_hex =
    "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";

RunOptions parse(Args args) {
    std::vector<char*> vec;
    for(auto &s:args) vec.push_back(s.data());
    return parse_options(static_cast<int>(vec.size()),vec.data());
}
Args with(Args args, const Args& tail) {
    args.insert(args.end(),tail.begin(),tail.end());
    return args;
}
void reject_options(const Args& args, const std::string& expected) {
    try { parse(args); }
    catch (const std::invalid_argument& e) {
        if (expected == e.what()) return;
    }
    // Avoid printing input or the unexpected exception, even if redaction regresses.
    throw std::runtime_error("Expected CLI rejection: " + expected);
}
void test_options() {
    const std::string plain="--allow-plaintext-private-key", address(40,'a');
    const Args eoa={"test","--device","0","--prefix","9","--output","x",plain};
    const Args split={"test","-c","-d","0","-s","F","-o","x","--public-key",generator_hex};
    const Args salts={"test","-d","0","-z","-o","x"};
    const Args c2=with(salts,{"-c2","-a","0x"+address,"-b","init.hex"});
    const Args c3=with(salts,{"--contract3","--address",address,"--bytecode","proxy.hex","-da",address});
    auto o=parse(eoa);
    assert(o.mode==0 && o.score==2 && o.allow_plaintext && o.max_results==0 && o.work_scale==15);
    o=parse(with(split,{"--device","1","--prefix","0x9AB","--max-seconds","1"}));
    assert(o.mode==1 && o.score==2 && o.prefix=="9ab" && o.suffix=="f" && o.max_results==1);
    assert((o.devices==std::vector<int>{0,1}) && o.max_seconds==1 && o.public_key==generator_hex);
    assert(parse(with(split,{"--max-results","1"})).max_results==1);
    o=parse(c2);
    assert(o.mode==2 && o.score==1 && o.origin==address && o.bytecode=="init.hex");
    o=parse(c3);
    assert(o.mode==3 && o.deployer==address && o.bytecode=="proxy.hex");
    o=parse({"test","-d","0","-lz","-o","x",plain,"--contract"});
    assert(o.mode==1 && o.score==0);

    // Each rejection changes only one condition. Long and short aliases share a slot.
    reject_options(with(eoa,{"-o","y"}),"duplicate option --output");
    reject_options(with(eoa,{"-p","9"}),"duplicate option --prefix");
    reject_options(with(split,{"--suffix","e"}),"duplicate option --suffix");
    reject_options(with(c2,{"--address",address}),"duplicate option --address");
    reject_options(with(c2,{"--bytecode","other.hex"}),"duplicate option --bytecode");
    reject_options(with(c3,{"--deployer-address",address}),"duplicate option --deployer-address");
    reject_options(with(split,{"--public-key",generator_hex}),"duplicate option --public-key");
    reject_options(with(eoa,{plain}),"duplicate option --allow-plaintext-private-key");
    reject_options(with(eoa,{"-w","8","--work-scale","17"}),"duplicate option --work-scale");
    for (const std::string opt: {"--max-results","--max-seconds"})
        reject_options(with(eoa,{opt,"1",opt,"2"}),"duplicate option "+opt);
    reject_options(with(split,{"--contract"}),"choose one address mode");
    reject_options(with(c2,{"--contract3"}),"choose one address mode");
    reject_options(with(c2,{"--leading-zeros"}),"choose one score mode");
    reject_options(with(eoa,{"--zeros"}),"prefix/suffix cannot be combined with zero scoring");
    reject_options(with(eoa,{"-d","00"}),"duplicate device");
    reject_options(with(eoa,{"-d"}),"missing value for --device");
    reject_options({"test","-p","9","-o","x",plain},"at least one --device is required");
    reject_options({"test","-d","0","-o","x",plain},"choose a non-empty pattern or scoring mode");
    reject_options({"test","-d","0","-p","9",plain},"--output is required; never emit private keys in progress logs");
    reject_options({"test","-d","0","-p","9","-o","x"},
                   "use --public-key for split-key search or explicitly allow plaintext private-key file");
    reject_options(with(eoa,{"-s","X"}),"invalid hex length or character");
    reject_options(with(eoa,{"-s",address}),"combined prefix/suffix length exceeds 40");
    reject_options(with(eoa,{"-s","-z"}),"missing value for --suffix");
    reject_options(with(eoa,{"--unrecognized=synthetic-marker"}),"unknown option");
    reject_options(with(eoa,{"--max-seconds","synthetic-marker"}),"invalid numeric argument for --max-seconds");

    o=parse(with(eoa,{"-d","1023","-w","17","--max-seconds","31536000","--max-results","100000000"}));
    assert(o.devices.back()==1023 && o.work_scale==17 && o.max_seconds==31536000 && o.max_results==100000000);
    assert(parse(with(eoa,{"--work-scale","8"})).work_scale==8);
    reject_options(with(eoa,{"-d","1024"}),"invalid numeric argument for --device");
    for (const auto* value: {"7","18","12x","18446744073709551616"})
        reject_options(with(eoa,{"-w",value}),"invalid numeric argument for --work-scale");
    for (const auto* value: {"0","100000001"})
        reject_options(with(eoa,{"--max-results",value}),"invalid numeric argument for --max-results");
    for (const auto* value: {"0","31536001"})
        reject_options(with(eoa,{"--max-seconds",value}),"invalid numeric argument for --max-seconds");

    const std::string required="required CREATE2/3 bytecode or address missing";
    reject_options(with(salts,{"-c2","-b","init.hex"}),required);
    reject_options(with(salts,{"-c2","-a",address}),required);
    reject_options(with(salts,{"-c3","-a",address,"-b","proxy.hex"}),required);
    reject_options(with(c2,{"-da",address}),"deployer is only for CREATE3");
    reject_options(with(eoa,{"-a",address}),"CREATE2/3 options require matching mode");
    reject_options(with(c2,{plain}),"private/public key options are only for EOA or ordinary CREATE");
    reject_options(with(c3,{"--public-key",generator_hex}),"private/public key options are only for EOA or ordinary CREATE");
    reject_options(with(split,{plain}),"choose split-key OR plaintext");
    reject_options(with(split,{"--max-results","2"}),"split-key mode allows one result per fresh base public key");
    reject_options(with(salts,{"--public-key",generator_hex}),"split-key mode requires an explicit prefix/suffix");
    reject_options({"test","-d","0","-p","9","-o","x","--public-key",std::string(130,'0')},
                   "public key must be uncompressed (04 || x || y)");
}
void test_runs_options() {
    const Args base={"test","-d","0","-o","x","--public-key",generator_hex};
    const Args runs=with(base,{"--runs"});
    auto o=parse(runs);
    assert(o.mode==0 && o.score==3 && o.full_tens==0 && o.max_results==1 && !o.allow_plaintext);
    o=parse(with(base,{"--full-tens","0aBcDe","--contract","--runs","--max-results","1"}));
    assert(o.mode==1 && o.score==3 && o.full_tens==0x0abcde && o.max_results==1);
    assert(parse(with(runs,{"--full-tens","000000"})).full_tens==0);
    assert(parse(with(runs,{"--full-tens","ffffff"})).full_tens==0xffffff);
    assert(parse(with(runs,{"--full-tens","FFFFFF"})).full_tens==0xffffff);

    reject_options(with(runs,{"--runs"}),"duplicate option --runs");
    reject_options(with(runs,{"--max-results","2"}),"split-key mode allows one result per fresh base public key");
    const std::string key_required="--runs requires --public-key without plaintext";
    reject_options({"test","-d","0","-o","x","--runs"},key_required);
    reject_options({"test","-d","0","-o","x","--runs","--allow-plaintext-private-key"},key_required);
    reject_options(with(runs,{"--allow-plaintext-private-key"}),key_required);
    for (const auto* mode: {"--contract2","-c2","--contract3","-c3"})
        reject_options(with(runs,{mode}),"--runs supports only EOA or ordinary CREATE");
    for (const auto* pattern: {"--prefix","-p","--suffix","-s"})
        reject_options(with(base,{pattern,"f","--runs"}),"prefix/suffix cannot be combined with --runs");
    for (const auto* score: {"--zeros","-z","--leading-zeros","-lz"}) {
        reject_options(with(runs,{score}),"choose one score mode");
        reject_options(with(base,{score,"--runs"}),"choose one score mode");
    }

    reject_options(with(base,{"-p","f","--full-tens","000000"}),"--full-tens requires --runs");
    reject_options(with(runs,{"--full-tens","000000","--full-tens","ffffff"}),"duplicate option --full-tens");
    reject_options(with(runs,{"--full-tens"}),"missing value for --full-tens");
    for (const auto* value: {"abcde","abcdef0","0xabcd","0Xabcd","0xabcdef","abcdg0","+12345"," 12345","12345 "})
        reject_options(with(runs,{"--full-tens",value}),"--full-tens requires exactly six hex digits without 0x");
}
template<typename F> void rejects(F f) {
    try { f(); assert(false); } catch(const std::invalid_argument&) {}
}
int main() {
    test_options();
    test_runs_options();
    Address test{0x01234567,0x89abcdef,0x01234567,0x89abcdef,0x01234567};
    const std::string full="0123456789abcdef0123456789abcdef01234567";
    for (size_t pre=0;pre<=40;pre++) for(size_t suf=0;suf<=40-pre;suf++) {
        auto prefix=full.substr(0,pre), suffix=full.substr(40-suf);
        assert(matches_pattern(test,make_pattern_mask(prefix,suffix)));
        if(pre) { auto bad=prefix; bad[pre-1]=bad[pre-1]=='0'?'1':'0'; assert(!matches_pattern(test,make_pattern_mask(bad,suffix))); }
        if(suf) { auto bad=suffix; bad[0]=bad[0]=='f'?'e':'f'; assert(!matches_pattern(test,make_pattern_mask(prefix,bad))); }
    }
    auto point=parse_public_key(generator_hex);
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
        {272,"0245c297e7ae739cbe32c757a55bdb3064c9e0fdf25941d9496ac21e5efeed35"},
        {49152,"fbd7b71700b5c8acd4f580106aa6de6aef69a3230265d0c853cc0662dabae0df"}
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
    // Independently checked with viem using this repository's CREATE3 convention.
    Address deployer{0x22222222,0x22222222,0x22222222,0x22222222,0x22222222};
    auto salt=cpu_calculate_create3_salt(origin,uint32_to_uint256(2));
    auto proxy=cpu_calculate_contract_address2(deployer,salt,cpu_full_keccak(bytecode,2));
    assert(format(cpu_calculate_contract_address(proxy,1))=="f80d772b39a9db42646b60060bdd8b8ba3f79d01");
    rejects([]{cpu_eeuclid_256_mod_p(_uint256{});});
    rejects([]{cpu_point_multiply(G,_uint256{});});
    auto bad=point; bad.y=uint32_to_uint256(1);
    assert(!on_curve(bad));
    rejects([&]{checked_point_add(point,CurvePoint{point.x,cpu_sub_256(P,point.y)});});
    std::cerr<<"host checks passed\n";
}
