#pragma once
#include <algorithm>
#include <charconv>
#include <cstdint>
#include <string>
#include <vector>
#include <stdexcept>
#include <unordered_set>

struct RunOptions {
    int mode = 0, score = -1, work_scale = 15;
    std::vector<int> devices;
    std::string bytecode, origin, deployer, prefix, suffix, output, public_key;
    uint64_t max_results = 0, max_seconds = 0;
    bool allow_plaintext = false;
    uint32_t full_tens = 0;
};
inline bool is_hex(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
inline std::string normalized_hex(std::string text, size_t min, size_t max) {
    if (text.size() >= 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) text.erase(0, 2);
    if (text.size() < min || text.size() > max || !std::all_of(text.begin(), text.end(), is_hex))
        throw std::invalid_argument("invalid hex length or character");
    for (char &c: text) if (c >= 'A' && c <= 'F') c += 'a' - 'A';
    return text;
}
inline RunOptions parse_options(int argc, char** argv) {
    RunOptions o;
    std::unordered_set<int> ids;
    std::unordered_set<std::string> seen;
    bool mode_seen = false, score_seen = false;
    for(int i=1; i<argc; ++i) {
        std::string a=argv[i];
        // Only report canonical option names. Even an unknown argv token may be sensitive.
        auto next = [&](const char* name, bool repeatable=false) -> std::string {
            if (!repeatable && !seen.insert(name).second)
                throw std::invalid_argument(std::string("duplicate option ") + name);
            if (++i >= argc || argv[i][0]=='-' || !argv[i][0])
                throw std::invalid_argument(std::string("missing value for ") + name);
            return argv[i];
        };
        auto number = [&](const char* name, uint64_t min, uint64_t max, bool repeatable=false) {
            const auto str = next(name, repeatable);
            uint64_t n = 0;
            auto r = std::from_chars(str.data(), str.data()+str.size(), n);
            if (r.ec != std::errc() || r.ptr != str.data()+str.size() || n < min || n > max)
                throw std::invalid_argument(std::string("invalid numeric argument for ") + name);
            return n;
        };
        if(a=="--device"||a=="-d") {
            int d=static_cast<int>(number("--device",0,1023,true));
            if(!ids.insert(d).second) throw std::invalid_argument("duplicate device");
            o.devices.push_back(d);
        } else if(a=="--contract"||a=="-c"||a=="--contract2"||a=="-c2"||a=="--contract3"||a=="-c3") {
            if(mode_seen) throw std::invalid_argument("choose one address mode");
            mode_seen=true;
            o.mode=(a=="--contract"||a=="-c")?1:(a=="--contract2"||a=="-c2")?2:3;
        } else if(a=="--runs") {
            if(o.score==3) throw std::invalid_argument("duplicate option --runs");
            if(score_seen) throw std::invalid_argument("choose one score mode");
            score_seen=true; o.score=3;
        } else if(a=="--full-tens") {
            const auto value=next("--full-tens");
            const auto end=value.data()+value.size();
            const auto r=std::from_chars(value.data(),end,o.full_tens,16);
            if(value.size()!=6 || r.ec!=std::errc() || r.ptr!=end)
                throw std::invalid_argument("--full-tens requires exactly six hex digits without 0x");
        } else if(a=="--leading-zeros"||a=="-lz"||a=="--zeros"||a=="-z") {
            if(score_seen) throw std::invalid_argument("choose one score mode");
            score_seen=true; o.score=(a=="--leading-zeros"||a=="-lz")?0:1;
        } else if(a=="--prefix"||a=="-p") o.prefix=normalized_hex(next("--prefix"),1,40);
        else if(a=="--suffix"||a=="-s") o.suffix=normalized_hex(next("--suffix"),1,40);
        else if(a=="--work-scale"||a=="-w") o.work_scale=static_cast<int>(number("--work-scale",8,17));
        else if(a=="--bytecode"||a=="-b") o.bytecode=next("--bytecode");
        else if(a=="--address"||a=="-a") o.origin=normalized_hex(next("--address"),40,40);
        else if(a=="--deployer-address"||a=="-da") o.deployer=normalized_hex(next("--deployer-address"),40,40);
        else if(a=="--output"||a=="-o") o.output=next("--output");
        else if(a=="--public-key") {
            o.public_key=normalized_hex(next("--public-key"),130,130);
            if(o.public_key.substr(0,2)!="04") throw std::invalid_argument("public key must be uncompressed (04 || x || y)");
        }
        else if(a=="--allow-plaintext-private-key") {
            if(o.allow_plaintext) throw std::invalid_argument("duplicate option --allow-plaintext-private-key");
            o.allow_plaintext=true;
        }
        else if(a=="--max-results") o.max_results=number("--max-results",1,100000000);
        else if(a=="--max-seconds") o.max_seconds=number("--max-seconds",1,365ULL*24*60*60);
        else throw std::invalid_argument("unknown option");
    }
    if(o.devices.empty()) throw std::invalid_argument("at least one --device is required");
    const bool runs = o.score==3;
    // Explicit 000000 is still a runs-only option.
    if(!runs && seen.count("--full-tens")) throw std::invalid_argument("--full-tens requires --runs");
    if(runs) {
        if(o.mode>=2) throw std::invalid_argument("--runs supports only EOA or ordinary CREATE");
        if(o.allow_plaintext || o.public_key.empty()) throw std::invalid_argument("--runs requires --public-key without plaintext");
    }
    if(!o.prefix.empty() || !o.suffix.empty()) {
        if(runs) throw std::invalid_argument("prefix/suffix cannot be combined with --runs");
        if(score_seen) throw std::invalid_argument("prefix/suffix cannot be combined with zero scoring");
        if(o.prefix.size()+o.suffix.size()>40) throw std::invalid_argument("combined prefix/suffix length exceeds 40");
        o.score=2;
    }
    if(o.score<0) throw std::invalid_argument("choose a non-empty pattern or scoring mode");
    if(o.mode>=2) {
        if(o.bytecode.empty()||o.origin.empty()||(o.mode==3&&o.deployer.empty()))
            throw std::invalid_argument("required CREATE2/3 bytecode or address missing");
        if(o.mode==2&&!o.deployer.empty()) throw std::invalid_argument("deployer is only for CREATE3");
        if(!o.public_key.empty()||o.allow_plaintext) throw std::invalid_argument("private/public key options are only for EOA or ordinary CREATE");
    } else {
        if(!o.bytecode.empty()||!o.origin.empty()||!o.deployer.empty()) throw std::invalid_argument("CREATE2/3 options require matching mode");
        if(o.public_key.empty()&&!o.allow_plaintext) throw std::invalid_argument("use --public-key for split-key search or explicitly allow plaintext private-key file");
        if(!o.public_key.empty()&&o.allow_plaintext) throw std::invalid_argument("choose split-key OR plaintext");
        // A disclosed finished key and its offset expose all other keys from the same base.
        if(!o.public_key.empty()) {
            if(o.score!=2 && !runs) throw std::invalid_argument("split-key mode requires an explicit prefix/suffix");
            if(o.max_results>1) throw std::invalid_argument("split-key mode allows one result per fresh base public key");
            o.max_results=1;
        }
    }
    if(o.output.empty()) throw std::invalid_argument("--output is required; never emit private keys in progress logs");
    return o;
}
