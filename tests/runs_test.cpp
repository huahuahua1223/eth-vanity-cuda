// Public syntax fixtures only. No generator, wallet, or GPU is used.
#include <cassert>
#include <cctype>
#include <iostream>
#include <string>
#include <stdexcept>
#include <iterator>
#define __device__
#define __host__
#include "../src/runs.h"
#include "../src/run_options.h"
#include "../src/result_file.h"
#include "../src/run_state.h"

static Address words(const std::string& hex) {
    assert(hex.size() == 40);
    auto w = [&](unsigned i) { return uint32_t(std::stoul(hex.substr(i, 8), nullptr, 16)); };
    return {w(0), w(8), w(16), w(24), w(32)};
}

static auto verify(const std::string& hex, const std::string& expected) {
    const auto gpu = runs::classify(words(hex));
    const auto cpu = runs::check_hex(hex);
    assert(gpu.packed() == cpu.packed());
    assert(runs::labels(gpu) == expected);
    assert(gpu.wanted(0) == !expected.empty());
    return gpu;
}
template<class F> void rejects(F f) {
    try { f(); assert(false); } catch (const std::invalid_argument&) {}
}

static void check_edges() {
    const std::string digits = "012368ABCDEF";
    for (unsigned k=0; k<digits.size(); ++k) {
        char c=digits[k];
        for (unsigned n=1; n<40; ++n) {
            std::string span(n,c), rest(40-n,'7');
            for (unsigned i=0; i<n; i+=2) span[i]=char(std::tolower(c));
            for (unsigned side=0; side<2; ++side) {
                const auto expected = std::string(side ? "S:" : "P:") + c + ":" + std::to_string(n);
                auto hit=verify(side ? rest+span : span+rest, n<10 ? "" : expected);
                auto mask=1u << (side*12+k);
                assert(hit.wanted(mask) == (n>10));
                assert(hit.wanted(0xffffffu) == (n>10));
                assert(hit.wanted(0xffffffu ^ mask) == (n>=10));
            }
        }
        verify(std::string(40,c),std::string("P:")+c+":40,S:"+c+":40");
    }
    for (char c : std::string("4579")) verify(std::string(40,c),"");
    verify(std::string(9,'a')+std::string(22,'b')+std::string(9,'0'),"");
    verify(std::string(20,'a')+std::string(20,'B'),"P:A:20,S:B:20");
    auto two=verify(std::string(10,'0')+std::string(20,'4')+std::string(10,'f'),"P:0:10,S:F:10");
    assert(two.wanted(1) && two.wanted(1u<<23) && !two.wanted(1u | (1u<<23)));
    auto mixed=verify(std::string(10,'8')+std::string(15,'9')+std::string(15,'8'),"P:8:10,S:8:15");
    assert(mixed.wanted(0xffffffu));
    rejects([]{runs::check_hex(std::string(39,'a'));});
    rejects([]{runs::check_hex(std::string(39,'0')+"g");});
}

static void check_readback() {
    constexpr size_t capacity = 10000;
    for (uint64_t raw : {0, 1, 9999, 10000, 10001}) {
        uint64_t header[2]{};
        size_t calls = 0;
        runs::read_batch(header, capacity, [&](size_t offset, size_t count) {
            if (calls == 0) {
                assert(offset == 0 && count == 2);
                header[0] = raw;
            } else {
                assert(offset == 2 + capacity * (calls-1));
                assert(count == std::min<uint64_t>(raw, capacity));
            }
            ++calls;
        });
        assert(header[0] == raw && calls == (raw ? 4u : 1u));
    }
}

static const std::string dual = std::string(12,'a') + std::string(18,'7') + std::string(10,'0');

static void check_winner() {
    for (bool before : {false, true}) {
        run_state::Outcome o{1};
        if (before) o.record(run_state::RecordStatus::staged);
        o.interrupted = before;
        o.timed_out = !before;
        int calls = 0;
        run_state::consume(o, 10000, true, [] {}, [&](size_t) {
            ++calls;
            return run_state::RecordStatus::staged;
        });
        assert(calls == (before ? 0 : 1));
        assert(o.skipped == 10000u - unsigned(calls) && o.overflow && o.staged);
        assert(!o.can_write() && o.can_persist() && o.saved == 0);
        o.record(run_state::RecordStatus::io_error);
        assert(!o.can_persist() && o.exit_code() == 1);
    }
    const std::string ten = std::string(10,'b')+std::string(30,'9');
    const std::string twelve = std::string(12,'a')+std::string(28,'9');
    for (bool reverse : {false,true}) {
        runs::Winner winner;
        run_state::Outcome out{1};
        std::string records[]{ten, twelve, dual, dual};
        if (reverse) std::reverse(std::begin(records),std::end(records));
        for(int batch=0;batch<2;++batch) {
            run_state::consume(out, 2, batch==1, []{}, [&](size_t i) {
                const auto& h=records[batch*2+i];
                winner.consider(h,runs::classify(words(h)).packed(),0,uint32_to_uint256(2),false,batch);
                return run_state::RecordStatus::staged;
            });
        }
        assert(out.overflow && !out.saved && out.exit_code()==1);
        assert(winner.address==dual && winner.classes=="P:A:12,S:0:10");
        out.record(run_state::RecordStatus::saved);
        assert(out.saved==1 && out.exit_code()==0);
        rejects([&]{winner.consider(dual,1,0,{},false,0);});
        rejects([&]{winner.consider(ten,runs::check_hex(ten).packed(),0xffffff,{},false,0);});
        auto longer=std::string(25,'7')+std::string(15,'f');
        winner.consider(longer,runs::check_hex(longer).packed(),0xffffff,{},true,3);
        assert(winner.address==longer && winner.negated && winner.device==3);
    }
}

int main(int argc,char** argv) {
    check_edges();
    check_readback();
    check_winner();
    if (argc==3 && std::string(argv[1])=="--fixture") {
        // Format interoperability only. The synthetic address deliberately
        // does not belong to this public fixture; reconstruction must reject.
        const char* pub =
          "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
          "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
        FILE* file=result_file::open_new(argv[2]);
        if (!file) return 1;
        const auto tags=runs::labels(runs::classify(words(dual)));
        bool ok=result_file::write_header(file,pub) &&
                result_file::write_record(file,1,1,0,"Tweak",uint32_to_uint256(2),false,dual.c_str(),tags.c_str());
        return std::fclose(file)==0 && ok ? 0 : 1;
    }
    if (argc!=1) return 2;
    std::puts("run classification checks passed");
}
