// Fixed public known-answer tests only. No wallet input, search, or result files.
#include <atomic>
#include <charconv>
#include <chrono>
#include <cinttypes>
#include <csignal>
#include <cstdio>
#include <string_view>
#include <vector>

#ifdef DEVICE_CHECK_HOST
#ifdef __CUDACC__
#error "Build the host reference with a C++ compiler, not nvcc"
#endif
#define __host__
#define __device__
#define __constant__
#include "../../src/cpu_math.h"
#else
#include <cuda_runtime.h>
#include "../../src/math.h"
#endif
#include "../../src/curve_math.h"
#include "../../src/keccak.h"
#include "../../src/pattern_mask.h"
#include "../../src/runs.h"

struct Masks { PatternMask match, wrong_prefix, wrong_suffix; };

__device__ bool same(Address x, Address y) {
    return x.a == y.a && x.b == y.b && x.c == y.c && x.d == y.d && x.e == y.e;
}

// Independent answers from viem 2.41.2 and @noble/curves (secp256k1 BASE and its negation).
// CREATE3 here uses keccak256(origin || salt), a CREATE2 proxy, then proxy nonce 1.
__device__ int check_vectors(CurvePoint point, Masks masks) {
    const Address eoa = calculate_address(point.x, point.y);
    if (!same(eoa, {0x7e5f4552, 0x091a6912, 0x5d5dfcb7, 0xb8c26590, 0x29395bdf})) return 1;
    if (!same(calculate_contract_address(eoa),
              {0xf2e246bb, 0x76df876c, 0xef8b38ae, 0x84130f4f, 0x55de395b})) return 2;
    const Address origin{0x11111111, 0x11111111, 0x11111111, 0x11111111, 0x11111111};
    const Address deployer{0x22222222, 0x22222222, 0x22222222, 0x22222222, 0x22222222};
    const _uint256 salt{0, 0, 0, 0, 0, 0, 0, 2};
    const _uint256 init_hash{0x07ad118d, 0x6cc8642c, 0x86c03827, 0xf276d8b7,
                             0x91a65e5c, 0x99a3845f, 0xaf186be7, 0x20a1455d}; // keccak256(0x6000)
    if (!same(calculate_contract_address2(origin, salt, init_hash),
              {0xe54ce4e0, 0x1cd646eb, 0x90bb06c3, 0xe84b30ca, 0xacbef5dd})) return 3;
    const Address proxy = calculate_contract_address2(deployer, calculate_create3_salt(origin, salt), init_hash);
    if (!same(proxy, {0xbc88cabb, 0x5fadebde, 0x3130ec52, 0x6b43e40f, 0xf0a3482b})) return 4;
    if (!same(calculate_contract_address(proxy, 1),
              {0xf80d772b, 0x39a9db42, 0x646b6006, 0x0bdd8b8b, 0xa3f79d01})) return 5;
    if (!matches_pattern(eoa, masks.match) || matches_pattern(eoa, masks.wrong_prefix) ||
        matches_pattern(eoa, masks.wrong_suffix)) return 6;
#ifdef DEVICE_CHECK_HOST
    const auto negative_y = cpu_sub_256(P, point.y);
#else
    const auto negative_y = sub_256(P, point.y);
#endif
    if (!same(calculate_address(point.x, negative_y),
              {0x80c0dbf2, 0x39224071, 0xc59dd897, 0x0ab9d542, 0xe3414ab2})) return 7;
    // Fixed synthetic addresses only. Check both ends in one record, including
    // a closed exact-ten class beside a longer, still-admissible edge.
    const auto both = runs::classify({0xaaaaaaaa,0xaaaa7777,0x77777777,0x77777700,0});
    if (both.prefix != runs::tag(10,12) || both.suffix != runs::tag(0,10) ||
        !both.wanted(0xffffffu)) return 8;
    const auto ten = runs::classify({0,0x00777777,0x77777777,0x77777777,0x77777777});
    if (!ten.wanted(0) || ten.wanted(1) || ten.suffix) return 9;
    return 0;
}

#ifndef DEVICE_CHECK_HOST
__global__ void run_vectors(CurvePoint point, Masks masks, int* result) {
    // Identical public inputs, one independent status per thread.
    result[blockIdx.x * blockDim.x + threadIdx.x] = check_vectors(point, masks);
}
bool cuda_ok(cudaError_t status) {
    if (status == cudaSuccess) return true;
    std::fprintf(stderr, "DEVICE_CHECK_CUDA_ERROR %d\n", int(status));
    return false;
}
#endif

static_assert(std::atomic<bool>::is_always_lock_free);
std::atomic<bool> interrupted{false};
void interrupt(int) { interrupted.store(true, std::memory_order_relaxed); }

int main(int argc, char** argv) {
    unsigned seconds = 0;
    if (argc != 1) {
        if (argc != 3 || std::string_view(argv[1]) != "--soak-seconds") return 2;
        const std::string_view value(argv[2]);
        const auto end = value.data() + value.size();
        const auto r = std::from_chars(value.data(), end, seconds);
        if (r.ec != std::errc{} || r.ptr != end || seconds < 1 || seconds > 1200) return 2;
    }
    std::signal(SIGTERM, interrupt);
    std::signal(SIGINT, interrupt);
    const Masks masks{make_pattern_mask("7e5f45520", "029395bdf"),
                      make_pattern_mask("7e5f45521", "029395bdf"),
                      make_pattern_mask("7e5f45520", "129395bdf")};
    const unsigned threads = seconds ? 128 : 1;
    unsigned blocks = 1;
#ifndef DEVICE_CHECK_HOST
    int count = 0;
    cudaDeviceProp props{};
    if (!cuda_ok(cudaGetDeviceCount(&count)) || count != 1 ||
        !cuda_ok(cudaGetDeviceProperties(&props, 0)) ||
        props.major != 8 || props.minor != 9 || props.multiProcessorCount < 1) return 1;
    if (seconds) blocks = unsigned(props.multiProcessorCount);
    int* device = nullptr;
    const size_t bytes = blocks * threads * sizeof(int);
    if (!cuda_ok(cudaMalloc(&device, bytes))) return 1;
#endif
    std::vector<int> answers(blocks * threads);
    using Clock = std::chrono::steady_clock;
    const auto start = Clock::now(), deadline = start + std::chrono::seconds(seconds);
    auto next_report = start;
    uint64_t batches = 0;
    bool failed = false;
    while (!interrupted.load()) {
#ifdef DEVICE_CHECK_HOST
        for (unsigned i = 0; i < threads; ++i) answers[i] = check_vectors(G, masks);
#else
        // A missing write must not reuse a passing result from the previous batch.
        if (!cuda_ok(cudaMemset(device, 0xff, bytes))) { failed = true; break; }
        run_vectors<<<blocks, threads>>>(G, masks, device);
        if (!cuda_ok(cudaGetLastError()) || !cuda_ok(cudaDeviceSynchronize()) ||
            !cuda_ok(cudaMemcpy(answers.data(), device, bytes, cudaMemcpyDeviceToHost))) {
            failed = true;
            break;
        }
#endif
        for (unsigned i = 0; i < answers.size(); ++i) {
            if (!answers[i]) continue;
            std::fprintf(stderr, "DEVICE_CHECK_FAILED thread=%u vector=%d\n", i, answers[i]);
            failed = true;
            break;
        }
        if (failed) break;
        ++batches;
        const auto now = Clock::now();
        if (seconds && now >= next_report) {
            std::printf("DEVICE_CHECK_PROGRESS batches=%" PRIu64 "\n", batches);
            std::fflush(stdout);
            next_report = now + std::chrono::seconds(10);
        }
        if (!seconds || now >= deadline) break;
    }
#ifndef DEVICE_CHECK_HOST
    if (!cuda_ok(cudaFree(device))) return 1;
#endif
    if (failed) return 1;
    if (interrupted.load()) {
        std::puts("DEVICE_CHECK_INTERRUPTED");
        return 130;
    }
#ifdef DEVICE_CHECK_HOST
    std::puts("DEVICE_CHECK_HOST_OK");
#else
    std::puts("DEVICE_CHECK_OK");
#endif
    return 0;
}
