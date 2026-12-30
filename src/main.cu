/*
    Copyright (C) 2025 Manuel

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU Affero General Public License as published by
    the Free Software Foundation, version 3.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU Affero General Public License for more details.

    You should have received a copy of the GNU Affero General Public License
    along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

#if defined(_WIN64)
    #define WIN32_NO_STATUS
    #define NOMINMAX
    #include <windows.h>
    #undef WIN32_NO_STATUS
#endif

#include <thread>
#include <cinttypes>
#include <utility>
#include <iostream>
#include <mutex>
#include <queue>
#include <chrono>
#include <fstream>
#include <vector>
#include <atomic>
#include <condition_variable>
#include <csignal>
#include <cmath>
#include <cerrno>
#include <cstring>
#ifndef _WIN64
#include <fcntl.h>
#include <unistd.h>
#endif
#include "run_options.h"
#include <ctype.h>
#include <stdio.h>

#include "secure_rand.h"
#include "structures.h"

#include "cpu_curve_math.h"
#include "cpu_keccak.h"
#include "cpu_math.h"
#include "split_key.h"
#include "pattern_mask.h"
#include "runs.h"
#include "run_state.h"
#include "run_log.h"
#include "result_file.h"


#define OUTPUT_BUFFER_SIZE 10000

#define BLOCK_SIZE 256U
#define THREAD_WORK (1U << 8)



__constant__ CurvePoint thread_offsets[BLOCK_SIZE];
__constant__ CurvePoint addends[THREAD_WORK - 1];
__device__ uint64_t device_memory[2 + OUTPUT_BUFFER_SIZE * 3];

__device__ int count_zero_bytes(uint32_t x) {
    int n = 0;
    n += ((x & 0xFF) == 0);
    n += ((x & 0xFF00) == 0);
    n += ((x & 0xFF0000) == 0);
    n += ((x & 0xFF000000) == 0);
    return n;
}

__device__ int score_zero_bytes(Address a) {
    int n = 0;
    n += count_zero_bytes(a.a);
    n += count_zero_bytes(a.b);
    n += count_zero_bytes(a.c);
    n += count_zero_bytes(a.d);
    n += count_zero_bytes(a.e);
    return n;
}

__device__ int score_leading_zeros(Address a) {
    int n = __clz(a.a);
    if (n == 32) {
        n += __clz(a.b);

        if (n == 64) {
            n += __clz(a.c);

            if (n == 96) {
                n += __clz(a.d);

                if (n == 128) {
                    n += __clz(a.e);
                }
            }
        }
    }

    return n >> 3;
}

#ifdef __linux__
    #define atomicMax_ul(a, b) atomicMax((unsigned long long*)(a), (unsigned long long)(b))
    #define atomicAdd_ul(a, b) atomicAdd((unsigned long long*)(a), (unsigned long long)(b))
#else
    #define atomicMax_ul(a, b) atomicMax(a, b)
    #define atomicAdd_ul(a, b) atomicAdd(a, b)
#endif

// Compare binary address nibbles directly. No per-candidate hex string
// conversion or scans for prefix/suffix length in the CUDA kernel.
__constant__ PatternMask device_pattern;
__constant__ uint32_t device_full_tens;

__device__ void handle_output(int score_method, Address a, uint64_t key, bool inv) {
    int score = 0;
    if (score_method == 0) { score = score_leading_zeros(a); }
    else if (score_method == 1) { score = score_zero_bytes(a); }
    else if (score_method == 2 || score_method == runs::method) {
        if (score_method == runs::method) {
            const auto hit = runs::classify(a);
            if (!hit.wanted(device_full_tens)) return;
            score = hit.packed(); // One buffer slot even when both ends match.
        } else {
            score = matches_pattern(a,device_pattern) ? 1 : 0;
        }
        // Only push if score > 0
        if (score > 0) {
            uint64_t idx = atomicAdd_ul(&device_memory[0], 1);
            if (idx < OUTPUT_BUFFER_SIZE) {
                device_memory[2 + idx] = key;
                device_memory[OUTPUT_BUFFER_SIZE + 2 + idx] = score;
                device_memory[OUTPUT_BUFFER_SIZE * 2 + 2 + idx] = inv;
            }
        }
        return;
    }

    // No ordinary loads may race the atomic update. The host filters ties
    // against the final maximum after kernel completion.
    if (score >= 2 && atomicMax_ul(&device_memory[1], score) <= uint64_t(score)) {
        uint64_t idx = atomicAdd_ul(&device_memory[0], 1);
        if (idx < OUTPUT_BUFFER_SIZE) {
            device_memory[2 + idx] = key;
            device_memory[OUTPUT_BUFFER_SIZE + 2 + idx] = score;
            device_memory[OUTPUT_BUFFER_SIZE * 2 + 2 + idx] = inv;
        }
    }
}

__device__ void handle_output2(int score_method, Address a, uint64_t key) {
    int score = 0;
    if (score_method == 0) { score = score_leading_zeros(a); }
    else if (score_method == 1) { score = score_zero_bytes(a); }
    else if (score_method == 2) {
        score = matches_pattern(a,device_pattern) ? 1 : 0;
        // Only push if score > 0
        if (score > 0) {
            uint64_t idx = atomicAdd_ul(&device_memory[0], 1);
            if (idx < OUTPUT_BUFFER_SIZE) {
                device_memory[2 + idx] = key;
                device_memory[OUTPUT_BUFFER_SIZE + 2 + idx] = score;
            }
        }
        return;
    }

    // No ordinary loads may race the atomic update. The host filters ties
    // against the final maximum after kernel completion.
    if (score >= 2 && atomicMax_ul(&device_memory[1], score) <= uint64_t(score)) {
        uint64_t idx = atomicAdd_ul(&device_memory[0], 1);
        if (idx < OUTPUT_BUFFER_SIZE) {
            device_memory[2 + idx] = key;
            device_memory[OUTPUT_BUFFER_SIZE + 2 + idx] = score;
        }
    }
}

#include "address.h"
#include "contract_address.h"
#include "contract_address2.h"
#include "contract_address3.h"


std::atomic<uint64_t> global_max_score{2};
uint32_t GRID_SIZE = 1U << 15;
std::atomic<bool> stop_requested{false};
std::atomic<int> active_workers{0};
std::atomic<bool> interrupted{false};
static_assert(std::atomic<bool>::is_always_lock_free, "signal flag must be lock-free");
void interrupt_handler(int) { interrupted.store(true, std::memory_order_relaxed); }
struct WorkerGuard { ~WorkerGuard() { --active_workers; } };

struct Candidate {
    _uint256 value;
    int score;
    bool inverted;
};
struct Message {
    uint64_t time;
    int status, device_index;
    cudaError_t error = cudaSuccess;
    std::vector<Candidate> records{};
    bool overflow = false;
};

std::queue<Message> message_queue;
std::mutex message_queue_mutex;
std::condition_variable message_queue_space;
std::vector<run_state::DeviceProgress> progress;

void enqueue_message(Message m, uint64_t work = 0) {
    std::unique_lock<std::mutex> lock(message_queue_mutex);
    auto& device = progress[m.device_index];
    if (m.status) device.failed = true;
    else device.complete(m.time, work);
    message_queue_space.wait(lock, [] { return message_queue.size() < 64; });
    message_queue.push(std::move(m));
}

uint64_t milliseconds() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

struct CudaFailure { cudaError_t code; };
void check_cuda(cudaError_t code) {
    if (code != cudaSuccess) throw CudaFailure{code};
}

// Each worker owns exactly one device. Reset releases its device allocations;
// pinned allocations must also be released on exceptions.
struct WorkerResources {
    CurvePoint* thread_points = nullptr;
    uint64_t* results = nullptr;
    ~WorkerResources() {
        if (thread_points) cudaFreeHost(thread_points);
        if (results) cudaFreeHost(results);
        cudaDeviceReset();
    }
};

void host_thread(int device, int device_index, int score_method, int mode,
                 Address origin_address, Address deployer_address, _uint256 bytecode,
                 bool split_mode, CurvePoint public_base, run_state::Deadline deadline) {
    const uint64_t grid_work = uint64_t(BLOCK_SIZE) * GRID_SIZE * THREAD_WORK;
    auto stopped = [&] {
        return stop_requested.load() || interrupted.load() || deadline.reached(milliseconds());
    };
    if (stopped()) return;
    check_cuda(cudaSetDevice(device));
    WorkerResources resources;
    const bool points = mode <= 1;
    CurvePoint* block_offsets = nullptr;
    CurvePoint* offsets = nullptr;
    const size_t result_bytes = (2 + OUTPUT_BUFFER_SIZE * 3) * sizeof(uint64_t);
    check_cuda(cudaHostAlloc(&resources.results, result_bytes, cudaHostAllocDefault));
    auto* buffer = resources.results;
    if (points) {
        check_cuda(cudaMalloc(&block_offsets, GRID_SIZE * sizeof(CurvePoint)));
        check_cuda(cudaMalloc(&offsets, uint64_t(GRID_SIZE) * BLOCK_SIZE * sizeof(CurvePoint)));
        check_cuda(cudaHostAlloc(&resources.thread_points, BLOCK_SIZE * sizeof(CurvePoint), cudaHostAllocWriteCombined));
    }

    _uint256 max_key;
    if (mode == 0 || mode == 1) {
        _uint256 GRID_WORK = cpu_mul_256_mod_p(cpu_mul_256_mod_p(_uint256{0, 0, 0, 0, 0, 0, 0, THREAD_WORK}, _uint256{0, 0, 0, 0, 0, 0, 0, BLOCK_SIZE}), _uint256{0, 0, 0, 0, 0, 0, 0, GRID_SIZE});
        max_key = _uint256{0x7FFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0x5D576E73, 0x57A4501D, 0xDFE92F46, 0x681B20A0};
        max_key = cpu_sub_256(max_key, GRID_WORK);
        max_key = cpu_sub_256(max_key, _uint256{0, 0, 0, 0, 0, 0, 0, THREAD_WORK});
        max_key = cpu_add_256(max_key, _uint256{0, 0, 0, 0, 0, 0, 0, 2});
    } else if (mode == 2 || mode == 3) {
        max_key = _uint256{0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF};
    }

    _uint256 base_random_key{0, 0, 0, 0, 0, 0, 0, 0};
    _uint256 random_key_increment{0, 0, 0, 0, 0, 0, 0, 0};
    int status = 0;
    if (mode == 0 || mode == 1) {
        status = generate_secure_random_key(base_random_key, max_key, 255);
        random_key_increment = cpu_mul_256_mod_p(cpu_mul_256_mod_p(uint32_to_uint256(BLOCK_SIZE), uint32_to_uint256(GRID_SIZE)), uint32_to_uint256(THREAD_WORK));
    } else if (mode == 2 || mode == 3) {
        status = generate_secure_random_key(base_random_key, max_key, 256);
        random_key_increment = cpu_mul_256_mod_p(cpu_mul_256_mod_p(uint32_to_uint256(BLOCK_SIZE), uint32_to_uint256(GRID_SIZE)), uint32_to_uint256(THREAD_WORK));
        base_random_key.h &= ~(THREAD_WORK - 1);
    }
    if (status) {
        enqueue_message(Message{milliseconds(), 10 + status, device_index});
        return;
    }
    _uint256 random_key = base_random_key;
    CurvePoint thread_offset{};
    if (points) {
        std::vector<CurvePoint> addends_host(THREAD_WORK - 1);
        CurvePoint p = G;
        for (auto& addend : addends_host) {
            addend = p;
            p = cpu_point_add(p, G);
        }
        check_cuda(cudaMemcpyToSymbol(addends, addends_host.data(), addends_host.size() * sizeof(CurvePoint)));
        std::vector<CurvePoint> starts(GRID_SIZE);
        CurvePoint block_offset = cpu_point_multiply(G, uint32_to_uint256(THREAD_WORK * BLOCK_SIZE));
        p = G;
        for (uint32_t i = 0; i < GRID_SIZE; ++i) {
            if (i % 256 == 0 && stopped()) return;
            starts[i] = p;
            p = cpu_point_add(p, block_offset);
        }
        check_cuda(cudaMemcpy(block_offsets, starts.data(), starts.size() * sizeof(CurvePoint), cudaMemcpyHostToDevice));
        thread_offset = cpu_point_multiply(G, uint32_to_uint256(THREAD_WORK));
    }

    // Complete the handoff before any fallible work on batch N+1.
    auto compute = [&] {
        if (points) {
            CurvePoint p = cpu_point_multiply(G, cpu_add_256(uint32_to_uint256(THREAD_WORK - 1), random_key));
            if (split_mode) p = checked_point_add(public_base, p);
            for (uint32_t i = 0; i < BLOCK_SIZE; ++i) {
                resources.thread_points[i] = p;
                p = cpu_point_add(p, thread_offset);
            }
            if (stopped()) return false;
            check_cuda(cudaMemcpyToSymbol(thread_offsets, resources.thread_points, BLOCK_SIZE * sizeof(CurvePoint)));
            gpu_address_init<<<GRID_SIZE/BLOCK_SIZE, BLOCK_SIZE>>>(block_offsets, offsets);
            check_cuda(cudaGetLastError());
        }
        run_state::reset_header(buffer, score_method == 2 || score_method == runs::method, global_max_score.load());
        check_cuda(cudaMemcpyToSymbol(device_memory, buffer, 2 * sizeof(uint64_t)));
        if (stopped()) return false;
        if (mode == 0)
            gpu_address_work<<<GRID_SIZE, BLOCK_SIZE>>>(score_method, offsets);
        else if (mode == 1)
            gpu_contract_address_work<<<GRID_SIZE, BLOCK_SIZE>>>(score_method, offsets);
        else if (mode == 2)
            gpu_contract2_address_work<<<GRID_SIZE, BLOCK_SIZE>>>(score_method, origin_address, random_key, bytecode);
        else
            gpu_contract3_address_work<<<GRID_SIZE, BLOCK_SIZE>>>(score_method, origin_address, deployer_address, random_key, bytecode);
        check_cuda(cudaGetLastError());
        check_cuda(cudaDeviceSynchronize());
        if (score_method == runs::method) {
            runs::read_batch(buffer, OUTPUT_BUFFER_SIZE, [&](size_t offset, size_t count) {
                check_cuda(cudaMemcpyFromSymbol(buffer + offset, device_memory,
                    count * sizeof(uint64_t), offset * sizeof(uint64_t), cudaMemcpyDeviceToHost));
            });
        } else {
            check_cuda(cudaMemcpyFromSymbol(buffer, device_memory, result_bytes));
        }
        return true;
    };
    auto handoff = [&] {
        Message m{milliseconds(), 0, device_index};
        const auto available = std::min<uint64_t>(buffer[0], OUTPUT_BUFFER_SIZE);
        m.overflow = buffer[0] > OUTPUT_BUFFER_SIZE;
        const uint64_t threshold = (score_method == 2 || score_method == runs::method) ? 1 :
            run_state::merge_score(global_max_score, buffer[1]);
        m.records.reserve(available);
        for (size_t i = 0; i < available; ++i) {
            const uint64_t score = buffer[2 + OUTPUT_BUFFER_SIZE + i];
            if (score < threshold) continue;
            const uint64_t offset = buffer[2 + i];
            const bool inverted = points && buffer[2 + OUTPUT_BUFFER_SIZE * 2 + i] != 0;
            _uint256 delta{0, 0, 0, 0, 0, 0, uint32_t(offset >> 32), uint32_t(offset)};
            if (points) delta = cpu_add_256(uint32_to_uint256(THREAD_WORK), delta);
            auto value = cpu_add_256(random_key, delta);
            if (inverted && !split_mode) value = cpu_sub_256(N, value);
            m.records.push_back({value, static_cast<int>(score), inverted});
        }
        // Stop issuing new batches, then compare every candidate already in flight.
        if (score_method == runs::method && !m.records.empty()) stop_requested = true;
        const bool more = !m.overflow;
        enqueue_message(std::move(m), grid_work * (points ? 2 : 1));
        return more;
    };
    auto advance = [&] {
        random_key = cpu_add_256(random_key, random_key_increment);
        if (points && gte_256(random_key, max_key)) random_key = cpu_sub_256(random_key, max_key);
    };
    run_state::batches(stopped, compute, handoff, advance);
}


void report_progress(const std::vector<int>& ids, uint64_t start, uint64_t& last, uint64_t written) {
    std::vector<run_state::DeviceProgress> snapshot;
    size_t depth;
    uint64_t now;
    {
        std::lock_guard<std::mutex> lock(message_queue_mutex);
        now = milliseconds();
        depth = message_queue.size();
        snapshot = progress;
        for (auto& p : progress) p.previous_checked = p.checked;
    }
    double total = 0;
    for (size_t i = 0; i < snapshot.size(); ++i) {
        auto& p = snapshot[i];
        auto age = p.age(now, start);
        const char* status = p.failed ? "error" : age > 30000 ? "stale" :
                             !p.batches ? "starting" : "recent";
        double rate = p.sample(now - last);
        total += rate;
        run_log::line(stdout, "DEVICE %d %s batches=%" PRIu64 " checked=%" PRIu64 " completion_age_ms=%" PRIu64
                      " last_queue_ms=%" PRIu64 " window_Mps=%.2f",
                      ids[i], status, p.batches, p.checked, age, p.queue_delay, rate);
    }
    run_log::line(stdout, "Heartbeat: active_workers=%d verified=%" PRIu64
                  " queue=%zu window_ms=%" PRIu64 " Total: %.2fM/s",
                  active_workers.load(), written, depth, now - last, total);
    last = now;
}

// Human-readable progress is public; result records are file-only.
int main(int argc, char *argv[]) {
    if (argc == 2 && (std::string(argv[1]) == "--help" || std::string(argv[1]) == "-h")) {
        printf("See README.md: select devices, mode, pattern, output, and --public-key or explicit plaintext.\n"
               "--runs [--full-tens HEX6]: EOA or --contract, --public-key only, one winner per base.\n");
        return 0;
    }
    RunOptions options;
    CurvePoint public_base{};
    try {
        options = parse_options(argc, argv);
        if (!options.public_key.empty()) public_base = parse_public_key(options.public_key);
    } catch (const std::exception &e) {
        fprintf(stderr, "Invalid configuration: %s\n", e.what());
        return 2;
    }
    const bool split_mode = !options.public_key.empty();
    GRID_SIZE = 1U << options.work_scale;
    int score_method = options.score;
    int mode = options.mode;
    const char *input_file = options.bytecode.c_str();
    const char *input_address = options.origin.c_str();
    const char *input_deployer_address = options.deployer.c_str();
    const char *output_file = options.output.c_str();
    int num_devices = static_cast<int>(options.devices.size());
    int *device_ids = options.devices.data();
    PatternMask pattern=make_pattern_mask(options.prefix,options.suffix);
    int device_count = 0;
    cudaError_t err = cudaGetDeviceCount(&device_count);
    if (err != cudaSuccess || device_count == 0) {
        fprintf(stderr, "No CUDA devices found or driver error: %s\n", cudaGetErrorString(err));
        return 1;
    }
    for (int device : options.devices) {
        if (device >= device_count) {
            fprintf(stderr, "Invalid device %d (valid 0..%d)\n", device, device_count-1);
            return 2;
        }
        if ((err = cudaSetDevice(device)) != cudaSuccess ||
            (err = cudaMemcpyToSymbol(device_pattern, &pattern, sizeof(pattern))) != cudaSuccess ||
            (score_method == runs::method &&
             (err = cudaMemcpyToSymbol(device_full_tens, &options.full_tens, sizeof(options.full_tens))) != cudaSuccess)) {
            fprintf(stderr, "CUDA configuration failed for device %d: %s\n", device, cudaGetErrorString(err));
            return 1;
        }
    }

    _uint256 bytecode_hash{};
    if (mode == 2 || mode == 3) {
        std::ifstream infile(input_file, std::ios::binary | std::ios::ate);
        auto size = infile.tellg();
        // Ethereum initcode size limit (EIP-3860); allow optional 0x and CRLF.
        if (!infile || size <= 0 || size > 98308) {
            fprintf(stderr, "Invalid or unreadable bytecode file\n");
            return 2;
        }
        std::string hex(static_cast<size_t>(size), '\0');
        infile.seekg(0);
        if (!infile.read(hex.data(), size)) {
            fprintf(stderr, "Incomplete bytecode read\n");
            return 2;
        }
        try {
            while (!hex.empty() && (hex.back() == '\n' || hex.back() == '\r')) hex.pop_back();
            hex = normalized_hex(hex, 2, 98304);
            if (hex.size() % 2) throw std::invalid_argument("odd bytecode length");
            auto nibble = [](char c) { return c <= '9' ? c-'0' : c-'a'+10; };
            std::vector<uint8_t> bytecode(hex.size()/2);
            for (size_t i=0; i<bytecode.size(); ++i)
                bytecode[i] = static_cast<uint8_t>((nibble(hex[2*i])<<4) | nibble(hex[2*i+1]));
            bytecode_hash = cpu_full_keccak(bytecode.data(), static_cast<uint32_t>(bytecode.size()));
        } catch (const std::invalid_argument&) {
            fprintf(stderr, "Invalid hex bytecode\n");
            return 2;
        }
    }

    Address origin_address = {0, 0, 0, 0, 0};
    if (mode == 2 || mode == 3) {
        if (strlen(input_address) == 42) {
            input_address += 2;
        }
        char substr[9]{};

        #define round(i, offset) \
        strncpy(substr, input_address + offset * 8, 8); \
        if (!is_hex(substr[0]) || !is_hex(substr[1]) || !is_hex(substr[2]) || !is_hex(substr[3]) || !is_hex(substr[4]) || !is_hex(substr[5]) || !is_hex(substr[6]) || !is_hex(substr[7])) { \
            printf("[DEBUG] Exiting early due to invalid origin address\n"); \
            printf("Invalid origin address.\n"); \
            return 1; \
        } \
        origin_address.i = strtoull(substr, 0, 16);

        round(a, 0)
        round(b, 1)
        round(c, 2)
        round(d, 3)
        round(e, 4)

        #undef round
    }

    Address deployer_address = {0, 0, 0, 0, 0};
    if (mode == 3) {
        if (strlen(input_deployer_address) == 42) {
            input_deployer_address += 2;
        }
        char substr[9]{};

        #define round(i, offset) \
        strncpy(substr, input_deployer_address + offset * 8, 8); \
        if (!is_hex(substr[0]) || !is_hex(substr[1]) || !is_hex(substr[2]) || !is_hex(substr[3]) || !is_hex(substr[4]) || !is_hex(substr[5]) || !is_hex(substr[6]) || !is_hex(substr[7])) { \
            printf("[DEBUG] Exiting early due to invalid deployer address\n"); \
            printf("Invalid deployer address.\n"); \
            return 1; \
        } \
        deployer_address.i = strtoull(substr, 0, 16);

        round(a, 0)
        round(b, 1)
        round(c, 2)
        round(d, 3)
        round(e, 4)

        #undef round
    }


    run_log::init();
    FILE* outfile = result_file::open_new(output_file);
    if (!outfile) {
        run_log::line(stderr, "Cannot create a new result file; choose a fresh output path.");
        return 1;
    }
    if (split_mode && !result_file::write_header(outfile, options.public_key)) {
        fclose(outfile);
        run_log::line(stderr, "Could not persist public-key header");
        return 1;
    }
    if (options.allow_plaintext)
        run_log::line(stderr, "WARNING: plaintext output is for trusted local devices only.");
    std::signal(SIGINT, interrupt_handler);
    std::signal(SIGTERM, interrupt_handler);
    std::vector<std::thread> threads;
    run_state::Deadline deadline{milliseconds(), options.max_seconds * 1000};
    run_state::Outcome out{options.max_results};
    runs::Winner winner;
    progress.resize(num_devices);
    active_workers = num_devices;
    try {
        threads.reserve(num_devices);
        for (int i = 0; i < num_devices; ++i)
            threads.emplace_back([&,i] {
                WorkerGuard worker;
                try {
                    host_thread(device_ids[i], i, score_method, mode, origin_address, deployer_address,
                                bytecode_hash, split_mode, public_base, deadline);
                } catch (const CudaFailure& e) {
                    enqueue_message(Message{milliseconds(), 1, i, e.code});
                } catch (const std::exception&) {
                    enqueue_message(Message{milliseconds(), 21, i});
                }
            });
    } catch (const std::exception&) {
        active_workers -= num_devices - static_cast<int>(threads.size());
        run_log::line(stderr, "Could not start all workers");
        stop_requested = true;
        out.startup_failed = true;
    }

    uint64_t last_report = deadline.start_ms;
    auto poll_control = [&] {
        const auto now = milliseconds();
        out.interrupted |= interrupted.load();
        out.timed_out |= deadline.reached(now);
        if (out.stop()) stop_requested = true;
        if (now - last_report >= 10000)
            report_progress(options.devices, deadline.start_ms, last_report, out.saved);
    };
    while (true) {
        poll_control();
        Message m{};
        {
            std::unique_lock<std::mutex> lock(message_queue_mutex);
            if (message_queue.empty()) {
                // Every producer enqueues before decrementing active_workers.
                if (active_workers == 0) break;
                lock.unlock();
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                continue;
            }
            m = std::move(message_queue.front());
            message_queue.pop();
            if (!m.status) progress[m.device_index].consume(m.time, milliseconds());
            message_queue_space.notify_one();
        }
        const int device = device_ids[m.device_index];
        if (m.status) {
            ++out.device_errors;
            run_log::line(stderr, "Device %d stopped with error %d (CUDA %d)", device, m.status, int(m.error));
            continue;
        }
        if (m.overflow)
            run_log::line(stderr, "Device %d exceeded batch result buffer (%d); matches omitted.", device, OUTPUT_BUFFER_SIZE);
        auto store_record = [&](size_t i) {
            using run_state::RecordStatus;
            try {
                const auto& candidate = m.records[i];
                const auto k = candidate.value;
                const bool inv = candidate.inverted;
                Address a{};
                if (mode==0 || mode==1) {
                    if (eqeq_256(k,_uint256{}) || gte_256(k,N)) throw std::runtime_error("invalid scalar candidate");
                    CurvePoint q=split_mode?split_point(public_base,k,inv):cpu_point_multiply(G,k);
                    if (!on_curve(q)) throw std::runtime_error("invalid point");
                    a=cpu_calculate_address(q.x,q.y);
                    if(mode==1) a=cpu_calculate_contract_address(a);
                } else if(mode==2) a=cpu_calculate_contract_address2(origin_address,k,bytecode_hash);
                else {
                    _uint256 salt=cpu_calculate_create3_salt(origin_address,k);
                    Address proxy=cpu_calculate_contract_address2(deployer_address,salt,bytecode_hash);
                    a=cpu_calculate_contract_address(proxy,1);
                }
                char address[41]{};
                snprintf(address,sizeof(address),"%08x%08x%08x%08x%08x",a.a,a.b,a.c,a.d,a.e);
                std::string hex=address;
                if (score_method == runs::method) {
                    winner.consider(hex, candidate.score, options.full_tens, k, inv, device);
                    return RecordStatus::staged;
                }
                if (score_method==2 &&
                    (hex.compare(0,options.prefix.size(),options.prefix) ||
                     hex.compare(hex.size()-options.suffix.size(),options.suffix.size(),options.suffix)))
                    throw std::runtime_error("CPU-recomputed address did not match requested pattern");
                if (score_method!=2) {
                    int score=0;
                    for(size_t pos=0;pos<hex.size();pos+=2) {
                        if(hex[pos]=='0'&&hex[pos+1]=='0') ++score;
                        else if(score_method==0) break;
                    }
                    if(score != candidate.score) throw std::runtime_error("CPU score mismatch");
                }
                const char *kind=split_mode?"Tweak":mode<=1?"PrivateKey":"Salt";
                if (!result_file::write_record(outfile, mode, candidate.score, device, kind, k, split_mode && inv, address)) {
                    run_log::line(stderr, "Result persistence failed");
                    return RecordStatus::io_error;
                }
                return RecordStatus::saved;
            } catch (const std::exception&) {
                run_log::line(stderr, "Candidate rejected by CPU verification");
                return RecordStatus::invalid;
            }
        };
        const uint64_t before = out.saved;
        run_state::consume(out, m.records.size(), m.overflow, poll_control, store_record);
        if (out.saved != before)
            run_log::line(stdout, "Verified records: %" PRIu64, out.saved);
    }
    for (auto& th : threads) if (th.joinable()) th.join();
    if (winner.rank && out.can_persist()) {
        bool saved = result_file::write_record(outfile, mode, 1, winner.device, "Tweak",
            winner.tweak, winner.negated, winner.address.c_str(), winner.classes.c_str());
        out.record(saved ? run_state::RecordStatus::saved : run_state::RecordStatus::io_error);
        if (!saved) run_log::line(stderr, "Result persistence failed");
    }
    if (fclose(outfile) != 0) out.io_failed = true;
    out.interrupted |= interrupted.load();
    out.timed_out |= deadline.reached(milliseconds());
    report_progress(options.devices, deadline.start_ms, last_report, out.saved);
    run_log::line(stdout,
        "{\"event\":\"stopped\",\"reason\":\"%s\",\"exit\":%d,\"verified\":%" PRIu64
        ",\"skipped\":%" PRIu64 ",\"device_errors\":%u,\"startup_failed\":%d,"
        "\"overflow\":%d,\"timed_out\":%d,\"interrupted\":%d,\"output_error\":%d,\"invalid\":%d}",
        out.reason(), out.exit_code(), out.saved, out.skipped, out.device_errors, int(out.startup_failed),
        int(out.overflow), int(out.timed_out), int(out.interrupted), int(out.io_failed), int(out.invalid));
    return out.exit_code();
}
