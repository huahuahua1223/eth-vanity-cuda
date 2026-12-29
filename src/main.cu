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
#include <iomanip>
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

__device__ void handle_output(int score_method, Address a, uint64_t key, bool inv) {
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
                device_memory[OUTPUT_BUFFER_SIZE * 2 + 2 + idx] = inv;
            }
        }
        return;
    }

    if (score >= device_memory[1]) {
        atomicMax_ul(&device_memory[1], score);
        if (score >= device_memory[1]) {
            uint64_t idx = atomicAdd_ul(&device_memory[0], 1);
            if (idx < OUTPUT_BUFFER_SIZE) {
                device_memory[2 + idx] = key;
                device_memory[OUTPUT_BUFFER_SIZE + 2 + idx] = score;
                device_memory[OUTPUT_BUFFER_SIZE * 2 + 2 + idx] = inv;
            }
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

    if (score >= device_memory[1]) {
        atomicMax_ul(&device_memory[1], score);
        if (score >= device_memory[1]) {
            uint64_t idx = atomicAdd_ul(&device_memory[0], 1);
            if (idx < OUTPUT_BUFFER_SIZE) {
                device_memory[2 + idx] = key;
                device_memory[OUTPUT_BUFFER_SIZE + 2 + idx] = score;
            }
        }
    }
}

#include "address.h"
#include "contract_address.h"
#include "contract_address2.h"
#include "contract_address3.h"


int global_max_score = 0;
std::mutex global_max_score_mutex;
uint32_t GRID_SIZE = 1U << 15;
std::atomic<bool> stop_requested{false};
std::atomic<int> active_workers{0};
volatile std::sig_atomic_t interrupted = 0;
void interrupt_handler(int) { interrupted = 1; }
struct WorkerGuard { ~WorkerGuard() { --active_workers; } };

struct Message {
    uint64_t time;

    int status;
    int device_index;
    cudaError_t error;

    double speed;
    int results_count;
    _uint256* results;
    int* scores;
    bool* inversions = nullptr;
    bool overflow = false;
};

std::queue<Message> message_queue;
std::mutex message_queue_mutex;
std::condition_variable message_queue_space;
void enqueue_message(Message m) {
    std::unique_lock<std::mutex> lock(message_queue_mutex);
    message_queue_space.wait(lock, [] { return message_queue.size() < 64; });
    message_queue.push(m);
}


#define gpu_assert(call) { \
    cudaError_t e = call; \
    if (e != cudaSuccess) { \
        enqueue_message(Message{milliseconds(), 1, device_index, e}); \
        cudaDeviceSynchronize(); \
        if (thread_offsets_host != 0) { cudaFreeHost(thread_offsets_host); } \
        if (device_memory_host != 0) { cudaFreeHost(device_memory_host); } \
        cudaDeviceReset(); \
        return; \
    } \
}

uint64_t milliseconds() {
    return (std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())).count();
}


void host_thread(int device, int device_index, int score_method, int mode, Address origin_address, Address deployer_address, _uint256 bytecode, bool split_mode, CurvePoint public_base) {
    uint64_t GRID_WORK = ((uint64_t)BLOCK_SIZE * (uint64_t)GRID_SIZE * (uint64_t)THREAD_WORK);

    CurvePoint* block_offsets = 0;
    CurvePoint* offsets = 0;
    CurvePoint* thread_offsets_host = 0;

    uint64_t* device_memory_host = 0;
    uint64_t* max_score_host;
    uint64_t* output_counter_host;
    uint64_t* output_buffer_host;
    uint64_t* output_buffer2_host;
    uint64_t* output_buffer3_host;

    if (auto error = cudaSetDevice(device); error != cudaSuccess) {
        enqueue_message(Message{milliseconds(), 1, device_index, error});
        return;
    }

    gpu_assert(cudaHostAlloc(&device_memory_host, (2 + OUTPUT_BUFFER_SIZE * 3) * sizeof(uint64_t), cudaHostAllocDefault))
    output_counter_host = device_memory_host;
    max_score_host = device_memory_host + 1;
    output_buffer_host = max_score_host + 1;
    output_buffer2_host = output_buffer_host + OUTPUT_BUFFER_SIZE;
    output_buffer3_host = output_buffer2_host + OUTPUT_BUFFER_SIZE;

    output_counter_host[0] = 0;
    max_score_host[0] = (score_method == 2) ? 1 : 2;
    gpu_assert(cudaMemcpyToSymbol(device_memory, device_memory_host, 2 * sizeof(uint64_t)));
    gpu_assert(cudaDeviceSynchronize())


    if (mode == 0 || mode == 1) {
        gpu_assert(cudaMalloc(&block_offsets, GRID_SIZE * sizeof(CurvePoint)))
        gpu_assert(cudaMalloc(&offsets, (uint64_t)GRID_SIZE * BLOCK_SIZE * sizeof(CurvePoint)))
        gpu_assert(cudaHostAlloc(&thread_offsets_host, BLOCK_SIZE * sizeof(CurvePoint), cudaHostAllocWriteCombined))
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
    int status;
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
        cudaFreeHost(device_memory_host);
        if (thread_offsets_host) cudaFreeHost(thread_offsets_host);
        cudaDeviceReset();
        return;
    }
    _uint256 random_key = base_random_key;

    if (mode == 0 || mode == 1) {
        CurvePoint* addends_host = new CurvePoint[THREAD_WORK - 1];
        CurvePoint p = G;
        for (int i = 0; i < THREAD_WORK - 1; i++) {
            addends_host[i] = p;
            p = cpu_point_add(p, G);
        }
        gpu_assert(cudaMemcpyToSymbol(addends, addends_host, (THREAD_WORK - 1) * sizeof(CurvePoint)))
        delete[] addends_host;

        CurvePoint* block_offsets_host = new CurvePoint[GRID_SIZE];
        CurvePoint block_offset = cpu_point_multiply(G, _uint256{0, 0, 0, 0, 0, 0, 0, THREAD_WORK * BLOCK_SIZE});
        p = G;
        for (int i = 0; i < GRID_SIZE; i++) {
            block_offsets_host[i] = p;
            p = cpu_point_add(p, block_offset);
        }
        gpu_assert(cudaMemcpy(block_offsets, block_offsets_host, GRID_SIZE * sizeof(CurvePoint), cudaMemcpyHostToDevice))
        delete[] block_offsets_host;
    }

    if (mode == 0 || mode == 1) {
        cudaStream_t streams[2];
        gpu_assert(cudaStreamCreate(&streams[0]))
        gpu_assert(cudaStreamCreate(&streams[1]))
        
        _uint256 previous_random_key = random_key;
        bool first_iteration = true;
        uint64_t start_time;
        uint64_t end_time;
        double elapsed;
        const CurvePoint thread_offset = cpu_point_multiply(G, uint32_to_uint256(THREAD_WORK));

        while (!stop_requested.load()) {
            if (!first_iteration) {
                if (mode == 0) {
                    gpu_address_work<<<GRID_SIZE, BLOCK_SIZE, 0, streams[0]>>>(score_method, offsets);
                } else {
                    gpu_contract_address_work<<<GRID_SIZE, BLOCK_SIZE, 0, streams[0]>>>(score_method, offsets);
                }
                gpu_assert(cudaGetLastError())
            }

            if (!first_iteration) {
                previous_random_key = random_key;
                random_key = cpu_add_256(random_key, random_key_increment);
                if (gte_256(random_key, max_key)) {
                    random_key = cpu_sub_256(random_key, max_key);
                }
            }
            CurvePoint p = cpu_point_multiply(G, cpu_add_256(_uint256{0, 0, 0, 0, 0, 0, 0, THREAD_WORK - 1}, random_key));
            if (split_mode) {
                try { p = checked_point_add(public_base, p); }
                catch (const std::invalid_argument&) {
                    // This astronomically unlikely range includes the zero/infinity case.
                    // Fail visibly rather than emitting an invalid output.
                    enqueue_message(Message{milliseconds(), 20, device_index});
                    cudaDeviceSynchronize();
                    cudaFreeHost(thread_offsets_host);
                    cudaFreeHost(device_memory_host);
                    cudaDeviceReset();
                    return;
                }
            }
            for (int i = 0; i < BLOCK_SIZE; i++) {
                thread_offsets_host[i] = p;
                p = cpu_point_add(p, thread_offset);
            }
            gpu_assert(cudaMemcpyToSymbolAsync(thread_offsets, thread_offsets_host, BLOCK_SIZE * sizeof(CurvePoint), 0, cudaMemcpyHostToDevice, streams[1]));
            gpu_assert(cudaStreamSynchronize(streams[1]))
            gpu_assert(cudaStreamSynchronize(streams[0]))

            if (!first_iteration) {
                end_time = milliseconds();
                elapsed = (end_time - start_time) / 1000.0;
            }
            start_time = milliseconds();

            gpu_address_init<<<GRID_SIZE/BLOCK_SIZE, BLOCK_SIZE, 0, streams[0]>>>(block_offsets, offsets);
            gpu_assert(cudaGetLastError())
            if (!first_iteration) {
                gpu_assert(cudaMemcpyFromSymbolAsync(device_memory_host, device_memory, (2 + OUTPUT_BUFFER_SIZE * 3) * sizeof(uint64_t), 0, cudaMemcpyDeviceToHost, streams[1]))
                gpu_assert(cudaStreamSynchronize(streams[1]))
            }
            if (!first_iteration) {
                global_max_score_mutex.lock();
                if (output_counter_host[0] != 0) {
                    if (max_score_host[0] > global_max_score) {
                        global_max_score = max_score_host[0];
                    } else {
                        max_score_host[0] = global_max_score;
                    }
                }
                global_max_score_mutex.unlock();

                double speed = GRID_WORK / std::max(elapsed, 0.001) / 1000000.0 * 2;
                const bool overflow = output_counter_host[0] > OUTPUT_BUFFER_SIZE;
                const uint64_t available = std::min<uint64_t>(output_counter_host[0], OUTPUT_BUFFER_SIZE);
                if (output_counter_host[0] != 0) {
                    int valid_results = 0;

                    for (int i = 0; i < available; i++) {
                        if (output_buffer2_host[i] < max_score_host[0]) { continue; }
                        valid_results++;
                    }

                    if (valid_results > 0) {
                        _uint256* results = new _uint256[valid_results];
                        int* scores = new int[valid_results];
                        bool* inversions = new bool[valid_results];
                        valid_results = 0;

                        for (int i = 0; i < available; i++) {
                            if (output_buffer2_host[i] < max_score_host[0]) { continue; }

                            uint64_t k_offset = output_buffer_host[i];
                            _uint256 k = cpu_add_256(previous_random_key, cpu_add_256(_uint256{0, 0, 0, 0, 0, 0, 0, THREAD_WORK}, _uint256{0, 0, 0, 0, 0, 0, (uint32_t)(k_offset >> 32), (uint32_t)(k_offset & 0xFFFFFFFF)}));

                            if (!split_mode && output_buffer3_host[i]) {
                                k = cpu_sub_256(N, k);
                            }
                
                            int idx = valid_results++;
                            results[idx] = k;
                            scores[idx] = output_buffer2_host[i];
                            inversions[idx] = output_buffer3_host[i] != 0;
                        }

                        enqueue_message(Message{end_time, 0, device_index, cudaSuccess, speed, valid_results, results, scores, inversions, overflow});
                    } else {
                        enqueue_message(Message{end_time, 0, device_index, cudaSuccess, speed, 0, nullptr, nullptr, nullptr, overflow});
                    }
                } else {
                    enqueue_message(Message{end_time, 0, device_index, cudaSuccess, speed, 0, nullptr, nullptr, nullptr, overflow});
                }
            }

            if (!first_iteration && output_counter_host[0] > OUTPUT_BUFFER_SIZE) break;
            if (!first_iteration) {
                output_counter_host[0] = 0;
                gpu_assert(cudaMemcpyToSymbolAsync(device_memory, device_memory_host, sizeof(uint64_t), 0, cudaMemcpyHostToDevice, streams[1]));
                gpu_assert(cudaStreamSynchronize(streams[1]))
            }
            gpu_assert(cudaStreamSynchronize(streams[0]))
            first_iteration = false;
        }
    }

    if (mode == 2) {
        while (!stop_requested.load()) {
            uint64_t start_time = milliseconds();
            gpu_contract2_address_work<<<GRID_SIZE, BLOCK_SIZE>>>(score_method, origin_address, random_key, bytecode);
            gpu_assert(cudaGetLastError())

            gpu_assert(cudaDeviceSynchronize())
            gpu_assert(cudaMemcpyFromSymbol(device_memory_host, device_memory, (2 + OUTPUT_BUFFER_SIZE * 3) * sizeof(uint64_t)))

            uint64_t end_time = milliseconds();
            double elapsed = (end_time - start_time) / 1000.0;

            global_max_score_mutex.lock();
            if (output_counter_host[0] != 0) {
                if (max_score_host[0] > global_max_score) {
                    global_max_score = max_score_host[0];
                } else {
                    max_score_host[0] = global_max_score;
                }
            }
            global_max_score_mutex.unlock();

            double speed = GRID_WORK / std::max(elapsed, 0.001) / 1000000.0;
            const bool overflow = output_counter_host[0] > OUTPUT_BUFFER_SIZE;
            const uint64_t available = std::min<uint64_t>(output_counter_host[0], OUTPUT_BUFFER_SIZE);
            if (output_counter_host[0] != 0) {
                int valid_results = 0;

                for (int i = 0; i < available; i++) {
                    if (output_buffer2_host[i] < max_score_host[0]) { continue; }
                    valid_results++;
                }

                if (valid_results > 0) {
                    _uint256* results = new _uint256[valid_results];
                    int* scores = new int[valid_results];
                    valid_results = 0;

                    for (int i = 0; i < available; i++) {
                        if (output_buffer2_host[i] < max_score_host[0]) { continue; }

                        uint64_t k_offset = output_buffer_host[i];
                        _uint256 k = cpu_add_256(random_key, _uint256{0, 0, 0, 0, 0, 0, (uint32_t)(k_offset >> 32), (uint32_t)(k_offset & 0xFFFFFFFF)});
            
                        int idx = valid_results++;
                        results[idx] = k;
                        scores[idx] = output_buffer2_host[i];
                    }

                    enqueue_message(Message{end_time, 0, device_index, cudaSuccess, speed, valid_results, results, scores, nullptr, overflow});
                } else {
                    enqueue_message(Message{end_time, 0, device_index, cudaSuccess, speed, 0, nullptr, nullptr, nullptr, overflow});
                }
            } else {
                enqueue_message(Message{end_time, 0, device_index, cudaSuccess, speed, 0, nullptr, nullptr, nullptr, overflow});
            }

            if (overflow) break;
            random_key = cpu_add_256(random_key, random_key_increment);

            output_counter_host[0] = 0;
            gpu_assert(cudaMemcpyToSymbol(device_memory, device_memory_host, sizeof(uint64_t)));
        }
    }

    if (mode == 3) {
        while (!stop_requested.load()) {
            uint64_t start_time = milliseconds();
            gpu_contract3_address_work<<<GRID_SIZE, BLOCK_SIZE>>>(score_method, origin_address, deployer_address, random_key, bytecode);
            gpu_assert(cudaGetLastError())

            gpu_assert(cudaDeviceSynchronize())
            gpu_assert(cudaMemcpyFromSymbol(device_memory_host, device_memory, (2 + OUTPUT_BUFFER_SIZE * 3) * sizeof(uint64_t)))

            uint64_t end_time = milliseconds();
            double elapsed = (end_time - start_time) / 1000.0;

            global_max_score_mutex.lock();
            if (output_counter_host[0] != 0) {
                if (max_score_host[0] > global_max_score) {
                    global_max_score = max_score_host[0];
                } else {
                    max_score_host[0] = global_max_score;
                }
            }
            global_max_score_mutex.unlock();

            double speed = GRID_WORK / std::max(elapsed, 0.001) / 1000000.0;
            const bool overflow = output_counter_host[0] > OUTPUT_BUFFER_SIZE;
            const uint64_t available = std::min<uint64_t>(output_counter_host[0], OUTPUT_BUFFER_SIZE);
            if (output_counter_host[0] != 0) {
                int valid_results = 0;

                for (int i = 0; i < available; i++) {
                    if (output_buffer2_host[i] < max_score_host[0]) { continue; }
                    valid_results++;
                }

                if (valid_results > 0) {
                    _uint256* results = new _uint256[valid_results];
                    int* scores = new int[valid_results];
                    valid_results = 0;

                    for (int i = 0; i < available; i++) {
                        if (output_buffer2_host[i] < max_score_host[0]) { continue; }

                        uint64_t k_offset = output_buffer_host[i];
                        _uint256 k = cpu_add_256(random_key, _uint256{0, 0, 0, 0, 0, 0, (uint32_t)(k_offset >> 32), (uint32_t)(k_offset & 0xFFFFFFFF)});
            
                        int idx = valid_results++;
                        results[idx] = k;
                        scores[idx] = output_buffer2_host[i];
                    }

                    enqueue_message(Message{end_time, 0, device_index, cudaSuccess, speed, valid_results, results, scores, nullptr, overflow});
                } else {
                    enqueue_message(Message{end_time, 0, device_index, cudaSuccess, speed, 0, nullptr, nullptr, nullptr, overflow});
                }
            } else {
                enqueue_message(Message{end_time, 0, device_index, cudaSuccess, speed, 0, nullptr, nullptr, nullptr, overflow});
            }

            if (overflow) break;
            random_key = cpu_add_256(random_key, random_key_increment);

            output_counter_host[0] = 0;
            gpu_assert(cudaMemcpyToSymbol(device_memory, device_memory_host, sizeof(uint64_t)));
        }
    }
    cudaDeviceSynchronize();
    if (thread_offsets_host) cudaFreeHost(thread_offsets_host);
    if (device_memory_host) cudaFreeHost(device_memory_host);
    cudaDeviceReset();
}


void print_speeds(int num_devices, int* device_ids, double* speeds) {

    double total = 0.0;
    for (int i = 0; i < num_devices; i++) {
        total += speeds[i];
    }

    printf("Total: %.2fM/s", total);
    for (int i = 0; i < num_devices; i++) {
        printf("  DEVICE %d: %.2fM/s", device_ids[i], speeds[i]);
    }
}


// Human-readable progress is public; result records are file-only.
int main(int argc, char *argv[]) {
    if (argc == 2 && (std::string(argv[1]) == "--help" || std::string(argv[1]) == "-h")) {
        printf("See README.md: select devices, mode, pattern, output, and --public-key or explicit plaintext.\n");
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
            (err = cudaMemcpyToSymbol(device_pattern, &pattern, sizeof(pattern))) != cudaSuccess) {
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
        if (nothex(substr[0]) || nothex(substr[1]) || nothex(substr[2]) || nothex(substr[3]) || nothex(substr[4]) || nothex(substr[5]) || nothex(substr[6]) || nothex(substr[7])) { \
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
        if (nothex(substr[0]) || nothex(substr[1]) || nothex(substr[2]) || nothex(substr[3]) || nothex(substr[4]) || nothex(substr[5]) || nothex(substr[6]) || nothex(substr[7])) { \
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
    #undef nothex


    // New file only; never write to a symlink or append to historical results.
    FILE *outfile = nullptr;
#ifdef _WIN64
    if (fopen_s(&outfile, output_file, "wx") != 0) outfile=nullptr;
#else
    int fd = open(output_file, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd >= 0) { outfile=fdopen(fd, "w"); if (!outfile) close(fd); }
#endif
    if (!outfile) {
        fprintf(stderr, "Cannot create a new result file; choose a fresh output path.\n");
        return 1;
    }
    if (split_mode && (fprintf(outfile,"public_key=%s\n",options.public_key.c_str())<0 || fflush(outfile)!=0
#ifndef _WIN64
        || fsync(fileno(outfile))!=0
#endif
    )) { fclose(outfile); fprintf(stderr,"Could not persist public-key header\n"); return 1; }
    if (options.allow_plaintext)
        fprintf(stderr, "WARNING: local plaintext key file requested. Never use this on an untrusted rented host.\n");
    std::signal(SIGINT, interrupt_handler);
    std::signal(SIGTERM, interrupt_handler);
    std::vector<std::thread> threads;
    uint64_t global_start_time = milliseconds();
    active_workers = num_devices;
    int exit_status=0;
    try {
        for (int i = 0; i < num_devices; i++)
            threads.emplace_back([&,i] {
                WorkerGuard worker;
                try {
                    host_thread(device_ids[i], i, score_method, mode, origin_address, deployer_address, bytecode_hash, split_mode, public_base);
                } catch (const std::exception&) {
                    // Do not print exception details; a failing worker must not kill
                    // every other GPU or expose any result values.
                    enqueue_message(Message{milliseconds(), 21, i});
                    cudaDeviceReset();
                }
            });
    } catch (const std::exception &e) {
        active_workers -= num_devices-static_cast<int>(threads.size());
        fprintf(stderr,"Could not start all workers: %s\n",e.what());
        stop_requested=true; exit_status=1;
    }
    std::vector<double> speeds(num_devices,0.0);
    uint64_t written=0;
    uint64_t last_heartbeat=global_start_time;
    std::vector<uint64_t> last_progress(num_devices,global_start_time);
    bool overflow_failure=false, output_failed=false;
    while (true) {
        if (interrupted || (options.max_seconds && milliseconds()-global_start_time >= options.max_seconds*1000))
            stop_requested=true;
        if(milliseconds()-last_heartbeat>=10000) {
            last_heartbeat=milliseconds();
            for(int i=0;i<num_devices;++i)
                if(last_heartbeat-last_progress[i]>30000) speeds[i]=0.0;
            printf("\nHeartbeat: active_workers=%d verified=%" PRIu64 " ",active_workers.load(),written);
            print_speeds(num_devices,device_ids,speeds.data()); printf("\n"); fflush(stdout);
        }
        Message m{};
        bool have_message=false;
        {
            std::lock_guard<std::mutex> lock(message_queue_mutex);
            if (!message_queue.empty()) {
                m=message_queue.front(); message_queue.pop(); have_message=true;
                message_queue_space.notify_one();
            }
            // Every producer enqueues before decrementing active_workers.
            if (!have_message && active_workers == 0) break;
        }
        if (!have_message) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            continue;
        }
        if (m.status != 0) {
            if (m.device_index >= 0 && m.device_index < num_devices) speeds[m.device_index]=0;
            fprintf(stderr,"Device %d stopped with error %d (CUDA %d)\n",device_ids[m.device_index],m.status,m.error);
            exit_status=1;
            continue;
        }
        last_progress[m.device_index]=milliseconds();
        speeds[m.device_index] = m.speed;
        for(int i=0;i<m.results_count;++i) {
            if (options.max_results && written >= options.max_results) break;
            if (output_failed) break;
            try {
                _uint256 k=m.results[i];
                Address a{};
                bool inv=m.inversions&&m.inversions[i];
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
                    if(score != m.scores[i]) throw std::runtime_error("CPU score mismatch");
                }
                const char *kind=split_mode?"Tweak":mode<=1?"PrivateKey":"Salt";
                int rc=fprintf(outfile,"mode=%d score=%d device=%d %s=0x%08x%08x%08x%08x%08x%08x%08x%08x negated=%d Address=0x%s\n",
                   mode,m.scores[i],device_ids[m.device_index],kind,k.a,k.b,k.c,k.d,k.e,k.f,k.g,k.h,
                   split_mode&&inv?1:0,address);
                if(rc<0 || fflush(outfile)!=0
#ifndef _WIN64
                    || fsync(fileno(outfile))!=0
#endif
                ) throw std::runtime_error("result persistence failed");
                ++written;
                printf("\nVerified candidate recorded; total=%" PRIu64 "\n",written);
                if(options.max_results&&written>=options.max_results) stop_requested=true;
            } catch (const std::exception &e) {
                fprintf(stderr,"Result rejected: %s\n",e.what());
                exit_status=1; stop_requested=true; output_failed=true; break;
            }
        }
        delete[] m.results;
        delete[] m.scores;
        delete[] m.inversions;
        if(m.overflow) {
            fprintf(stderr,"Device %d exceeded batch result buffer (%d); unsaved matches exist. Lower --work-scale or narrow pattern.\n",device_ids[m.device_index],OUTPUT_BUFFER_SIZE);
            if (!options.max_results || written < options.max_results) {
                overflow_failure=true; stop_requested=true;
            }
            speeds[m.device_index]=0;
        }
        printf("\r"); print_speeds(num_devices,device_ids,speeds.data()); fflush(stdout);
    }
    for (auto &th:threads) if(th.joinable()) th.join();
    if(fclose(outfile)!=0) exit_status=1;
    if(overflow_failure) exit_status=1;
    if (!exit_status && options.max_results && written < options.max_results) exit_status=3;
    if(interrupted) exit_status=130;
    printf("\nStopped. Verified records: %" PRIu64 "\n",written);
    return exit_status;
}
