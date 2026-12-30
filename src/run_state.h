#pragma once

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstddef>

// Only the consumer mutates Outcome. Workers check the same monotonic
// deadline before launching a batch, even with a busy writer.
namespace run_state {
struct Deadline {
    uint64_t start_ms, limit_ms;
    bool reached(uint64_t now) const {
        return limit_ms && now >= start_ms && now - start_ms >= limit_ms;
    }
};

// Staging a potential split-key winner must not count as a durable write.
enum class RecordStatus { saved, staged, invalid, io_error };

struct Outcome {
    uint64_t target;
    uint64_t saved = 0, skipped = 0;
    unsigned device_errors = 0;
    bool overflow = false, timed_out = false, interrupted = false;
    bool io_failed = false, invalid = false, startup_failed = false, staged = false;

    bool complete() const { return target && saved >= target; }
    bool stop() const {
        return complete() || staged || io_failed || invalid || startup_failed ||
               timed_out || interrupted || overflow;
    }
    // Accept a single in-flight result on shutdown. Never drain a long list
    // after a signal/deadline. Count any dropped tail.
    bool can_persist() const {
        return !complete() && !io_failed && !invalid;
    }
    bool can_write() const {
        return can_persist() &&
               ((target == 1 && !staged) || (!interrupted && !timed_out));
    }
    void record(RecordStatus status) {
        if (status == RecordStatus::saved) ++saved;
        if (status == RecordStatus::staged) staged = true;
        if (status == RecordStatus::invalid) invalid = true;
        if (status == RecordStatus::io_error) io_failed = true;
    }
    // Classify after draining all worker messages and closing the output.
    int exit_code() const {
        if (io_failed || invalid) return 1;
        if (complete()) return 0;
        if (device_errors || startup_failed || overflow) return 1;
        if (interrupted) return 130;
        if (target || skipped) return 3;
        return 0;
    }
    const char* reason() const {
        if (io_failed) return "output_error";
        if (invalid) return "verification_error";
        if (complete()) return "target_reached";
        if (startup_failed) return "worker_start_error";
        if (device_errors) return "device_error";
        if (overflow) return "overflow";
        if (interrupted) return "interrupted";
        if (timed_out) return "deadline";
        return "workers_stopped";
    }
};

template<class Poll, class Write>
void consume(Outcome& out, size_t count, bool overflow, Poll poll, Write write) {
    out.overflow |= overflow;
    for (size_t i = 0; i < count; ++i) {
        poll();
        if (!out.can_write()) {
            if (!out.complete()) out.skipped += count - i;
            break;
        }
        out.record(write(i));
    }
    poll();
}

// All devices use the same sampling interval. Completion belongs to the
// producer, never to the thread consuming a delayed message.
struct DeviceProgress {
    uint64_t checked = 0, previous_checked = 0, batches = 0;
    uint64_t last_completed = 0, last_consumed = 0, queue_delay = 0;
    bool failed = false;
    void complete(uint64_t now, uint64_t work) {
        last_completed = now;
        checked += work;
        ++batches;
    }
    void consume(uint64_t completed, uint64_t now) {
        last_consumed = now;
        queue_delay = now >= completed ? now - completed : 0;
    }
    uint64_t age(uint64_t now, uint64_t start) const {
        const uint64_t ref = batches ? last_completed : start;
        return now > ref ? now - ref : 0;
    }
    double sample(uint64_t elapsed_ms) {
        const uint64_t delta = checked - previous_checked;
        previous_checked = checked;
        return elapsed_ms ? static_cast<double>(delta) / (1000.0 * elapsed_ms) : 0;
    }
};

inline uint64_t merge_score(std::atomic<uint64_t>& best, uint64_t local) {
    auto old = best.load();
    while (old < local && !best.compare_exchange_weak(old, local)) {}
    return std::max(old, local);
}
inline void reset_header(uint64_t* words, bool pattern, uint64_t best) {
    words[0] = 0;
    words[1] = pattern ? 1 : std::max<uint64_t>(2, best);
}

// A failed next launch cannot discard the previous completed batch.
template<class Stopped, class Compute, class Handoff, class Advance>
void batches(Stopped stopped, Compute compute, Handoff handoff, Advance advance) {
    while (!stopped()) {
        if (!compute()) break;
        if (!handoff() || stopped()) break;
        advance();
    }
}
} // namespace run_state
