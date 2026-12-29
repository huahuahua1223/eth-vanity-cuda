#include <cassert>
#include <cstring>
#include <thread>
#include <vector>
#include <stdexcept>
#include "../src/run_state.h"
#include "../src/run_log.h"
#ifndef _WIN32
#include <fcntl.h>
#endif

using namespace run_state;
void deliver(Outcome& o, size_t count, bool overflow = false) {
    consume(o, count, overflow, [] {}, [](size_t) { return RecordStatus::saved; });
}

void outcome_tests() {
    for (bool error_first : {false, true}) {
        Outcome o{1};
        if (error_first) ++o.device_errors;
        deliver(o, 1);
        if (!error_first) ++o.device_errors;
        deliver(o, 1);
        assert(o.saved == 1 && o.exit_code() == 0 && o.device_errors == 1);
        assert(std::strcmp(o.reason(), "target_reached") == 0);
        o.interrupted = true;
        assert(o.exit_code() == 0);
        o.io_failed = true; // failed final close must take precedence
        assert(o.exit_code() == 1);
    }
    for (bool overflow_first : {false, true}) {
        Outcome o{10001};
        if (overflow_first) deliver(o, 10000, true);
        deliver(o, 1);
        if (!overflow_first) deliver(o, 10000, true);
        assert(o.saved == 10001 && o.exit_code() == 0 && o.overflow);
    }
    Outcome partial{10001};
    deliver(partial, 10000, true);
    assert(partial.exit_code() == 1 && partial.stop());
    Outcome unlimited{0};
    deliver(unlimited, 0, true);
    assert(unlimited.exit_code() == 1);
    Outcome degraded{1};
    ++degraded.device_errors;
    assert(!degraded.stop() && degraded.exit_code() == 1);
    Outcome sig{1};
    sig.interrupted = true;
    assert(sig.exit_code() == 130);
    deliver(sig, 1);
    assert(sig.saved == 1 && sig.exit_code() == 0);

    for (auto error : {RecordStatus::io_error, RecordStatus::invalid}) {
        Outcome failed{0};
        consume(failed, 10, false, [] {}, [error](size_t i) {
            assert(i <= 1);
            return i == 0 ? RecordStatus::saved : error;
        });
        failed.interrupted = true;
        assert(failed.saved == 1 && failed.skipped == 8 && failed.exit_code() == 1);
        assert(failed.io_failed == (error == RecordStatus::io_error));
    }
}

void time_tests() {
    Deadline limit{5000, 1000};
    Outcome o{0};
    uint64_t now = limit.start_ms;
    consume(o, 100, false, [&] { o.timed_out |= limit.reached(now); },
            [&](size_t) { now += 25; return RecordStatus::saved; });
    assert(now == 6000 && o.saved == 40 && o.skipped == 60 && o.exit_code() == 3);
    Outcome empty{0};
    empty.timed_out = true;
    assert(empty.exit_code() == 0);
    Outcome single{1};
    single.timed_out = true;
    assert(single.exit_code() == 3);
    deliver(single, 3);
    assert(single.saved == 1 && single.exit_code() == 0);
    DeviceProgress a, b;
    a.complete(15000, 1000000);
    a.consume(15000, 60000);
    assert(a.queue_delay == 45000 && a.age(60000, 0) == 45000);
    b.complete(59000, 3000000);
    assert(b.age(60000, 0) == 1000);
    assert(a.sample(1000) + b.sample(1000) == 4.0);
    assert(a.sample(1000) == 0 && b.sample(1000) == 0);
    b.complete(65000, 500000);
    assert(b.sample(2000) == 0.25);
}

void batch_tests() {
    int launches = 0, transferred = 0, advanced = 0;
    try {
        batches([] { return false; }, [&] {
            if (++launches == 2) throw std::runtime_error("mock init failure");
            return true;
        }, [&] { ++transferred; return true; }, [&] { ++advanced; });
        assert(false);
    } catch (const std::runtime_error&) {}
    assert(launches == 2 && transferred == 1 && advanced == 1);
    bool stopped = false;
    batches([&] { return stopped; }, [&] { stopped = true; return true; },
            [&] { ++transferred; return true; }, [&] { ++advanced; });
    assert(transferred == 2 && advanced == 1);
    batches([] { return false; }, [] { return false; },
            [] { assert(false); return false; }, [] { assert(false); });

    std::atomic<uint64_t> best{2};
    std::vector<std::thread> workers;
    for (unsigned i = 0; i < 4; ++i)
        workers.emplace_back([&,i] { for (int j = 0; j < 50; ++j) merge_score(best, 2+i); });
    for (auto& th : workers) th.join();
    uint64_t header[2]{10001, 3};
    reset_header(header, false, best.load());
    assert(header[0] == 0 && header[1] == 5 && merge_score(best, 3) == 5);
    reset_header(header, true, best.load());
    assert(header[1] == 1);
}

#ifndef _WIN32
void slow_pipe_test() {
    run_log::init();
    int fds[2];
    assert(pipe(fds) == 0);
    FILE* sink = fdopen(fds[1], "w");
    assert(sink && run_log::line(sink, "hello %d", 1));
    int flags = fcntl(fds[1], F_GETFL);
    assert(flags >= 0 && fcntl(fds[1], F_SETFL, flags | O_NONBLOCK) == 0);
    char filler[512]{};
    while (write(fds[1], filler, sizeof(filler)) > 0) {}
    assert(fcntl(fds[1], F_SETFL, flags) == 0);
    alarm(3);
    assert(!run_log::line(sink, "drop full pipe"));
    close(fds[0]);
    assert(!run_log::line(sink, "drop closed pipe"));
    alarm(0);
    fclose(sink);
}
#endif

int main() {
    outcome_tests();
    time_tests();
    batch_tests();
#ifndef _WIN32
    slow_pipe_test();
#endif
    std::puts("run state checks passed");
}
