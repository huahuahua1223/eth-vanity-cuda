#pragma once
#include <cstdint>
#include <cstdio>
#include <csignal>
#ifndef _WIN32
#include <poll.h>
#include <unistd.h>
#endif

namespace run_log {
inline void init() {
#ifndef _WIN32
    std::signal(SIGPIPE, SIG_IGN);
#endif
}

// Bounded public log lines. Skip a full or closed POSIX pipe instead of
// delaying result handling while a log collector is unavailable.
template<class... Args>
bool line(FILE* destination, const char* fmt, Args... args) {
    char buffer[512];
    int n;
    if constexpr (sizeof...(args) == 0)
        n = std::snprintf(buffer, sizeof(buffer) - 1, "%s", fmt);
    else
        n = std::snprintf(buffer, sizeof(buffer) - 1, fmt, args...);
    if (n < 0 || size_t(n) >= sizeof(buffer) - 1) return false;
    buffer[n++] = '\n';
#ifdef _WIN32
    return std::fwrite(buffer, 1, n, destination) == size_t(n) && !std::fflush(destination);
#else
    pollfd fd{fileno(destination), POLLOUT, 0};
    if (poll(&fd, 1, 0) != 1 || !(fd.revents & POLLOUT) || (fd.revents & (POLLERR | POLLHUP))) return false;
    return ::write(fd.fd, buffer, size_t(n)) == n;
#endif
}
} // namespace run_log
