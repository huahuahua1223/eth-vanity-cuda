#pragma once
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <string>
#include "structures.h"

#ifdef _WIN32
#include <windows.h>
#include <sddl.h>
#include <io.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
#else
#include <unistd.h>
#endif

namespace result_file {

// The parent directory must be trusted. Never reopen, append to or truncate a result.
inline FILE* open_new(const char* path) {
    if (!path || !*path) return nullptr;
#ifdef _WIN32
    // Protected DACL: full access for OWNER RIGHTS only, no inherited grants.
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(
            "D:P(A;;FA;;;OW)", SDDL_REVISION_1, &descriptor, nullptr)) return nullptr;
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
    HANDLE handle = CreateFileA(path, GENERIC_WRITE, 0, &security, CREATE_NEW,
                                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    LocalFree(descriptor);
    if (handle == INVALID_HANDLE_VALUE) return nullptr;
    if (GetFileType(handle) != FILE_TYPE_DISK) {
        CloseHandle(handle);
        return nullptr;
    }
    int fd = _open_osfhandle(reinterpret_cast<intptr_t>(handle),
                            _O_WRONLY | _O_BINARY | _O_NOINHERIT);
    if (fd < 0) {
        CloseHandle(handle);
        return nullptr;
    }
    FILE* file = _fdopen(fd, "wb");
    if (!file) _close(fd);
#else
    int fd = ::open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return nullptr;
    FILE* file = ::fdopen(fd, "wb");
    if (!file) ::close(fd);
#endif
    return file;
}

inline bool sync(FILE* file) {
    if (!file || std::fflush(file) != 0 || std::ferror(file)) return false;
#ifdef _WIN32
    return _commit(_fileno(file)) == 0;
#else
    int rc;
    do {
        rc = ::fsync(::fileno(file));
    } while (rc != 0 && errno == EINTR);
    return rc == 0;
#endif
}

inline bool write_header(FILE* file, const std::string& public_key) {
    return file && std::fprintf(file, "public_key=%s\n", public_key.c_str()) >= 0
        && result_file::sync(file);
}

// The field names, order and zero padding are part of tools/offline.mjs's input format.
inline bool write_record(FILE* file, int mode, int score, int device, const char* kind,
                         const _uint256& k, bool negated, const char* address,
                         const char* runs_v1 = nullptr) {
    return file && kind && address && std::fprintf(file,
        "mode=%d score=%d device=%d %s=0x%08x%08x%08x%08x%08x%08x%08x%08x"
        " negated=%d Address=0x%s%s%s\n",
        mode, score, device, kind, k.a, k.b, k.c, k.d, k.e, k.f, k.g, k.h,
        negated ? 1 : 0, address, runs_v1 ? " RunsV1=" : "", runs_v1 ? runs_v1 : "") >= 0
        && result_file::sync(file);
}

} // namespace result_file
