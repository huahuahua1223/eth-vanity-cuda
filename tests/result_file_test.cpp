#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#ifdef _WIN32
#include <vector>
#else
#include <sys/stat.h>
#endif
#define __device__
#define __host__
#include "../src/result_file.h"

namespace fs = std::filesystem;

// Only the public CREATE fixture shared with tools/offline.test.mjs.
constexpr char public_key[] =
    "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
constexpr char address[] = "82c839fa4a41e158f613ec8a1a84be3c816d370f";
constexpr _uint256 tweak{0, 0, 0, 0, 0, 0, 0, 2};

bool fixture(const char* path) {
    FILE* file = result_file::open_new(path);
    if (!file) return false;
    bool ok = result_file::write_header(file, public_key) &&
              result_file::write_record(file, 1, 1, 0, "Tweak", tweak, false, address);
    return std::fclose(file) == 0 && ok;
}

std::string contents(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

#define CHECK(expr) do { if (!(expr)) { \
    std::fprintf(stderr, "Result file test failed at line %d\n", __LINE__); return 1; \
} } while (false)

int main(int argc, char** argv) {
    if (argc == 3 && std::string(argv[1]) == "--fixture") return fixture(argv[2]) ? 0 : 1;
    if (argc != 1) return 2;

    const auto id = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto dir = fs::temp_directory_path() / ("vanity-result-test-" + std::to_string(id));
    CHECK(fs::create_directory(dir));
    struct Cleanup {
        fs::path dir;
        ~Cleanup() { std::error_code ignored; fs::remove_all(dir, ignored); }
    } cleanup{dir};
    const auto path = (dir / "test.result").string();
    CHECK(!result_file::open_new(nullptr));
    CHECK(!result_file::open_new(""));
    CHECK(!result_file::open_new((dir / "missing" / "file").string().c_str()));
    CHECK(!result_file::sync(nullptr));
    CHECK(!result_file::write_header(nullptr, public_key));
    CHECK(!result_file::write_record(nullptr, 1, 1, 0, "Tweak", tweak, false, address));
    CHECK(fixture(path.c_str()));
    CHECK(!fixture(path.c_str()));
    CHECK(contents(path) == std::string("public_key=") + public_key +
          "\nmode=1 score=1 device=0 Tweak=0x" + std::string(63, '0') +
          "2 negated=0 Address=0x" + address + "\n");

    const auto second = (dir / "second.result").string();
    FILE* file = result_file::open_new(second.c_str());
    CHECK(file && !result_file::open_new(second.c_str()));
#ifdef _WIN32
    // Query the closed fixture. The new file must have only the OWNER RIGHTS grant.
    DWORD size = 0;
    GetFileSecurityA(path.c_str(), DACL_SECURITY_INFORMATION, nullptr, 0, &size);
    CHECK(size > 0);
    std::vector<BYTE> descriptor(size);
    CHECK(GetFileSecurityA(path.c_str(), DACL_SECURITY_INFORMATION, descriptor.data(), size, &size));
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    CHECK(GetSecurityDescriptorControl(descriptor.data(), &control, &revision));
    CHECK(control & SE_DACL_PROTECTED);
    PACL acl = nullptr;
    BOOL present = FALSE, defaulted = FALSE;
    CHECK(GetSecurityDescriptorDacl(descriptor.data(), &present, &acl, &defaulted));
    CHECK(present && acl && acl->AceCount == 1);
    void* entry = nullptr;
    CHECK(GetAce(acl, 0, &entry));
    auto* grant = static_cast<ACCESS_ALLOWED_ACE*>(entry);
    CHECK(grant->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && grant->Mask == FILE_ALL_ACCESS);
    LPSTR sid = nullptr;
    CHECK(ConvertSidToStringSidA(&grant->SidStart, &sid));
    const bool owner_only = std::string(sid) == "S-1-3-4";
    LocalFree(sid);
    CHECK(owner_only);
    CHECK(CreateFileA(second.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                      nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr) == INVALID_HANDLE_VALUE);
    DWORD flags = 0;
    CHECK(GetHandleInformation(reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(file))), &flags));
    CHECK(!(flags & HANDLE_FLAG_INHERIT));
#else
    struct stat st{};
    CHECK(::fstat(::fileno(file), &st) == 0 && (st.st_mode & 0777) == 0600);
    const int flags = ::fcntl(::fileno(file), F_GETFD);
    CHECK(flags >= 0 && (flags & FD_CLOEXEC));
    const auto link = (dir / "dangling").string();
    fs::create_symlink(dir / "absent", link);
    CHECK(!result_file::open_new(link.c_str()) && !fs::exists(dir / "absent"));

    // A pipe accepts writes and fflush, but cannot acknowledge a durable sync.
    int pipefd[2];
    CHECK(::pipe(pipefd) == 0);
    FILE* pipe = ::fdopen(pipefd[1], "w");
    CHECK(pipe && !result_file::write_header(pipe, public_key));
    CHECK(!result_file::write_record(pipe, 1, 1, 0, "Tweak", tweak, false, address));
    CHECK(!std::ferror(pipe));
    CHECK(std::fclose(pipe) == 0 && ::close(pipefd[0]) == 0);
#endif
    constexpr _uint256 sample{1, 2, 3, 4, 5, 6, 7, 0x89abcdef};
    CHECK(result_file::write_record(file, 2, 4, 3, "Salt", sample, false, address));
    CHECK(std::fclose(file) == 0);
    CHECK(contents(second) == std::string("mode=2 score=4 device=3 Salt=0x") +
          "0000000100000002000000030000000400000005000000060000000789abcdef"
          " negated=0 Address=0x" + address + "\n");
    std::puts("result file checks passed");
}
