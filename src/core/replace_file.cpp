#include "replace_file.hpp"

#include <algorithm>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <system_error>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #ifndef NOMINMAX
    #define NOMINMAX
  #endif
  #include <windows.h>
#else
  #include <cerrno>
  #include <cstdio>
  #include <fcntl.h>
  #include <sys/stat.h>
  #include <unistd.h>
#endif

namespace pl::detail {
namespace {

namespace fs = std::filesystem;

constexpr size_t kMaxWrite = size_t{1} << 30; // macOS and Windows take less than 2 GB at once

Error io_error(std::string message) {
    return Error::make(ErrorCode::Io, std::move(message), "recorder", "write_verified_jsonl");
}

fs::path follow_links(fs::path p) {
    std::error_code ec;
    for (int links = 0; links < 40 && fs::is_symlink(fs::symlink_status(p, ec)); ++links) {
        const fs::path to = fs::read_symlink(p, ec);
        if (ec) break;
        p = p.parent_path() / to;
    }
    return p;
}

VoidResult write_in_place(const std::string& path, std::string_view content) {
    std::ofstream f{path, std::ios::binary | std::ios::trunc};
    if (!f) return std::unexpected(io_error("Cannot open " + path + " for writing"));
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    f.flush();
    if (!f) return std::unexpected(io_error("Failed writing " + path));
    return {};
}

#if defined(_WIN32)

std::error_code last_error() { return {static_cast<int>(GetLastError()), std::system_category()}; }

unsigned long process_id() { return GetCurrentProcessId(); }

std::error_code check_writable(const fs::path& target) {
    const DWORD attributes = GetFileAttributesW(target.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) return last_error();
    if ((attributes & FILE_ATTRIBUTE_READONLY) != 0) return {ERROR_ACCESS_DENIED, std::system_category()};
    return {};
}

std::error_code write_new_file(const fs::path& file, const fs::path* /*like*/, std::string_view content, bool& created) {
    const HANDLE h = CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return last_error();
    created = true;
    std::error_code ec;
    while (!ec && !content.empty()) {
        DWORD written = 0;
        if (!WriteFile(h, content.data(), static_cast<DWORD>(std::min(content.size(), kMaxWrite)), &written, nullptr)) ec = last_error();
        content.remove_prefix(written);
    }
    if (!ec && !FlushFileBuffers(h)) ec = last_error();
    if (!CloseHandle(h) && !ec) ec = last_error();
    return ec;
}

/* A virus scanner opens a file that was just written; it has two seconds to let go. */
bool may_pass(int code) {
    return code == ERROR_SHARING_VIOLATION || code == ERROR_LOCK_VIOLATION || code == ERROR_ACCESS_DENIED ||
           code == ERROR_UNABLE_TO_REMOVE_REPLACED || code == ERROR_UNABLE_TO_MOVE_REPLACEMENT;
}

/* ReplaceFileW gives the new file the access rights of the old one. Without a name for the old file it can lose it. */
std::error_code exchange(const fs::path& fresh, const fs::path& target, bool target_exists) {
    fs::path old = fresh;
    old += L".old";
    for (int tries = 1;; ++tries) {
        const BOOL done = target_exists
            ? ReplaceFileW(target.c_str(), fresh.c_str(), old.c_str(), REPLACEFILE_IGNORE_MERGE_ERRORS, nullptr, nullptr)
            : MoveFileExW(fresh.c_str(), target.c_str(), MOVEFILE_WRITE_THROUGH);
        if (done) {
            if (target_exists) (void)DeleteFileW(old.c_str());
            return {};
        }
        const std::error_code why = last_error();
        if (why.value() == ERROR_UNABLE_TO_MOVE_REPLACEMENT_2) (void)MoveFileExW(old.c_str(), target.c_str(), 0);
        if (tries == 20 || !may_pass(why.value())) return why;
        Sleep(100);
    }
}

#else

std::error_code last_error() { return {errno, std::generic_category()}; }

unsigned long process_id() { return static_cast<unsigned long>(::getpid()); }

/* Without this, a file that is protected against writing could be replaced where its folder is not. */
std::error_code check_writable(const fs::path& target) {
    return ::access(target.c_str(), W_OK) == 0 ? std::error_code{} : last_error();
}

std::error_code write_new_file(const fs::path& file, const fs::path* like, std::string_view content, bool& created) {
    struct stat old {};
    if (like && ::stat(like->c_str(), &old) != 0) return last_error();
    const int fd = ::open(file.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, like ? 0600 : 0666);
    if (fd < 0) return last_error();
    created = true;
    std::error_code ec;
    while (!ec && !content.empty()) {
        const ssize_t written = ::write(fd, content.data(), std::min(content.size(), kMaxWrite));
        if (written >= 0) content.remove_prefix(static_cast<size_t>(written));
        else if (errno != EINTR) ec = last_error();
    }
    if (!ec && like) {
        mode_t mode = old.st_mode & 07777;
        /* The rights of the old group must not pass to another one. */
        if (::fchown(fd, old.st_uid, old.st_gid) != 0 && ::fchown(fd, static_cast<uid_t>(-1), old.st_gid) != 0) {
            mode &= static_cast<mode_t>(~S_IRWXG);
        }
        if (::fchmod(fd, mode) != 0) ec = last_error();
    }
    if (!ec && ::fsync(fd) != 0 && errno != EINVAL && errno != ENOTSUP) ec = last_error();
    if (::close(fd) != 0 && !ec) ec = last_error();
    return ec;
}

std::error_code exchange(const fs::path& fresh, const fs::path& target, bool /*target_exists*/) {
    return std::rename(fresh.c_str(), target.c_str()) == 0 ? std::error_code{} : last_error();
}

#endif

} // namespace

VoidResult replace_file(const std::string& path, std::string_view content, IfBlocked if_blocked) try {
    static std::atomic<unsigned> counter{0};
    std::error_code ec;
    const fs::file_status status = fs::status(path, ec);
    const bool existed = fs::exists(status);
    if (existed && !fs::is_regular_file(status)) return write_in_place(path, content);
    const fs::path target = follow_links(path);
    const std::string unchanged = existed ? "; the file is unchanged" : "";
    if (existed) {
        if (const std::error_code why = check_writable(target)) {
            return std::unexpected(io_error("Cannot write to " + path + " (" + why.message() + ")"));
        }
    }

    fs::path fresh;
    bool created = false;
    std::error_code why;
    do {
        fresh = target.parent_path() / ("pl-recording-" + std::to_string(process_id()) + "-" + std::to_string(++counter) + ".tmp");
        why = write_new_file(fresh, existed ? &target : nullptr, content, created);
    } while (!created && why == std::errc::file_exists);
    if (!created) {
        if (if_blocked == IfBlocked::KeepNew) return write_in_place(path, content);
        return std::unexpected(io_error("Cannot create a new file beside " + path + " (" + why.message() + ")" + unchanged));
    }
    if (why) {
        fs::remove(fresh, ec);
        return std::unexpected(io_error("Failed writing " + path + " (" + why.message() + ")" + unchanged));
    }
    why = exchange(fresh, target, existed);
    if (!why) return {};
    std::string message = "Cannot replace " + path + " (" + why.message() + ")";
    if (if_blocked == IfBlocked::KeepNew || (existed && !fs::exists(target, ec))) {
        message += "; the new recording is in " + fresh.string();
    } else {
        fs::remove(fresh, ec);
        message += unchanged;
    }
    return std::unexpected(io_error(std::move(message)));
} catch (const std::system_error& e) {
    return std::unexpected(io_error("Cannot write to " + path + " (" + e.what() + ")"));
}

} // namespace pl::detail
