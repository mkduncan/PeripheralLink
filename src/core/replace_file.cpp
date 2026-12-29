#include "replace_file.hpp"

#include <algorithm>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <system_error>
#include <vector>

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
  #if defined(__APPLE__)
    #include <sys/acl.h>
  #else
    #include <sys/xattr.h>
  #endif
#endif

namespace pl::detail {
namespace {

namespace fs = std::filesystem;

constexpr size_t kMaxWrite = size_t{1} << 30; // macOS and Windows take less than 2 GB at once

enum class Written { Nothing, Part, All };

Error io_error(std::string message) {
    return Error::make(ErrorCode::Io, std::move(message), "recorder", "write_verified_jsonl");
}

/* No system follows more than 63 links in a row. */
fs::path follow_links(fs::path p, std::error_code& ec) {
    for (int links = 0; fs::is_symlink(fs::symlink_status(p, ec)); ++links) {
        if (links == 63) ec = std::make_error_code(std::errc::too_many_symbolic_link_levels);
        const fs::path to = ec ? fs::path{} : fs::read_symlink(p, ec);
        if (ec) return p;
        p = p.parent_path() / to;
    }
    ec.clear(); // there may be no file yet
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

/* The new file has the access rights of the old one from the start, because it may stay beside it. */
std::error_code write_new_file(const fs::path& file, const fs::path* like, std::string_view content, Written& written_so_far) {
    std::vector<unsigned char> rights;
    if (like) {
        DWORD size = 0;
        (void)GetFileSecurityW(like->c_str(), DACL_SECURITY_INFORMATION, nullptr, 0, &size);
        rights.resize(size);
        if (!GetFileSecurityW(like->c_str(), DACL_SECURITY_INFORMATION, rights.data(), size, &size)) return last_error();
    }
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), rights.data(), FALSE};
    const HANDLE h = CreateFileW(file.c_str(), GENERIC_WRITE, 0, like ? &attributes : nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return last_error();
    written_so_far = Written::Part;
    std::error_code ec;
    while (!ec && !content.empty()) {
        DWORD written = 0;
        if (!WriteFile(h, content.data(), static_cast<DWORD>(std::min(content.size(), kMaxWrite)), &written, nullptr)) ec = last_error();
        content.remove_prefix(written);
    }
    if (!ec && !FlushFileBuffers(h)) ec = last_error();
    if (!CloseHandle(h) && !ec) ec = last_error();
    if (!ec) written_so_far = Written::All;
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

/* The new file gets the access control list of the old one, and does not keep one that its folder gave it. */
#if defined(__APPLE__)
std::error_code copy_access_list(const fs::path& from, int to) {
    const auto none = [] { return errno == ENOENT || errno == ENOTSUP || errno == EOPNOTSUPP; };
    acl_t list = ::acl_get_file(from.c_str(), ACL_TYPE_EXTENDED);
    if (!list) {
        if (!none()) return last_error();
        const acl_t given = ::acl_get_fd(to);
        if (!given) return none() ? std::error_code{} : last_error();
        ::acl_free(given);
        list = ::acl_init(1);
        if (!list) return last_error();
    }
    const std::error_code ec = ::acl_set_fd(to, list) == 0 ? std::error_code{} : last_error();
    ::acl_free(list);
    return ec;
}
#else
std::error_code copy_access_list(const fs::path& from, int to) {
    constexpr const char* kName = "system.posix_acl_access";
    const auto none = [] { return errno == ENODATA || errno == ENOTSUP; };
    std::vector<char> list(65536); // no attribute is longer
    const ssize_t size = ::getxattr(from.c_str(), kName, list.data(), list.size());
    if (size < 0) {
        if (!none()) return last_error();
        return ::fremovexattr(to, kName) == 0 || none() ? std::error_code{} : last_error();
    }
    return ::fsetxattr(to, kName, list.data(), static_cast<size_t>(size), 0) == 0 ? std::error_code{} : last_error();
}
#endif

/* The rights are those of the old file's owner, of its group, and of everyone else. For another owner or group they
   would mean something else: who is in the group of a file with mode 0604 may not read it, and all others may. */
std::error_code copy_rights(const struct stat& old, const fs::path& from, int to) {
    struct stat now {};
    if (::fstat(to, &now) != 0) return last_error();
    if ((now.st_uid != old.st_uid || now.st_gid != old.st_gid) && ::fchown(to, old.st_uid, old.st_gid) != 0) return last_error();
    if (const std::error_code ec = copy_access_list(from, to)) return ec;
    return ::fchmod(to, old.st_mode & 07777) == 0 ? std::error_code{} : last_error();
}

/* A file for its owner alone. Who opens it once can read all that is written later, so even for a moment it must not
   have the access control list that its folder would give it. On Linux the mode takes away what such a list allows. */
int create_private_file(const fs::path& file) {
    constexpr int kFlags = O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC;
    constexpr mode_t kOwnerOnly = 0600;
#if defined(__APPLE__)
    const acl_t none = ::acl_init(1);
    const filesec_t rights = ::filesec_init();
    acl_flagset_t flags = nullptr;
    int fd = -1;
    if (none && rights && ::acl_get_flagset_np(none, &flags) == 0 && ::acl_add_flag_np(flags, ACL_FLAG_NO_INHERIT) == 0 &&
        ::filesec_set_property(rights, FILESEC_MODE, &kOwnerOnly) == 0 && ::filesec_set_property(rights, FILESEC_ACL, &none) == 0) {
        fd = ::openx_np(file.c_str(), kFlags, rights);
    }
    const int why = errno;
    if (rights) ::filesec_free(rights);
    if (none) ::acl_free(none);
    errno = why;
    if (fd >= 0 || (why != ENOTSUP && why != EOPNOTSUPP)) return fd; // otherwise there are no such lists here
#endif
    return ::open(file.c_str(), kFlags, kOwnerOnly);
}

std::error_code write_new_file(const fs::path& file, const fs::path* like, std::string_view content, Written& written_so_far) {
    struct stat old {};
    if (like && ::stat(like->c_str(), &old) != 0) return last_error();
    const int fd = like ? create_private_file(file) : ::open(file.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
    if (fd < 0) return last_error();
    written_so_far = Written::Part;
    std::error_code ec;
    while (!ec && !content.empty()) {
        const ssize_t written = ::write(fd, content.data(), std::min(content.size(), kMaxWrite));
        if (written >= 0) content.remove_prefix(static_cast<size_t>(written));
        else if (errno != EINTR) ec = last_error();
    }
    const std::error_code rights = !ec && like ? copy_rights(old, *like, fd) : std::error_code{};
    if (!ec && ::fsync(fd) != 0 && errno != EINVAL && errno != ENOTSUP) ec = last_error();
    if (::close(fd) != 0 && !ec) ec = last_error();
    if (ec) return ec;
    written_so_far = Written::All;
    return rights;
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
    fs::path target;
    if (status.type() != fs::file_type::none) target = follow_links(path, ec);
    if (target.empty() || ec) return std::unexpected(io_error("Cannot find out what " + path + " is (" + ec.message() + ")"));
    const std::string unchanged = existed ? "; the file is unchanged" : "";
    if (existed) {
        if (const std::error_code why = check_writable(target)) {
            return std::unexpected(io_error("Cannot write to " + path + " (" + why.message() + ")"));
        }
    }

    fs::path fresh;
    Written written = Written::Nothing;
    std::error_code why;
    do {
        fresh = target.parent_path() / ("pl-recording-" + std::to_string(process_id()) + "-" + std::to_string(++counter) + ".tmp");
        why = write_new_file(fresh, existed ? &target : nullptr, content, written);
    } while (written == Written::Nothing && why == std::errc::file_exists);
    if (written == Written::Nothing) {
        if (if_blocked == IfBlocked::KeepNew) return write_in_place(path, content);
        return std::unexpected(io_error("Cannot create a new file beside " + path + " (" + why.message() + ")" + unchanged));
    }
    if (written == Written::Part) {
        fs::remove(fresh, ec);
        return std::unexpected(io_error("Failed writing " + path + " (" + why.message() + ")" + unchanged));
    }
    if (!why) why = exchange(fresh, target, existed);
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
