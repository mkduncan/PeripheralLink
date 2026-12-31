#pragma once

/*
 * What the CLI's own servers need from the system: Ctrl+C, and sockets with one
 * interface over Winsock and POSIX. Every wait ends early when Ctrl+C is pressed.
 */

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#include "pl/win_compat.hpp"
#include <ws2tcpip.h>
#else
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <cstdlib>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <termios.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/inotify.h>
#include <sys/stat.h>
#endif
#endif

namespace pl::cli {

using Clock = std::chrono::steady_clock;

inline std::atomic<bool> g_stop_requested{false};
[[nodiscard]] inline bool stop_requested() noexcept { return g_stop_requested.load(); }

/* Set by a command that has changed the settings of the console: puts them back. It may be called in a signal handler. */
inline std::atomic<void (*)() noexcept> g_restore_console{nullptr};

inline void restore_console_now() noexcept {
    if (const auto restore = g_restore_console.load()) restore();
}

#ifndef _WIN32
// SA_RESETHAND would do for the second signal what this does. With it, macOS now and then ended an Intel build on Apple
// silicon at the first one.
inline void stop_on_signal(int which) {
    static std::array<std::atomic<bool>, 2> had_one{};
    g_stop_requested.store(true);
    if (!had_one[which == SIGTERM ? 1 : 0].exchange(true)) return;
    restore_console_now();
    (void)::signal(which, SIG_DFL);
    (void)::raise(which);
}
#endif

/* From now on the first Ctrl+C asks the command to finish. A second one ends the process as usual. */
inline void finish_on_ctrl_c() {
#ifdef _WIN32
    ::SetConsoleCtrlHandler(
        [](DWORD event) -> BOOL {
            if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT) return FALSE;
            if (!g_stop_requested.exchange(true)) return TRUE;
            restore_console_now();
            return FALSE;
        },
        TRUE);
#else
    struct sigaction action{};
    action.sa_handler = stop_on_signal;
    (void)::sigaction(SIGINT, &action, nullptr);
    (void)::sigaction(SIGTERM, &action, nullptr);
#endif
}

/* From now on the end of the standard input asks the command to finish, as Ctrl+C does. What comes before is ignored.
 * If the program that has started the command holds the other end of a pipe, the command ends with it, even if that
 * program is killed. */
inline void finish_when_stdin_ends() {
    std::thread([] {
        char ignored[256];
#ifdef _WIN32
        const HANDLE input = ::GetStdHandle(STD_INPUT_HANDLE);
        DWORD got = 0;
        while (::ReadFile(input, ignored, sizeof(ignored), &got, nullptr) && got > 0) {}
#else
        ssize_t got = 0;
        do {
            got = ::read(STDIN_FILENO, ignored, sizeof(ignored));
        } while (got > 0 || (got < 0 && errno == EINTR));
#endif
        g_stop_requested.store(true);
    }).detach();
}

#ifdef _WIN32
using socket_t = SOCKET;
inline constexpr socket_t kNoSocket = INVALID_SOCKET;
#else
using socket_t = int;
inline constexpr socket_t kNoSocket = -1;
#endif

[[nodiscard]] inline bool start_sockets() {
#ifdef _WIN32
    static const bool started = [] {
        WSADATA wsa{};
        return ::WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
    }();
    return started;
#else
    return true;
#endif
}

/* A socket, or a file descriptor, that closes itself. */
class Socket {
public:
    explicit Socket(socket_t s = kNoSocket) noexcept : s_(s) {}
    Socket(Socket&& other) noexcept : s_(std::exchange(other.s_, kNoSocket)) {}
    Socket& operator=(Socket&& other) noexcept {
        std::swap(s_, other.s_);
        return *this;
    }
    ~Socket() { close(); }

    void close() noexcept {
        if (s_ == kNoSocket) return;
#ifdef _WIN32
        (void)::closesocket(s_);
#else
        (void)::close(s_);
#endif
        s_ = kNoSocket;
    }
    [[nodiscard]] bool is_open() const noexcept { return s_ != kNoSocket; }
    operator socket_t() const noexcept { return s_; }

private:
    socket_t s_;
};

[[nodiscard]] inline int socket_error() {
#ifdef _WIN32
    return ::WSAGetLastError();
#else
    return errno;
#endif
}

[[nodiscard]] inline std::string socket_error_text() {
#ifdef _WIN32
    return "wsa=" + std::to_string(socket_error());
#else
    return "errno=" + std::to_string(socket_error());
#endif
}

/* The call would have had to wait, or was interrupted: try again. */
[[nodiscard]] inline bool try_again(int error) {
#ifdef _WIN32
    return error == WSAEWOULDBLOCK || error == WSAEINTR;
#else
    return error == EAGAIN || error == EWOULDBLOCK || error == EINTR;
#endif
}

/* The other side is gone. On a listening or a datagram socket that says nothing about the next client. */
[[nodiscard]] inline bool other_side_gone(int error) {
#ifdef _WIN32
    return error == WSAECONNRESET;
#else
    return error == ECONNABORTED || error == ECONNREFUSED;
#endif
}

[[nodiscard]] inline bool set_nonblocking(socket_t s) {
#ifdef _WIN32
    u_long on = 1;
    return ::ioctlsocket(s, FIONBIO, &on) == 0;
#else
    const int flags = ::fcntl(s, F_GETFL, 0);
    return flags >= 0 && ::fcntl(s, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

template <typename T>
inline void set_option(socket_t s, int level, int name, const T& value) {
    (void)::setsockopt(s, level, name, reinterpret_cast<const char*>(&value), static_cast<socklen_t>(sizeof(value)));
}

/* The time left for one wait, in slices short enough to notice Ctrl+C. */
[[nodiscard]] inline int wait_slice_ms(Clock::time_point until) {
    const auto left = std::chrono::ceil<std::chrono::milliseconds>(until - Clock::now()).count();
    return static_cast<int>(std::clamp<int64_t>(left, 0, 100));
}

enum class Ready { Yes, No, Error };

/* Looks once whether the socket can be read (or written), for at most the given time. */
[[nodiscard]] inline Ready poll_socket(socket_t s, bool to_write, int wait_ms) {
#ifdef _WIN32
    const int r = to_write ? pl::win_compat::poll_socket_write(s, wait_ms) : pl::win_compat::poll_socket_read(s, wait_ms);
    return r < 0 ? Ready::Error : r > 0 ? Ready::Yes : Ready::No;
#else
    struct pollfd pfd{s, static_cast<short>(to_write ? POLLOUT : POLLIN), 0};
    const int r = ::poll(&pfd, 1, wait_ms);
    if (r <= 0) return r == 0 || errno == EINTR ? Ready::No : Ready::Error;
    return to_write && !(pfd.revents & POLLOUT) ? Ready::Error : Ready::Yes;
#endif
}

/* Waits until the socket can be read (or written). No means that the time is up, even if it could be, or that Ctrl+C was pressed. */
[[nodiscard]] inline Ready wait_socket(socket_t s, bool to_write, Clock::time_point until) {
    while (!stop_requested() && Clock::now() < until) {
        if (const Ready ready = poll_socket(s, to_write, wait_slice_ms(until)); ready != Ready::No) return ready;
    }
    return Ready::No;
}

/* Opens a non-blocking server socket. A TCP socket with a backlog also listens. Port 0 becomes the port it got. */
[[nodiscard]] inline Socket open_server(int type, uint32_t net_ip, uint16_t& port, int backlog, std::string& error) {
    if (!start_sockets()) {
        error = "WSAStartup failed";
        return Socket{};
    }
    Socket s{::socket(AF_INET, type, 0)};
    if (!s.is_open()) {
        error = type == SOCK_DGRAM ? "UDP socket() failed" : "socket() failed";
        return s;
    }
    set_option(s, SOL_SOCKET, SO_REUSEADDR, int{1});
#ifdef _WIN32
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
    if (type == SOCK_DGRAM) {
        // A client that has gone must not make the next receive fail.
        DWORD bytes_returned = 0;
        BOOL report_reset = FALSE;
        (void)::WSAIoctl(s, SIO_UDP_CONNRESET, &report_reset, sizeof(report_reset), nullptr, 0, &bytes_returned, nullptr, nullptr);
    }
#endif
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = net_ip;
    addr.sin_port = htons(port);
    if (::bind(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 ||
        (type == SOCK_STREAM && ::listen(s, backlog) != 0)) {
        error = std::string(type == SOCK_DGRAM ? "UDP bind() failed" : "bind/listen failed") + " (" + socket_error_text() + ")";
        s.close();
        return s;
    }
    if (!set_nonblocking(s)) {
        error = "Cannot make the socket non-blocking (" + socket_error_text() + ")";
        s.close();
        return s;
    }
    sockaddr_in bound{};
    socklen_t bound_len = sizeof(bound);
    if (::getsockname(s, reinterpret_cast<sockaddr*>(&bound), &bound_len) == 0) port = ntohs(bound.sin_port);
    return s;
}

#ifndef _WIN32
/* Every byte passes on as it is, and nothing is echoed. */
inline void make_raw(struct termios& tio) {
    tio.c_iflag = 0;
    tio.c_oflag = 0;
    tio.c_cflag = (tio.c_cflag & ~static_cast<tcflag_t>(CSIZE)) | CS8 | CLOCAL | CREAD;
    tio.c_lflag = 0;
    tio.c_cc[VMIN] = 1;
    tio.c_cc[VTIME] = 0;
}

/*
 * Drops what a terminal's program has not read. Linux does not do that in one step: for a moment even an empty terminal
 * looks readable to a program that already waits for its reply, which then finds nothing. So an empty one is left alone.
 */
inline void drop_unread(int port) {
#ifdef __linux__
    struct termios tio{};
    int unread = 0;
    // What is still on its way is counted only once somebody has looked for it.
    struct pollfd pfd{port, POLLIN, 0};
    (void)::poll(&pfd, 1, 0);
    // In canonical mode the system counts only complete lines.
    if (::tcgetattr(port, &tio) == 0 && !(tio.c_lflag & ICANON) && ::ioctl(port, FIONREAD, &unread) == 0 && unread == 0) return;
#endif
    (void)::tcflush(port, TCIFLUSH);
}

/* Opens the non-blocking master side of a raw pseudo terminal, and names the port that a program opens. */
[[nodiscard]] inline Socket open_pty(std::string& port_path, std::string& error) {
    Socket master{::posix_openpt(O_RDWR | O_NOCTTY)};
    const char* name = nullptr;
    if (master.is_open() && ::grantpt(master) == 0 && ::unlockpt(master) == 0) name = ::ptsname(master);
    if (!name || !*name) {
        error = "Failed to allocate POSIX PTY";
        master.close();
        return master;
    }
    port_path = name;
    struct termios tio{};
    if (::tcgetattr(master, &tio) == 0) {
        make_raw(tio);
        (void)::tcsetattr(master, TCSANOW, &tio);
    }
    if (!set_nonblocking(master)) {
        error = "fcntl(O_NONBLOCK) on PTY failed";
        master.close();
    }
    return master;
}

/*
 * Keeps the port of a pseudo terminal raw. On Linux it stays as open_pty() has made it. macOS sets its default mode
 * whenever a program opens the port: it changes line ends, takes control characters out, and echoes what the device
 * says as if the program had said it. A program that sets a mode itself does so at once and is left alone.
 */
class RawPort {
public:
#ifdef __APPLE__
    static constexpr bool kOpeningResetsMode = true;
#else
    static constexpr bool kOpeningResetsMode = false;
#endif
    enum class State { NeverOpened, NotRaw, Raw };

    explicit RawPort(std::string port_path) : port_path_(std::move(port_path)) {}

    /* To be called every few milliseconds, and before a write, which has to wait until the port is raw. */
    State look([[maybe_unused]] socket_t master) {
#ifdef __APPLE__
        struct termios tio{};
        if (::tcgetattr(master, &tio) != 0) return State::NeverOpened;
        if (!(tio.c_lflag & ECHO)) {
            not_raw_since_.reset();
            return State::Raw;
        }
        if (!not_raw_since_) not_raw_since_ = Clock::now();
        if (Clock::now() - *not_raw_since_ < std::chrono::milliseconds(2)) return State::NotRaw;
        not_raw_since_.reset();
        // Through the port, because setting the mode from this side would drop what the program has already sent.
        const int port = ::open(port_path_.c_str(), O_RDWR | O_NOCTTY | O_NONBLOCK);
        if (port < 0) return State::Raw; // the program keeps the port to itself, with the mode that it has chosen
        if (::tcgetattr(port, &tio) == 0 && (tio.c_lflag & ECHO)) {
            make_raw(tio);
            (void)::tcsetattr(port, TCSANOW, &tio);
        }
        ::close(port);
#endif
        return State::Raw;
    }

private:
    [[maybe_unused]] std::string port_path_;
    [[maybe_unused]] std::optional<Clock::time_point> not_raw_since_;
};

/*
 * Counts the visits of a pseudo terminal's port on Linux: one lasts from when a program opens the port until nobody has it
 * open any more. The terminal itself tells only that nobody has it open now, so a client that left and one that came in
 * the same moment look like one. It also tells whether the last visitor has sent something yet.
 *
 * Linux reports that a program has opened the port or written to it after that has happened, and that it has closed the
 * port before. On a busy machine a program can be stopped in between, so the report can come any time later. A program
 * does nothing else in the meantime, so its reports come in order, and all from one visit before those of the next.
 *
 * What is to be reported is said once and never changed: Linux loses what happens while it takes over the change.
 *
 * Elsewhere, and if the system refuses to watch the port, there are no visits.
 */
class PortWatch {
public:
    explicit PortWatch([[maybe_unused]] std::string port_path) {
#ifdef __linux__
        port_path_ = std::move(port_path);
        reports_ = Socket{::inotify_init1(IN_NONBLOCK | IN_CLOEXEC)};
        if (reports_.is_open() && ::inotify_add_watch(reports_, port_path_.c_str(), IN_OPEN | IN_CLOSE | IN_MODIFY | IN_ATTRIB) < 0) reports_.close();
#endif
    }

    /* How many visits have begun, and how many have ended: all, or all but the last. */
    [[nodiscard]] uint64_t begun() const noexcept { return begun_; }
    [[nodiscard]] uint64_t ended() const noexcept { return ended_; }
    /* Whether the visitor who came last is known to have sent something. */
    [[nodiscard]] bool last_has_spoken() const noexcept { return last_spoke_; }

    /* Waits for the terminal, or for a report about its port. Returns what poll() says about the terminal. */
    int wait(struct pollfd& terminal, int wait_ms) {
        struct pollfd both[2] = {terminal, {reports_, POLLIN, 0}};
        const int r = ::poll(both, reports_.is_open() ? 2 : 1, wait_ms);
        if (r <= 0) return r;
        terminal.revents = both[0].revents;
        look(terminal.fd);
        return terminal.revents != 0 ? 1 : 0;
    }

    void look([[maybe_unused]] socket_t master) {
#ifdef __linux__
        while (reports_.is_open()) {
            (void)read_reports();
            struct pollfd terminal{master, 0, 0};
            const bool open = ::poll(&terminal, 1, 0) == 0;
            if (read_reports()) continue;
            if (!open) { // two who closed it in a row are reported as one
                open_ = 0;
                open_report_may_come_ = false;
                ended_ = begun_;
            } else if (open_ == 0 && some_not_reported_) {
                begin();
                open_ = 1;
                open_report_may_come_ = true;
            }
            return;
        }
#endif
    }

    /* What the device itself opens and closes in act() is no visit. It has to open the port only for reading. */
    void not_a_visit([[maybe_unused]] socket_t master, auto&& act) {
#ifdef __linux__
        look(master);
        act();
        // The new times are reported as well, and so mark the end of what act() has caused. Until there, the reports do not
        // tell who has opened the port.
        (void)::utimensat(AT_FDCWD, port_path_.c_str(), nullptr, 0);
        some_not_reported_ = own_until_mark_ = true;
        look(master);
        some_not_reported_ = own_until_mark_ = false;
#else
        act();
#endif
    }

private:
#ifdef __linux__
    void begin() {
        ended_ = begun_++;
        last_spoke_ = false;
    }

    /* Something is reported of a program whose opening was not. */
    void somebody_is_here() {
        // Two who opened the port in a row are reported as one: this is the one that has stayed, and it is the same visit.
        if (some_not_reported_ || begun_ == 0) begin();
        else ended_ = begun_ - 1u;
        open_ = 1;
    }

    bool read_reports() {
        alignas(struct inotify_event) char buf[4096];
        bool any = false;
        for (ssize_t n; (n = ::read(reports_, buf, sizeof(buf))) > 0;) {
            for (ssize_t at = 0; at < n;) {
                const auto* event = reinterpret_cast<const struct inotify_event*>(buf + at);
                at += static_cast<ssize_t>(sizeof(*event) + event->len);
                any = true;
                if (event->mask & IN_ATTRIB) own_until_mark_ = false;
                if (own_until_mark_ && (event->mask & (IN_OPEN | IN_CLOSE_NOWRITE))) continue;
                if (event->mask & IN_OPEN) {
                    if (std::exchange(open_report_may_come_, false)) continue; // that of the one whom look() has found
                    if (open_++ == 0) begin();
                } else if (event->mask & (IN_MODIFY | IN_CLOSE)) {
                    open_report_may_come_ = false;
                    if (open_ == 0) somebody_is_here();
                    if (event->mask & IN_MODIFY) last_spoke_ = true;
                    else if (--open_ == 0) ended_ = begun_;
                }
            }
        }
        return any;
    }

    std::string port_path_;
    int open_{0}; // how often it is open now
    bool some_not_reported_{false};
    bool own_until_mark_{false};
    bool open_report_may_come_{false};
#endif

    Socket reports_;
    bool last_spoke_{false};
    uint64_t begun_{0};
    uint64_t ended_{0};
};

/*
 * Divides what comes from a pseudo terminal among the visits of its port. The terminal hands over in one piece what a
 * client that has left and the next one have sent. Whether the next one is among them is known only when its writing is
 * reported, and that can be later. So what may be from the visitor who came last is kept until it is known where that
 * visitor begins: with the first request of the recording.
 *
 * Positions count all bytes that have ever come. Without reports there is only one visit, and everything is from it.
 */
class VisitorInput {
public:
    /* Whether a recorded conversation can begin with these bytes. InPart: they end within its first request. */
    enum class Beginning { No, InPart, Yes };
    using Begins = std::function<Beginning(std::span<const uint8_t>)>;

    VisitorInput(PortWatch& watch, socket_t master, Begins begins)
        : watch_(watch), master_(master), begins_(std::move(begins)) {}

    /* Whether somebody has come after the client being served, or served last. That one has left then. */
    [[nodiscard]] bool next_is_here() const noexcept { return watch_.begun() > visit_; }

    /* Whether the last read() found that nobody has the port open. */
    [[nodiscard]] bool at_end() const noexcept { return at_end_; }

    /* Reads all that has come. False if that was nothing. */
    bool read() {
        const uint64_t before = end();
        uint64_t had_spoken = 0;
        do {
            watch_.look(master_);
            const uint64_t had_ended = watch_.ended();
            had_spoken = watch_.last_has_spoken() ? watch_.begun() : 0;
            read_once();
            if (had_ended > all_from_) {
                all_from_ = had_ended;
                all_from_at_ = end();
            }
            watch_.look(master_);
            if (watch_.begun() != newest_) {
                newest_ = watch_.begun();
                newest_not_before_ = looked_at_;
                newest_begins_.reset();
            }
            looked_at_ = end();
        } while (watch_.last_has_spoken() && had_spoken != newest_); // what is reported now may not have been read
        find_newest(had_spoken == newest_);
        return end() > before;
    }

    /* What else there is from the client being served. If somebody has come after it, that is all there will be. */
    std::vector<uint8_t> rest() {
        if (!next_is_here()) return take(end());
        settle();
        return take(newest_begins_ ? *newest_begins_ : newest_has_left() ? end() : all_from_at_);
    }

    /* What there is from the next client. It is then the one being served. */
    std::vector<uint8_t> next() {
        if (!next_is_here()) return take(end());
        settle();
        const bool left = newest_has_left();
        const uint64_t others_end = newest_begins_ ? *newest_begins_ : left ? told_ : all_from_at_;
        if (told_ < others_end) {
            visit_ = newest_ - 1u;
            return take(others_end);
        }
        if (left || (newest_begins_ && told_ < end())) {
            visit_ = newest_;
            return take(end());
        }
        return {}; // it has sent nothing yet, as far as is known
    }

private:
    static constexpr size_t kMost = 65536;

    [[nodiscard]] uint64_t end() const noexcept { return begin_ + kept_.size(); }
    [[nodiscard]] bool newest_has_left() const noexcept { return all_from_ >= newest_; }

    void read_once() {
        uint8_t buf[256];
        // More than a terminal holds, so a client that never stops sending does not keep the device here.
        for (int i = 0; i < 512; ++i) {
            const ssize_t n = ::read(master_, buf, sizeof(buf));
            at_end_ = n == 0 || (n < 0 && errno == EIO);
            if (n <= 0) return;
            kept_.insert(kept_.end(), buf, buf + n);
        }
    }

    /* Hands over what has not been handed over yet, and forgets what cannot turn out to be from the newest visitor. */
    std::vector<uint8_t> take(uint64_t to) {
        std::vector<uint8_t> taken;
        if (to > told_) taken.assign(kept_.begin() + static_cast<ptrdiff_t>(told_ - begin_), kept_.begin() + static_cast<ptrdiff_t>(to - begin_));
        told_ = std::max(told_, to);
        uint64_t needed_from = told_;
        if (next_is_here() && !newest_has_left()) needed_from = std::min(needed_from, newest_begins_.value_or(newest_not_before_));
        if (needed_from > begin_) {
            kept_.erase(kept_.begin(), kept_.begin() + static_cast<ptrdiff_t>(needed_from - begin_));
            begin_ = needed_from;
        }
        return taken;
    }

    /* The first place where the newest visitor can begin and the recording begins as well. */
    [[nodiscard]] std::optional<uint64_t> beginning(bool also_in_part) const {
        const uint64_t first = std::max(newest_not_before_, begin_);
        for (uint64_t at = first; at <= all_from_at_ && at < end(); ++at) {
            const Beginning here = begins_(std::span(kept_).subspan(static_cast<size_t>(at - begin_)));
            // A part of the first request can as well be the end of what another one has sent.
            if (here == Beginning::Yes || (here == Beginning::InPart && (also_in_part || at == first || at == all_from_at_))) return at;
        }
        return std::nullopt;
    }

    void newest_begins_at(uint64_t at) {
        newest_begins_ = at;
        told_ = std::min(told_, at); // it was taken for that of another one, and it was kept
    }

    void find_newest(bool has_spoken) {
        if (newest_begins_ || !next_is_here() || newest_has_left() || all_from_ + 1u < newest_) return;
        if (newest_not_before_ >= all_from_at_) return newest_begins_at(newest_not_before_);
        if (!has_spoken && end() == all_from_at_) return;
        if (const auto at = beginning(false)) return newest_begins_at(*at);
        if (end() - all_from_at_ >= kMost) newest_begins_at(all_from_at_);
    }

    /* Waits until it is known where the newest visitor begins, at most until nothing has come for 80 ms. */
    void settle() {
        const auto is_settled = [&] {
            return newest_begins_ || newest_has_left() || (all_from_ + 1u >= newest_ && told_ == end());
        };
        auto until = Clock::now() + std::chrono::milliseconds(80);
        while (!is_settled() && next_is_here() && Clock::now() < until) {
            if (read()) until = Clock::now() + std::chrono::milliseconds(80);
            if (is_settled()) return;
            struct pollfd pfd{master_, POLLIN, 0};
            if (watch_.wait(pfd, 1) > 0 && !(pfd.revents & POLLIN)) std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        if (!is_settled() && next_is_here()) (void)read();
        // It has sent something that the recording does not begin with. It is told so.
        if (!is_settled() && end() > all_from_at_ && !beginning(true)) newest_begins_at(all_from_at_);
    }

    PortWatch& watch_;
    socket_t master_;
    Begins begins_;

    bool at_end_{false};
    std::vector<uint8_t> kept_;
    uint64_t begin_{0}; // the position of the first byte in kept_
    uint64_t told_{0};  // up to here it has been handed over
    uint64_t visit_{0}; // that of the client being served, or served last

    uint64_t looked_at_{0};    // what was read up to here is from those who were there then
    uint64_t all_from_{0};     // everything from this visit and those before it has been read,
    uint64_t all_from_at_{0};  // and it ends here at the latest

    uint64_t newest_{0};
    uint64_t newest_not_before_{0};
    std::optional<uint64_t> newest_begins_;
};
#endif

/* Takes the next client of a listening socket, if one is there. */
[[nodiscard]] inline Ready accept_now(socket_t listener, Socket& client) {
    client = Socket{::accept(listener, nullptr, nullptr)};
    if (!client.is_open()) {
        const int error = socket_error();
        return try_again(error) || other_side_gone(error) ? Ready::No : Ready::Error;
    }
#ifdef SO_NOSIGPIPE
    set_option(client, SOL_SOCKET, SO_NOSIGPIPE, int{1});
#endif
    return set_nonblocking(client) ? Ready::Yes : Ready::Error;
}

/* Waits for the next client of a listening socket. */
[[nodiscard]] inline Ready accept_client(socket_t listener, Clock::time_point until, Socket& client) {
    while (true) {
        if (const Ready ready = wait_socket(listener, false, until); ready != Ready::Yes) return ready;
        if (const Ready came = accept_now(listener, client); came != Ready::No) return came;
    }
}

/* Tells the client of a stream that nothing more will come. */
inline void finish_sending(socket_t s) {
#ifdef _WIN32
    (void)::shutdown(s, SD_SEND);
#else
    (void)::shutdown(s, SHUT_WR);
#endif
}

/* Closing the socket now resets the connection, as if the device had been unplugged. */
inline void reset_on_close(socket_t s) {
    const linger reset{1, 0};
    set_option(s, SOL_SOCKET, SO_LINGER, reset);
}

/* What is there from a stream socket: the number of bytes, 0 if the other side has closed, -1 if there is nothing. */
[[nodiscard]] inline int receive_now(socket_t s, uint8_t* buf, size_t size) {
    const auto n = ::recv(s, reinterpret_cast<char*>(buf), static_cast<int>(size), 0);
    return n < 0 ? -1 : static_cast<int>(n);
}

/* The next bytes from a stream socket: their number, 0 if the other side has closed, -1 if nothing came. */
[[nodiscard]] inline int receive_some(socket_t s, uint8_t* buf, size_t size, Clock::time_point until) {
    while (wait_socket(s, false, until) == Ready::Yes) {
        const auto n = ::recv(s, reinterpret_cast<char*>(buf), static_cast<int>(size), 0);
        if (n >= 0) return static_cast<int>(n);
        if (!try_again(socket_error())) return -1;
    }
    return -1;
}

enum class Sent { All, TimedOut, Failed };

/* Sends everything. Whenever the other side has taken more, progressed() gives the new time limit. */
[[nodiscard]] inline Sent send_all(socket_t s, const uint8_t* data, size_t size, Clock::time_point until, auto&& progressed) {
#ifdef MSG_NOSIGNAL
    constexpr int kFlags = MSG_NOSIGNAL;
#else
    constexpr int kFlags = 0;
#endif
    for (size_t off = 0; off < size;) {
        const Ready ready = wait_socket(s, true, until);
        if (ready != Ready::Yes) return ready == Ready::No ? Sent::TimedOut : Sent::Failed;
        const auto n = ::send(s, reinterpret_cast<const char*>(data + off), static_cast<int>(std::min<size_t>(size - off, 65536u)), kFlags);
        if (n > 0) {
            off += static_cast<size_t>(n);
            until = progressed();
        } else if (n == 0 || !try_again(socket_error())) {
            return Sent::Failed;
        }
    }
    return Sent::All;
}

} // namespace pl::cli
