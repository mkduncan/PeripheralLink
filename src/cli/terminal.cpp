#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "terminal.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <thread>
#include <utility>

#include "net.hpp"
#include "proxy.hpp"

namespace pl::cli {

void SessionLog::add(RecordDirection dir, std::span<const uint8_t> data) {
    const int64_t now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    const bool tx = dir == RecordDirection::Tx;
    std::lock_guard lk(mu_);
    const bool full = cost_ + data.size() + kRecordingMessageCost > kMaxRecordingBytes;
    if (tx) tx_left_out_ = full;
    if (full) {
        left_out_ += data.size();
        cost_ = kMaxRecordingBytes; // what comes next would leave a gap
        return;
    }
    if (turns_.empty() || turns_.back().dir != dir) {
        turns_.push_back({dir, now_ns, {}});
        cost_ += kRecordingMessageCost;
    }
    Turn& turn = turns_.back();
    if (tx) {
        tx_size_ = data.size();
        tx_at_before_ = std::exchange(turn.at_ns, now_ns);
    } else {
        turn.pieces.add(data.size(), PieceTimes::now_us());
    }
    turn.bytes.insert(turn.bytes.end(), data.begin(), data.end());
    cost_ += data.size();
}

void SessionLog::take_back(size_t size) {
    std::lock_guard lk(mu_);
    if (size == 0) return;
    if (tx_left_out_) {
        left_out_ -= size;
        return;
    }
    // Something may have come from the device since.
    auto turn = turns_.end() - 1;
    if (turn->dir != RecordDirection::Tx) --turn;
    turn->bytes.resize(turn->bytes.size() - size);
    if (size == tx_size_) turn->at_ns = tx_at_before_;
    size_t cost = size;
    if (turn->bytes.empty()) {
        cost += kRecordingMessageCost;
        turn = turns_.erase(turn);
        if (turn != turns_.end() && turn != turns_.begin()) {
            Turn& before = *(turn - 1);
            before.bytes.insert(before.bytes.end(), turn->bytes.begin(), turn->bytes.end());
            before.pieces.add(turn->pieces);
            cost += kRecordingMessageCost;
            turns_.erase(turn);
        }
    }
    if (left_out_ == 0) cost_ -= cost;
}

void SessionLog::write_to(TrafficRecorder& recorder, const std::string& device_id, const std::string& uri) {
    std::lock_guard lk(mu_);
    size_t request = 0;
    for (const Turn& turn : turns_) {
        const bool tx = turn.dir == RecordDirection::Tx;
        if (tx) ++request;
        recorder.record("cli-rec-" + std::to_string(request), device_id, uri, turn.dir, tx ? "tx" : "rx", turn.bytes, turn.at_ns, turn.pieces.pieces());
    }
}

namespace {

bool stdin_is_console() {
#ifdef _WIN32
    DWORD mode = 0;
    return ::GetConsoleMode(::GetStdHandle(STD_INPUT_HANDLE), &mode) != 0;
#else
    return ::isatty(STDIN_FILENO) == 1;
#endif
}

bool stdout_is_console() {
#ifdef _WIN32
    DWORD mode = 0;
    return ::GetConsoleMode(::GetStdHandle(STD_OUTPUT_HANDLE), &mode) != 0;
#else
    return ::isatty(STDOUT_FILENO) == 1;
#endif
}

constexpr uint8_t kLeave = 0x1D; // Ctrl+]
constexpr auto kSlice = std::chrono::milliseconds(50);

/* The console as it was. Restoring it is safe in a signal handler, and does nothing the second time. */
std::atomic<bool> g_console_is_changed{false};
#ifdef _WIN32
#ifndef ENABLE_VIRTUAL_TERMINAL_INPUT
#define ENABLE_VIRTUAL_TERMINAL_INPUT 0x0200
#endif
#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif
struct ConsoleSettings {
    DWORD input{0};
    DWORD output{0};
    UINT code_page{0};
    bool has_output{false};
} g_before;

void restore_console() noexcept {
    if (!g_console_is_changed.exchange(false)) return;
    (void)::SetConsoleMode(::GetStdHandle(STD_INPUT_HANDLE), g_before.input);
    if (!g_before.has_output) return;
    (void)::SetConsoleMode(::GetStdHandle(STD_OUTPUT_HANDLE), g_before.output);
    (void)::SetConsoleOutputCP(g_before.code_page);
}
#else
struct termios g_before;

void restore_console() noexcept {
    if (g_console_is_changed.exchange(false)) (void)::tcsetattr(STDIN_FILENO, TCSANOW, &g_before);
}
#endif

/* While it lives, every key comes at once and as it is, Ctrl+C included. The screen goes on treating line ends as usual. */
class RawConsole {
public:
    RawConsole() {
#ifdef _WIN32
        const HANDLE in = ::GetStdHandle(STD_INPUT_HANDLE);
        const HANDLE out = ::GetStdHandle(STD_OUTPUT_HANDLE);
        if (!::GetConsoleMode(in, &g_before.input)) return;
        g_before.has_output = ::GetConsoleMode(out, &g_before.output) != 0;
        g_before.code_page = ::GetConsoleOutputCP();
        std::atexit(restore_console);
        g_restore_console.store(restore_console);
        g_console_is_changed.store(true);
        DWORD raw = (g_before.input & ~static_cast<DWORD>(ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT)) | ENABLE_VIRTUAL_TERMINAL_INPUT;
        if (!::SetConsoleMode(in, raw)) {
            raw &= ~static_cast<DWORD>(ENABLE_VIRTUAL_TERMINAL_INPUT); // before Windows 10
            (void)::SetConsoleMode(in, raw);
        }
        (void)::GetConsoleMode(in, &raw);
        if (g_before.has_output) {
            (void)::SetConsoleMode(out, g_before.output | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
            (void)::SetConsoleOutputCP(CP_UTF8);
        }
        start_keeper(raw);
#else
        if (::tcgetattr(STDIN_FILENO, &g_before) != 0) return;
        std::atexit(restore_console);
        g_restore_console.store(restore_console);
        struct termios raw = g_before;
        raw.c_lflag &= ~static_cast<tcflag_t>(ICANON | ECHO | ISIG | IEXTEN);
        raw.c_iflag &= ~static_cast<tcflag_t>(ICRNL | INLCR | IGNCR | IXON | ISTRIP | BRKINT);
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        g_console_is_changed.store(true);
        (void)::tcsetattr(STDIN_FILENO, TCSANOW, &raw);
#endif
    }

    ~RawConsole() {
#ifdef _WIN32
        // First, so that it does not take its turn once the shell has made its own settings.
        if (keeper_.hProcess) {
            (void)::TerminateProcess(keeper_.hProcess, 0);
            (void)::WaitForSingleObject(keeper_.hProcess, 1000);
            ::CloseHandle(keeper_.hProcess);
            ::CloseHandle(keeper_.hThread);
        }
#endif
        restore_console();
    }
    RawConsole(const RawConsole&) = delete;
    RawConsole& operator=(const RawConsole&) = delete;

private:
#ifdef _WIN32
    void start_keeper(DWORD raw) {
        std::wstring program(32768, L'\0');
        program.resize(::GetModuleFileNameW(nullptr, program.data(), static_cast<DWORD>(program.size())));
        std::wstring command = L"\"" + program + L"\" --keep-console";
        for (const DWORD n : {::GetCurrentProcessId(), raw, g_before.input, g_before.has_output ? g_before.output : 0ul, static_cast<DWORD>(g_before.code_page)}) {
            command += L" " + std::to_wstring(n);
        }
        STARTUPINFOW start{};
        start.cb = sizeof(start);
        start.dwFlags = STARTF_USESTDHANDLES; // none, or it would hold a pipe open that somebody reads to its end
        if (!::CreateProcessW(program.c_str(), command.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &start, &keeper_)) keeper_ = {};
    }
    PROCESS_INFORMATION keeper_{};
#endif
};

/* Makes text of what came, as the options ask for. */
class Display {
public:
    Display(bool hex, bool time, bool both_ways) : hex_(hex), time_(time), both_ways_(both_ways) {}

    std::string shown(std::span<const uint8_t> data, bool typed) {
        std::string out;
        if (hex_) {
            const auto now = Clock::now();
            if (column_ > 0 && (typed != typed_ || now - last_ >= std::chrono::milliseconds(100))) end_line(out);
            typed_ = typed;
            last_ = now;
            for (const uint8_t b : data) {
                char text[4];
                std::snprintf(text, sizeof(text), "%02X", static_cast<unsigned>(b));
                if (column_ == 0) {
                    if (time_) out += time_of_day();
                    if (both_ways_) out += typed ? "> " : "< ";
                } else {
                    out += ' ';
                }
                out += text;
                if (++column_ == 16) end_line(out);
            }
            return out;
        }
        if (!data.empty()) line_open_ = data.back() != '\n';
        if (!time_) return {data.begin(), data.end()};
        for (const uint8_t b : data) {
            if (std::exchange(after_cr_, b == '\r') && b != '\n' && b != '\r') {
                out += '\n';
                has_time_ = false;
            }
            if (!std::exchange(has_time_, true)) out += time_of_day();
            out += static_cast<char>(b);
            if (b == '\n') has_time_ = false;
        }
        return out;
    }

    [[nodiscard]] bool line_open() const noexcept { return column_ > 0 || line_open_; }

private:
    void end_line(std::string& out) {
        out += '\n';
        column_ = 0;
    }

    static std::string time_of_day() {
        const auto now = std::chrono::system_clock::now();
        const std::time_t seconds = std::chrono::system_clock::to_time_t(now);
        std::tm local{};
#ifdef _WIN32
        (void)::localtime_s(&local, &seconds);
#else
        (void)::localtime_r(&seconds, &local);
#endif
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count() % 1000;
        char text[32];
        std::snprintf(text, sizeof(text), "[%02d:%02d:%02d.%03d] ", local.tm_hour, local.tm_min, local.tm_sec, static_cast<int>(ms));
        return text;
    }

    bool hex_;
    bool time_;
    bool both_ways_;
    size_t column_{0};
    bool typed_{false};
    Clock::time_point last_{};
    bool after_cr_{false};
    bool has_time_{false};
    bool line_open_{false};
};

/* Shared by the thread that waits for keys, the one that listens to the device, and the one that writes to it. */
struct Session {
    Session(IDevice& d, const TerminalOptions& o, SessionLog* l)
        : device(d), options(o), log(l), display(o.hex, o.time, o.echo), console(stdin_is_console()) {}

    IDevice& device;
    const TerminalOptions options;
    SessionLog* log;

    std::mutex out_mu;
    Display display;
    const bool console;

    std::mutex mu;
    std::condition_variable changed;
    std::vector<uint8_t> typed;
    std::string to_echo;
    bool input_over{false};
    std::string_view by;
    std::string error;
    std::string write_error;
    size_t sent{0};
    size_t unsent{0};
    int threads{0};

    std::atomic<bool> over{false};
    std::atomic<size_t> received{0};
    std::atomic<Clock::rep> last_sign{Clock::now().time_since_epoch().count()}; // of life from the device, or from the input

    void sign() { last_sign.store(Clock::now().time_since_epoch().count()); }

    /* The first reason counts. */
    void end(std::string_view who, std::string why = {}) {
        {
            std::lock_guard lk(mu);
            if (!over.exchange(true)) {
                by = who;
                error = std::move(why);
            }
        }
        changed.notify_all();
    }

    [[nodiscard]] bool is_over() {
        if (stop_requested()) end("ctrl_c");
        return over.load();
    }

    /* False if nobody takes it any more. */
    bool print(std::string_view text) {
#ifdef _WIN32
        const HANDLE out = ::GetStdHandle(STD_OUTPUT_HANDLE);
        while (!text.empty()) {
            DWORD n = 0;
            if (!::WriteFile(out, text.data(), static_cast<DWORD>(std::min<size_t>(text.size(), 16384u)), &n, nullptr) || n == 0) return false;
            text.remove_prefix(n);
        }
#else
        while (!text.empty()) {
            const ssize_t n = ::write(STDOUT_FILENO, text.data(), text.size());
            if (n > 0) {
                text.remove_prefix(static_cast<size_t>(n));
            } else if (n < 0 && try_again(errno)) {
                struct pollfd pfd{STDOUT_FILENO, POLLOUT, 0};
                (void)::poll(&pfd, 1, 50);
            } else {
                return false;
            }
        }
#endif
        return true;
    }

    void show(std::span<const uint8_t> data, bool was_typed) {
        std::lock_guard lk(out_mu);
        const std::string text = display.shown(data, was_typed);
        if (!print(text)) end("output");
    }
};

/* Takes what comes from the standard input. The keys of a console are translated, everything else goes on as it is. */
bool take_input(Session& s, std::span<const uint8_t> data) {
    std::vector<uint8_t> bytes;
    std::string echo;
    bool leave = false;
    if (s.console) {
        for (const uint8_t b : data) {
            if ((leave = b == kLeave)) break;
            if (b == '\r') {
                bytes.insert(bytes.end(), s.options.enter.begin(), s.options.enter.end());
                echo += '\n';
            } else {
                bytes.push_back(b);
                echo += static_cast<char>(b);
            }
        }
    } else {
        bytes.assign(data.begin(), data.end());
        echo.assign(data.begin(), data.end());
    }
    {
        constexpr size_t kMostThatWaits = 262144u;
        std::unique_lock lk(s.mu);
        while (s.typed.size() >= kMostThatWaits && !s.over.load()) s.changed.wait_for(lk, kSlice);
        s.typed.insert(s.typed.end(), bytes.begin(), bytes.end());
        if (s.options.echo) s.to_echo += echo;
    }
    s.changed.notify_all();
    if (leave) s.end("user");
    return !leave && !s.is_over();
}

void input_has_ended(Session& s) {
    if (s.console) return s.end("user"); // the window is gone
    s.sign();
    {
        std::lock_guard lk(s.mu);
        s.input_over = true;
    }
    s.changed.notify_all();
}

#ifdef _WIN32
/* The bytes that a key stands for. */
class Keys {
public:
    std::string of(const KEY_EVENT_RECORD& key) {
        const bool ctrl = (key.dwControlKeyState & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)) != 0;
        const bool alt = (key.dwControlKeyState & (LEFT_ALT_PRESSED | RIGHT_ALT_PRESSED)) != 0;
        wchar_t c = key.uChar.UnicodeChar;
        // A character that is put together with Alt and the digits comes when Alt is let go.
        if (!key.bKeyDown && !(key.wVirtualKeyCode == VK_MENU && c != 0)) return {};
        if (ctrl && !alt && key.wVirtualKeyCode == '5') c = kLeave; // as in other terminals, for keyboards on which ] needs Alt
        // Ctrl and the space bar are a zero byte, which comes without a key if the console makes the bytes itself.
        if (c == 0 && key.wVirtualKeyCode != 0 && !(ctrl && (key.wVirtualKeyCode == VK_SPACE || key.wVirtualKeyCode == '2'))) return {};
        std::wstring text;
        if (const wchar_t high = std::exchange(high_, L'\0')) text += high;
        text += c;
        if (c >= 0xD800 && c < 0xDC00) {
            high_ = c;
            return {};
        }
        char utf8[16];
        const int n = ::WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), utf8, sizeof(utf8), nullptr, nullptr);
        std::string out;
        for (WORD i = 0; i < std::max<WORD>(key.wRepeatCount, 1); ++i) out.append(utf8, static_cast<size_t>(std::max(n, 0)));
        return out;
    }

private:
    wchar_t high_{0};
};

void wait_for_input(Session& s) {
    const HANDLE in = ::GetStdHandle(STD_INPUT_HANDLE);
    Keys keys;
    while (s.console && !s.is_over()) {
        if (::WaitForSingleObject(in, static_cast<DWORD>(kSlice.count())) != WAIT_OBJECT_0) continue;
        std::array<INPUT_RECORD, 128> records;
        DWORD n = 0;
        if (!::ReadConsoleInputW(in, records.data(), static_cast<DWORD>(records.size()), &n)) return input_has_ended(s);
        std::string typed;
        for (DWORD i = 0; i < n; ++i) {
            if (records[i].EventType == KEY_EVENT) typed += keys.of(records[i].Event.KeyEvent);
        }
        if (!typed.empty() && !take_input(s, {reinterpret_cast<const uint8_t*>(typed.data()), typed.size()})) return;
    }
    std::vector<uint8_t> buf(65536);
    while (!s.is_over()) {
        DWORD n = 0;
        if (!::ReadFile(in, buf.data(), static_cast<DWORD>(buf.size()), &n, nullptr) || n == 0) return input_has_ended(s);
        if (!take_input(s, std::span(buf).first(n))) return;
    }
}
#else
void wait_for_input(Session& s) {
    std::vector<uint8_t> buf(65536);
    while (!s.is_over()) {
        struct pollfd pfd{STDIN_FILENO, POLLIN, 0};
        if (::poll(&pfd, 1, static_cast<int>(kSlice.count())) <= 0) continue;
        const ssize_t n = ::read(STDIN_FILENO, buf.data(), buf.size());
        if (n < 0 && try_again(errno)) continue;
        if (n <= 0) return input_has_ended(s);
        if (!take_input(s, std::span(buf).first(static_cast<size_t>(n)))) return;
    }
}
#endif

void listen_to_device(Session& s) {
    DevicePort port(s.device, s.options.timeout_ms);
    // Over USB a transfer ends with a packet that is not full, or when its time is over. A small one ends sooner.
    const bool usb = s.device.identity().transport_kind == "usb";
    std::vector<uint8_t> buf(usb ? 1024u : 65536u);
    while (!s.is_over()) {
        const auto began = Clock::now();
        const ReadResult r = port.read(buf, static_cast<uint32_t>(kSlice.count()));
        switch (r.state) {
            case ReadResult::Data: {
                const auto data = std::span(buf).first(r.size);
                s.sign();
                s.received += data.size();
                if (s.log) s.log->add(RecordDirection::Rx, data);
                s.show(data, false);
                break;
            }
            case ReadResult::Nothing:
                // Simulated devices say at once that they have nothing.
                if (Clock::now() - began < std::chrono::milliseconds(1)) std::this_thread::sleep_for(std::chrono::milliseconds(1));
                break;
            case ReadResult::Closed: return s.end("device");
            case ReadResult::Failed:
                if (!s.is_over()) s.end("device", "Reading from the device failed: " + port.error());
                return;
        }
    }
}

/* Writes what was typed, until the session is over. */
void write_to_device(Session& s) {
    DevicePort port(s.device, s.options.timeout_ms, true);
    const std::chrono::milliseconds timeout{s.options.timeout_ms};
    std::vector<uint8_t> batch;
    std::string echo;
    auto last_taken = Clock::now();
    auto left_at = Clock::time_point::max();
    /* Whether to give up what is still to be written. Before they leave, somebody at a console can wait for a device that pauses. */
    const auto give_up = [&] {
        const auto now = Clock::now();
        if (!s.is_over()) return !s.console && now - last_taken >= timeout;
        // What was typed before Ctrl+] is still sent.
        left_at = std::min(left_at, now);
        std::lock_guard lk(s.mu);
        return s.by != "user" || now - left_at >= timeout;
    };
    while (true) {
        batch.clear();
        echo.clear();
        bool input_over = false;
        {
            std::unique_lock lk(s.mu);
            (void)s.changed.wait_for(lk, kSlice, [&] { return s.over.load() || !s.typed.empty(); });
            batch.swap(s.typed);
            echo.swap(s.to_echo);
            input_over = s.input_over;
        }
        if (batch.empty()) {
            if (s.is_over()) return;
            const Clock::time_point last_sign{Clock::duration{s.last_sign.load()}};
            if (input_over && Clock::now() - last_sign >= timeout) s.end("input");
            continue;
        }
        s.changed.notify_all(); // there is room for more
        if (s.options.echo) {
            if (s.options.hex) s.show(batch, true);
            else s.show({reinterpret_cast<const uint8_t*>(echo.data()), echo.size()}, true);
        }
        last_taken = Clock::now();
        for (size_t at = 0; at < batch.size();) {
            const auto piece = std::span(batch).subspan(at, std::min(batch.size() - at, port.largest_write()));
            if (s.log) s.log->add(RecordDirection::Tx, piece);
            const int n = port.write(piece);
            if (s.log) s.log->take_back(piece.size() - static_cast<size_t>(std::max(n, 0)));
            if (n > 0) {
                at += static_cast<size_t>(n);
                s.sent += static_cast<size_t>(n);
                last_taken = Clock::now();
                s.sign();
            }
            if (n >= 0 && !give_up()) continue;
            if (at == batch.size()) break;
            s.unsent = batch.size() - at;
            if (n < 0) {
                s.write_error = port.error();
                // What it said before it stopped listening is still shown.
                std::unique_lock lk(s.mu);
                (void)s.changed.wait_for(lk, timeout, [&] { return s.over.load(); });
            } else if (!s.is_over()) {
                s.write_error = "it took nothing for " + std::to_string(timeout.count()) + " ms (--timeout)";
            }
            return s.end("device");
        }
    }
}

} // namespace

TerminalEnd run_terminal(IDevice& device, const TerminalOptions& options, SessionLog* log, const std::function<void()>& ready) {
    // Threads that hang must find it when they go on.
    const auto session = std::make_shared<Session>(device, options, log);
    Session& s = *session;
#ifdef _WIN32
    // When the window is closed, the system ends the process as soon as its handlers have returned, or after a few seconds.
    // Until then, the recording can be saved.
    ::SetConsoleCtrlHandler(
        [](DWORD event) -> BOOL {
            if (event != CTRL_CLOSE_EVENT && event != CTRL_LOGOFF_EVENT && event != CTRL_SHUTDOWN_EVENT) return FALSE;
            g_stop_requested.store(true);
            ::Sleep(INFINITE);
            return TRUE;
        },
        TRUE);
#else
    struct sigaction action{};
    action.sa_handler = stop_on_signal;
    (void)::sigaction(SIGHUP, &action, nullptr);
    (void)::sigaction(SIGQUIT, &action, nullptr);
    (void)::signal(SIGPIPE, SIG_IGN);
#endif
    TerminalEnd end;
    std::array<std::thread, 2> threads;
    {
        const std::unique_ptr<RawConsole> raw = s.console ? std::make_unique<RawConsole>() : nullptr;
        ready();
        s.threads = static_cast<int>(threads.size());
        const auto run = [&session](void (*work)(Session&)) {
            return std::thread([session, work] {
                work(*session);
                {
                    std::lock_guard lk(session->mu);
                    --session->threads;
                }
                session->changed.notify_all();
            });
        };
        threads[0] = run(wait_for_input);
        threads[1] = run(listen_to_device);
        write_to_device(s);
    }
    {
        // A read from a pipe on Windows, or a write that nobody takes, has no end of its own.
        std::unique_lock lk(s.mu);
        end.hangs = !s.changed.wait_for(lk, std::chrono::milliseconds(500), [&] { return s.threads == 0; });
        end.by = s.by;
        end.error = s.error;
        end.sent = s.sent;
        if (const size_t unsent = s.unsent + s.typed.size(); unsent > 0) {
            end.error = std::to_string(unsent) + " bytes of what was typed did not reach the device";
            if (!s.write_error.empty()) end.error += ": " + s.write_error;
        }
    }
    for (std::thread& t : threads) end.hangs ? t.detach() : t.join();
    end.received = s.received.load();
    if (end.by == "user" && end.error.empty()) (void)device.as_stream()->drain(Deadline::from_ms(options.timeout_ms));
    // A prompt has no line end, and the next line on the screen is not the device's.
    if (std::unique_lock lk(s.out_mu, std::try_to_lock); lk && s.display.line_open() && (options.hex || stdout_is_console())) (void)s.print("\n");
    return end;
}

#ifdef _WIN32
int run_console_keeper(int argc, char** argv) {
    if (argc != 7 || std::string_view(argv[1]) != "--keep-console") return -1;
    std::array<DWORD, 5> numbers{};
    for (size_t i = 0; i < numbers.size(); ++i) numbers[i] = static_cast<DWORD>(std::strtoul(argv[i + 2], nullptr, 10));
    const auto [parent, raw, input, output, code_page] = numbers;
    ::SetConsoleCtrlHandler([](DWORD) -> BOOL { return TRUE; }, TRUE);
    if (const HANDLE process = ::OpenProcess(SYNCHRONIZE, FALSE, parent)) {
        (void)::WaitForSingleObject(process, INFINITE);
        ::CloseHandle(process);
    }
    const HANDLE in = ::CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    DWORD now = 0;
    // If it is something else by now, another program has made its own settings.
    if (!::GetConsoleMode(in, &now) || now != raw) return 0;
    (void)::SetConsoleMode(in, input);
    if (output != 0) {
        const HANDLE out = ::CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        (void)::SetConsoleMode(out, output);
        (void)::SetConsoleOutputCP(code_page);
    }
    return 0;
}
#endif

} // namespace pl::cli
