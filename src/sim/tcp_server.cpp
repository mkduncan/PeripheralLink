#include "pl/tcp_server.hpp"
#include "pl/win_compat.hpp"

#include <chrono>
#include <cstring>
#include <vector>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  static void pl_srv_shutdown(intptr_t s) { if (s >= 0 && static_cast<SOCKET>(s) != INVALID_SOCKET) ::shutdown(static_cast<SOCKET>(s), SD_BOTH); }
  static void pl_srv_close(intptr_t s) { if (s >= 0 && static_cast<SOCKET>(s) != INVALID_SOCKET) closesocket(static_cast<SOCKET>(s)); }
#else
  #include <arpa/inet.h>
  #include <netinet/in.h>
  #include <poll.h>
  #include <sys/socket.h>
  #include <unistd.h>
  static void pl_srv_shutdown(intptr_t s) { if (s >= 0) ::shutdown(static_cast<int>(s), SHUT_RDWR); }
  static void pl_srv_close(intptr_t s) { if (s >= 0) ::close(static_cast<int>(s)); }
#endif

namespace pl {

ReferenceTcpServer::ReferenceTcpServer(std::shared_ptr<ReferenceLabelPrinter> printer)
    : printer_(std::move(printer)) {}

ReferenceTcpServer::~ReferenceTcpServer() {
    stop();
}

Result<uint16_t> ReferenceTcpServer::start(uint16_t port, std::string bind_host) {
    if (running_.load()) return bound_port_.load();
#if defined(_WIN32)
    static std::once_flag once;
    std::call_once(once, []() { WSADATA wsa{}; WSAStartup(MAKEWORD(2, 2), &wsa); });
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return std::unexpected(Error::make(ErrorCode::Io, "socket() failed", "tcp_server", "start", WSAGetLastError()));
#else
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return std::unexpected(Error::make(ErrorCode::Io, "socket() failed", "tcp_server", "start", errno));
#endif
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    uint32_t ip_net = 0;
    if (win_compat::parse_ipv4(bind_host, &ip_net)) {
        addr.sin_addr.s_addr = ip_net;
    } else {
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }

    if (::bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        pl_srv_close(static_cast<intptr_t>(s));
        return std::unexpected(Error::make(ErrorCode::Busy, "bind() failed", "tcp_server", "start"));
    }
    if (::listen(s, 8) != 0) {
        pl_srv_close(static_cast<intptr_t>(s));
        return std::unexpected(Error::make(ErrorCode::Io, "listen() failed", "tcp_server", "start"));
    }

    sockaddr_in actual{};
    socklen_t alen = sizeof(actual);
    if (getsockname(s, reinterpret_cast<sockaddr*>(&actual), &alen) == 0) {
        bound_port_.store(ntohs(actual.sin_port));
    }

    listen_sock_.store(static_cast<intptr_t>(s));
    running_.store(true);
    accept_thread_ = std::thread(&ReferenceTcpServer::accept_loop, this);
    return bound_port_.load();
}

void ReferenceTcpServer::stop() {
    if (!running_.exchange(false)) return;
    intptr_t ls = listen_sock_.load();
    if (ls >= 0) pl_srv_shutdown(ls);
    {
        std::lock_guard lk(clients_mu_);
        for (intptr_t cs : client_socks_) pl_srv_shutdown(cs);
    }
    if (accept_thread_.joinable()) accept_thread_.join();
    ls = listen_sock_.exchange(-1);
    if (ls >= 0) pl_srv_close(ls);

    std::vector<std::thread> to_join;
    {
        std::lock_guard lk(clients_mu_);
        to_join.swap(client_threads_);
    }
    for (auto& t : to_join) {
        if (t.joinable()) t.join();
    }
}

void ReferenceTcpServer::accept_loop() {
    while (running_.load()) {
        intptr_t ls = listen_sock_.load();
        if (ls < 0) break;
#if defined(_WIN32)
        int pr = win_compat::poll_socket_read(static_cast<SOCKET>(ls), 50);
#else
        struct pollfd pfd{static_cast<int>(ls), POLLIN, 0};
        int pr = ::poll(&pfd, 1, 50);
#endif
        if (pr <= 0) continue;
        if (!running_.load()) break;
        sockaddr_in peer{};
        socklen_t plen = sizeof(peer);
#if defined(_WIN32)
        SOCKET c = ::accept(static_cast<SOCKET>(ls), reinterpret_cast<sockaddr*>(&peer), &plen);
        if (c == INVALID_SOCKET) continue;
#else
        int c = ::accept(static_cast<int>(ls), reinterpret_cast<sockaddr*>(&peer), &plen);
        if (c < 0) continue;
#endif
        /* Honor Section 3.4 single-connection trait */
        if (printer_ && printer_->traits().tcp_single_connection_only && active_clients_.load() >= 1) {
            pl_srv_close(static_cast<intptr_t>(c));
            continue;
        }
        intptr_t csock = static_cast<intptr_t>(c);
        active_clients_.fetch_add(1);
        std::lock_guard lk(clients_mu_);
        if (!running_.load()) {
            active_clients_.fetch_sub(1);
            pl_srv_close(csock);
            break;
        }
        client_socks_.push_back(csock);
        client_threads_.emplace_back([this, csock]() {
            handle_client(csock);
            {
                std::lock_guard clk(clients_mu_);
                std::erase(client_socks_, csock);
            }
            active_clients_.fetch_sub(1);
        });
    }
}

void ReferenceTcpServer::handle_client(intptr_t csock) {
    std::vector<uint8_t> buf(4096);
    while (running_.load()) {
#if defined(_WIN32)
        int pr = win_compat::poll_socket_read(static_cast<SOCKET>(csock), 50);
#else
        struct pollfd pfd{static_cast<int>(csock), POLLIN, 0};
        int pr = ::poll(&pfd, 1, 50);
#endif
        if (pr == 0) continue;
        if (pr < 0) break;
#if defined(_WIN32)
        int got = ::recv(static_cast<SOCKET>(csock), reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0);
#else
        ssize_t got = ::recv(static_cast<int>(csock), buf.data(), buf.size(), 0);
#endif
        if (got <= 0) break;
        if (printer_) {
            auto resp = printer_->feed_bytes("tcp", std::span<const uint8_t>(buf.data(), static_cast<size_t>(got)));
            if (resp.suggested_delay_ms > 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds(resp.suggested_delay_ms));
            }
            if (!resp.bytes.empty()) {
                size_t off = 0;
                while (off < resp.bytes.size()) {
#if defined(_WIN32)
                    int s = ::send(static_cast<SOCKET>(csock), reinterpret_cast<const char*>(resp.bytes.data() + off),
                                   static_cast<int>(resp.bytes.size() - off), 0);
#else
                    ssize_t s = ::send(static_cast<int>(csock), resp.bytes.data() + off, resp.bytes.size() - off, 0);
#endif
                    if (s <= 0) break;
                    off += static_cast<size_t>(s);
                }
            }
            if (resp.triggered_reboot) break;
        }
    }
    pl_srv_close(csock);
}

} // namespace pl
