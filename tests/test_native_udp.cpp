#include "pl/diagnostics.hpp"
#include "pl/providers.hpp"
#include "pl/registry.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  using UdpSock = SOCKET;
  static constexpr UdpSock kBadSock = INVALID_SOCKET;
  static void close_udp_sock(UdpSock s) { closesocket(s); }
  static constexpr const char* kOsName = "windows";
#else
  #include <arpa/inet.h>
  #include <netinet/in.h>
  #include <sys/select.h>
  #include <sys/socket.h>
  #include <unistd.h>
  using UdpSock = int;
  static constexpr UdpSock kBadSock = -1;
  static void close_udp_sock(UdpSock s) { close(s); }
  #if defined(__APPLE__)
    static constexpr const char* kOsName = "macos";
  #else
    static constexpr const char* kOsName = "linux";
  #endif
#endif

static bool init_sockets() {
#if defined(_WIN32)
    WSADATA wsa{};
    return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
#else
    return true;
#endif
}

int main() {
    if (!init_sockets()) {
        std::cerr << "FAIL: socket subsystem init failed\n";
        return 1;
    }

    UdpSock srv = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (srv == kBadSock) {
        std::cerr << "FAIL: unable to create loopback UDP responder socket\n";
        return 1;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(srv, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        close_udp_sock(srv);
        std::cerr << "FAIL: unable to bind loopback UDP responder socket\n";
        return 1;
    }
#if defined(_WIN32)
    int alen = sizeof(addr);
#else
    socklen_t alen = sizeof(addr);
#endif
    if (::getsockname(srv, reinterpret_cast<sockaddr*>(&addr), &alen) != 0) {
        close_udp_sock(srv);
        std::cerr << "FAIL: getsockname failed\n";
        return 1;
    }
    const uint16_t port = ntohs(addr.sin_port);
    const std::string peer_str = "127.0.0.1:" + std::to_string(port);

    std::atomic<bool> stop{false};
    std::atomic<int> echoed{0};
    std::thread responder([&]() {
        uint8_t buf[2048];
        while (!stop.load()) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(srv, &rfds);
            timeval tv{0, 50000};
            int sr = ::select(static_cast<int>(srv + 1), &rfds, nullptr, nullptr, &tv);
            if (sr <= 0) continue;
            sockaddr_in cli{};
#if defined(_WIN32)
            int clen = sizeof(cli);
            int got = ::recvfrom(srv, reinterpret_cast<char*>(buf), static_cast<int>(sizeof(buf)), 0,
                                 reinterpret_cast<sockaddr*>(&cli), &clen);
            if (got > 0) {
                (void)::sendto(srv, reinterpret_cast<const char*>(buf), got, 0,
                               reinterpret_cast<const sockaddr*>(&cli), clen);
                echoed.fetch_add(1);
            }
#else
            socklen_t clen = sizeof(cli);
            ssize_t got = ::recvfrom(srv, buf, sizeof(buf), 0,
                                     reinterpret_cast<sockaddr*>(&cli), &clen);
            if (got > 0) {
                (void)::sendto(srv, buf, static_cast<size_t>(got), 0,
                               reinterpret_cast<const sockaddr*>(&cli), clen);
                echoed.fetch_add(1);
            }
#endif
        }
    });

    pl::DiagnosticsBus diag(256);
    auto hub = pl::SimulationHub::create_default(42);
    pl::ProviderRegistry reg(diag);
    if (!reg.register_provider(pl::make_ethernet_provider_descriptor(hub))) {
        stop.store(true);
        responder.join();
        close_udp_sock(srv);
        std::cerr << "FAIL: failed to register ethernet provider\n";
        return 1;
    }

    const std::string uri = "udp:" + peer_str;
    auto dev = reg.create_from_uri(uri);
    if (!dev) {
        stop.store(true);
        responder.join();
        close_udp_sock(srv);
        std::cerr << "FAIL: create_from_uri(" << uri << "): " << dev.error().message << "\n";
        return 1;
    }
    auto op = (*dev)->open(pl::Deadline::from_ms(2000));
    if (!op) {
        stop.store(true);
        responder.join();
        close_udp_sock(srv);
        std::cerr << "FAIL: open(" << uri << "): " << op.error().message << "\n";
        return 1;
    }
    auto* dg = (*dev)->as_datagram();
    if (!dg) {
        (void)(*dev)->close();
        stop.store(true);
        responder.join();
        close_udp_sock(srv);
        std::cerr << "FAIL: UDP device missing IDatagram interface\n";
        return 1;
    }

    std::vector<std::vector<uint8_t>> payloads;
    payloads.push_back({'P', 'L', '-', 'U', 'D', 'P', '-', 'L', 'O', 'O', 'P', 'B', 'A', 'C', 'K'});
    std::vector<uint8_t> bin256(256);
    for (size_t i = 0; i < 256; ++i) bin256[i] = static_cast<uint8_t>(i);
    payloads.push_back(std::move(bin256));
    std::vector<uint8_t> large1024(1024);
    for (size_t i = 0; i < 1024; ++i) large1024[i] = static_cast<uint8_t>((i * 37u + 11u) & 0xFFu);
    payloads.push_back(std::move(large1024));

    size_t total_bytes = 0;
    for (size_t i = 0; i < payloads.size(); ++i) {
        const auto& p = payloads[i];
        std::span<const std::byte> tx(reinterpret_cast<const std::byte*>(p.data()), p.size());
        const std::string target_peer = (i == 0) ? std::string{} : peer_str;
        auto sr = dg->send_to(tx, target_peer, pl::Deadline::from_ms(2000));
        if (!sr) {
            (void)(*dev)->close();
            stop.store(true);
            responder.join();
            close_udp_sock(srv);
            std::cerr << "FAIL: send_to failed (len=" << p.size() << "): " << sr.error().message << "\n";
            return 1;
        }
        std::vector<uint8_t> rxbuf(2048);
        std::span<std::byte> rx_span(reinterpret_cast<std::byte*>(rxbuf.data()), rxbuf.size());
        auto rr = dg->recv_from(rx_span, pl::Deadline::from_ms(2000));
        if (!rr) {
            (void)(*dev)->close();
            stop.store(true);
            responder.join();
            close_udp_sock(srv);
            std::cerr << "FAIL: recv_from failed (len=" << p.size() << "): " << rr.error().message << "\n";
            return 1;
        }
        if (rr->first != p.size() || std::memcmp(rxbuf.data(), p.data(), p.size()) != 0) {
            (void)(*dev)->close();
            stop.store(true);
            responder.join();
            close_udp_sock(srv);
            std::cerr << "FAIL: loopback byte mismatch (exp=" << p.size() << " got=" << rr->first << ")\n";
            return 1;
        }
        total_bytes += rr->first;
    }

    (void)(*dev)->close();
    stop.store(true);
    responder.join();
    close_udp_sock(srv);

    if (echoed.load() < static_cast<int>(payloads.size())) {
        std::cerr << "FAIL: responder echoed " << echoed.load() << " packets, expected " << payloads.size() << "\n";
        return 1;
    }
    std::cout << "NATIVE_UDP_LOOPBACK_ROUNDTRIP_OK os=" << kOsName
              << " packets=" << payloads.size()
              << " bytes=" << total_bytes
              << " peer=" << peer_str << "\n";

#if !defined(__linux__)
    const std::string bad_uri = "udp:" + peer_str + "?bind_interface=lo0";
    auto refused = reg.create_from_uri(bad_uri);
    if (refused) {
        std::cerr << "FAIL: expected bind_interface refusal on " << kOsName << " for " << bad_uri << "\n";
        return 1;
    }
    if (refused.error().code != pl::ErrorCode::Unsupported) {
        std::cerr << "FAIL: expected ErrorCode::Unsupported on " << kOsName
                  << ", got code=" << static_cast<int>(refused.error().code)
                  << " msg=" << refused.error().message << "\n";
        return 1;
    }
    if (refused.error().message.find("Linux") == std::string::npos &&
        refused.error().message.find("bind_interface") == std::string::npos) {
        std::cerr << "FAIL: refusal message lacks clear reason: " << refused.error().message << "\n";
        return 1;
    }
    std::cout << "NATIVE_UDP_BIND_INTERFACE_REFUSED_OK os=" << kOsName
              << " msg=\"" << refused.error().message << "\"\n";
#endif

    return 0;
}
