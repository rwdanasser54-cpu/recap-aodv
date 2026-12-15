#ifndef RECAP_UDP_TRANSPORT_HPP
#define RECAP_UDP_TRANSPORT_HPP

#include "recap/types.hpp"

#include <cstdint>
#include <string>

namespace recap {

enum class RecvStatus {
    Ok,
    Timeout,
    Oversize,
    Error
};

struct RecvResult {
    RecvStatus status = RecvStatus::Error;
    std::string sender_ip;
    std::uint16_t sender_port = 0;
    std::string data;
    int error_code = 0;
};

// Single-node POSIX UDP datagram transport enforcing MAX_DATAGRAM_BYTES.
class UdpTransport {
public:
    UdpTransport() = default;
    ~UdpTransport();

    UdpTransport(const UdpTransport&) = delete;
    UdpTransport& operator=(const UdpTransport&) = delete;

    UdpTransport(UdpTransport&& other) noexcept;
    UdpTransport& operator=(UdpTransport&& other) noexcept;

    bool bind(const std::string& ip, std::uint16_t port);
    void close();
    bool is_open() const;

    std::uint16_t bound_port() const { return bound_port_; }
    const std::string& bound_ip() const { return bound_ip_; }

    // Sends a datagram up to MAX_DATAGRAM_BYTES (1400 B).
    bool send_to(const std::string& ip, std::uint16_t port, const std::string& data) const;

    // Polls for up to timeout_ms and receives one datagram.
    // Returns Oversize without trusting content if datagram > MAX_DATAGRAM_BYTES.
    RecvResult receive(int timeout_ms) const;

private:
    int sock_fd_ = -1;
    std::string bound_ip_;
    std::uint16_t bound_port_ = 0;
};

}  // namespace recap

#endif  // RECAP_UDP_TRANSPORT_HPP
