#include "recap/udp_transport.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

namespace recap {

UdpTransport::~UdpTransport() {
    close();
}

UdpTransport::UdpTransport(UdpTransport&& other) noexcept
    : sock_fd_(other.sock_fd_),
      bound_ip_(std::move(other.bound_ip_)),
      bound_port_(other.bound_port_) {
    other.sock_fd_ = -1;
    other.bound_port_ = 0;
}

UdpTransport& UdpTransport::operator=(UdpTransport&& other) noexcept {
    if (this != &other) {
        close();
        sock_fd_ = other.sock_fd_;
        bound_ip_ = std::move(other.bound_ip_);
        bound_port_ = other.bound_port_;
        other.sock_fd_ = -1;
        other.bound_port_ = 0;
    }
    return *this;
}

bool UdpTransport::bind(const std::string& ip, std::uint16_t port) {
    close();

    const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return false;
    }

    int reuse = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (ip.empty() || ip == "0.0.0.0") {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (::inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) != 1) {
        ::close(fd);
        return false;
    }

    if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return false;
    }

    sock_fd_ = fd;
    bound_ip_ = ip.empty() ? std::string("0.0.0.0") : ip;
    bound_port_ = port;

    if (bound_port_ == 0) {
        sockaddr_in actual{};
        socklen_t len = sizeof(actual);
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&actual), &len) == 0) {
            bound_port_ = ntohs(actual.sin_port);
        }
    }
    return true;
}

void UdpTransport::close() {
    if (sock_fd_ >= 0) {
        ::close(sock_fd_);
        sock_fd_ = -1;
    }
    bound_port_ = 0;
}

bool UdpTransport::is_open() const {
    return sock_fd_ >= 0;
}

bool UdpTransport::send_to(const std::string& ip, std::uint16_t port, const std::string& data) const {
    if (sock_fd_ < 0 || data.empty() || data.size() > MAX_DATAGRAM_BYTES || port == 0) {
        return false;
    }

    sockaddr_in dest{};
    dest.sin_family = AF_INET;
    dest.sin_port = htons(port);
    if (::inet_pton(AF_INET, ip.c_str(), &dest.sin_addr) != 1) {
        return false;
    }

    const ssize_t sent = ::sendto(sock_fd_,
                                  data.data(),
                                  data.size(),
                                  0,
                                  reinterpret_cast<const sockaddr*>(&dest),
                                  sizeof(dest));
    return sent == static_cast<ssize_t>(data.size());
}

RecvResult UdpTransport::receive(int timeout_ms) const {
    RecvResult res;
    if (sock_fd_ < 0) {
        res.status = RecvStatus::Error;
        res.error_code = EBADF;
        return res;
    }

    pollfd pfd{};
    pfd.fd = sock_fd_;
    pfd.events = POLLIN;
    const int pr = ::poll(&pfd, 1, timeout_ms);
    if (pr == 0) {
        res.status = RecvStatus::Timeout;
        return res;
    }
    if (pr < 0) {
        if (errno == EINTR) {
            res.status = RecvStatus::Timeout;
            return res;
        }
        res.status = RecvStatus::Error;
        res.error_code = errno;
        return res;
    }

    // Buffer of MAX_DATAGRAM_BYTES + 1 lets us detect oversized datagrams cleanly.
    std::vector<char> buf(MAX_DATAGRAM_BYTES + 1);
    sockaddr_in peer{};
    socklen_t peer_len = sizeof(peer);
    const ssize_t n = ::recvfrom(sock_fd_,
                                 buf.data(),
                                 buf.size(),
                                 0,
                                 reinterpret_cast<sockaddr*>(&peer),
                                 &peer_len);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            res.status = RecvStatus::Timeout;
            return res;
        }
        res.status = RecvStatus::Error;
        res.error_code = errno;
        return res;
    }

    char ip_buf[INET_ADDRSTRLEN]{};
    if (::inet_ntop(AF_INET, &peer.sin_addr, ip_buf, sizeof(ip_buf)) != nullptr) {
        res.sender_ip = ip_buf;
    }
    res.sender_port = ntohs(peer.sin_port);

    if (static_cast<std::size_t>(n) > MAX_DATAGRAM_BYTES) {
        res.status = RecvStatus::Oversize;
        return res;
    }

    res.status = RecvStatus::Ok;
    res.data.assign(buf.data(), static_cast<std::size_t>(n));
    return res;
}

}  // namespace recap
