#ifndef RECAP_NEIGHBOR_HPP
#define RECAP_NEIGHBOR_HPP

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace recap {

// Default timing values from the contract (in milliseconds).
inline constexpr std::uint64_t kDefaultHelloIntervalMs = 1000;
inline constexpr std::uint64_t kDefaultNeighborTimeoutMs = 3000;
inline constexpr std::uint64_t kDefaultReconcileRetryIntervalMs = 5000;

enum class NeighborState {
    UNENROLLED,
    AUTHENTICATING,
    COMMITTING,
    PENDING,
    READY,
    UNAVAILABLE
};

struct NeighborEntry {
    std::string peer_id;
    std::optional<std::uint64_t> accepted_epoch; // nullopt until first enrolled
    NeighborState state{NeighborState::UNENROLLED};
    bool tx_ready{false};
    bool rx_ready{false};
    std::uint64_t last_seen_ms{0};
    std::uint64_t last_hello_sent_ms{0};
    std::uint64_t last_reconcile_attempt_ms{0};
};

class NeighborManager {
public:
    using SendHelloCallback = std::function<void(const std::string& peer_id,
                                                std::uint64_t now_ms)>;
    using OnNeighborUnavailableCallback = std::function<void(const std::string& peer_id,
                                                             std::uint64_t now_ms)>;

    explicit NeighborManager(std::string self_id);

    void register_peer(const std::string& peer_id,
                       std::optional<std::uint64_t> initial_accepted_epoch = std::nullopt,
                       std::uint64_t now_ms = 0);

    void set_send_hello_callback(SendHelloCallback cb);
    void set_on_unavailable_callback(OnNeighborUnavailableCallback cb);

    // State and readiness helpers
    void set_state(const std::string& peer_id, NeighborState new_state);
    void set_tx_ready(const std::string& peer_id, bool ready);
    void set_rx_ready(const std::string& peer_id, bool ready);
    void set_accepted_epoch(const std::string& peer_id, std::uint64_t epoch);

    bool can_send_normal(const std::string& peer_id) const;
    bool can_recv_normal(const std::string& peer_id) const;

    std::optional<NeighborEntry> get_neighbor(const std::string& peer_id) const;
    std::vector<NeighborEntry> all_neighbors() const;

    // Updates last_seen_ms upon receiving a valid authenticated message from peer_id.
    void on_valid_message_received(const std::string& peer_id, std::uint64_t now_ms);

    // Periodic tick: sends HELLO every 1000ms to READY peers and transitions
    // silent peers to UNAVAILABLE after 3000ms without a valid message.
    void tick(std::uint64_t now_ms);

    // Returns peers in UNAVAILABLE state that are due for a reconciliation attempt.
    std::vector<std::string> due_for_reconciliation(std::uint64_t now_ms);

private:
    std::string self_id_;
    std::unordered_map<std::string, NeighborEntry> peers_;
    SendHelloCallback send_hello_cb_;
    OnNeighborUnavailableCallback on_unavailable_cb_;
};

const char* to_string(NeighborState state);

} // namespace recap

#endif // RECAP_NEIGHBOR_HPP