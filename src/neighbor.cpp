#include "recap/neighbor.hpp"
#include "recap/logger.hpp"

#include <utility>

namespace recap {

NeighborManager::NeighborManager(std::string self_id)
    : self_id_(std::move(self_id)) {}

void NeighborManager::register_peer(const std::string& peer_id,
                                    std::optional<std::uint64_t> initial_accepted_epoch,
                                    std::uint64_t now_ms) {
    NeighborEntry entry;
    entry.peer_id = peer_id;
    entry.accepted_epoch = initial_accepted_epoch;
    entry.state = initial_accepted_epoch.has_value()
                      ? NeighborState::READY
                      : NeighborState::UNENROLLED;
    entry.tx_ready = false;
    entry.rx_ready = false;
    entry.last_seen_ms = now_ms;
    entry.last_hello_sent_ms = 0;
    entry.last_reconcile_attempt_ms = 0;

    peers_[peer_id] = entry;
}

void NeighborManager::set_send_hello_callback(SendHelloCallback cb) {
    send_hello_cb_ = std::move(cb);
}

void NeighborManager::set_on_unavailable_callback(OnNeighborUnavailableCallback cb) {
    on_unavailable_cb_ = std::move(cb);
}

void NeighborManager::set_state(const std::string& peer_id, NeighborState new_state) {
    auto it = peers_.find(peer_id);
    if (it == peers_.end()) {
        return;
    }
    it->second.state = new_state;
    if (new_state == NeighborState::UNAVAILABLE) {
        it->second.tx_ready = false;
        it->second.rx_ready = false;
    }
}

void NeighborManager::set_tx_ready(const std::string& peer_id, bool ready) {
    auto it = peers_.find(peer_id);
    if (it == peers_.end()) {
        return;
    }
    it->second.tx_ready = ready;
}

void NeighborManager::set_rx_ready(const std::string& peer_id, bool ready) {
    auto it = peers_.find(peer_id);
    if (it == peers_.end()) {
        return;
    }
    it->second.rx_ready = ready;
}

void NeighborManager::set_accepted_epoch(const std::string& peer_id, std::uint64_t epoch) {
    auto it = peers_.find(peer_id);
    if (it == peers_.end()) {
        return;
    }
    it->second.accepted_epoch = epoch;
}

bool NeighborManager::can_send_normal(const std::string& peer_id) const {
    auto it = peers_.find(peer_id);
    if (it == peers_.end()) {
        return false;
    }
    return it->second.state == NeighborState::READY && it->second.tx_ready;
}

bool NeighborManager::can_recv_normal(const std::string& peer_id) const {
    auto it = peers_.find(peer_id);
    if (it == peers_.end()) {
        return false;
    }
    return it->second.state == NeighborState::READY && it->second.rx_ready;
}

std::optional<NeighborEntry> NeighborManager::get_neighbor(const std::string& peer_id) const {
    auto it = peers_.find(peer_id);
    if (it == peers_.end()) {
        return std::nullopt;
    }
    return it->second;
}

std::vector<NeighborEntry> NeighborManager::all_neighbors() const {
    std::vector<NeighborEntry> result;
    result.reserve(peers_.size());
    for (const auto& kv : peers_) {
        result.push_back(kv.second);
    }
    return result;
}

void NeighborManager::on_valid_message_received(const std::string& peer_id,
                                                std::uint64_t now_ms) {
    auto it = peers_.find(peer_id);
    if (it == peers_.end()) {
        return;
    }
    it->second.last_seen_ms = now_ms;
}

void NeighborManager::tick(std::uint64_t now_ms) {
    for (auto& kv : peers_) {
        NeighborEntry& entry = kv.second;

        // Check neighbor liveness timeout (3000ms) for active/enrolled peers.
        if (entry.state != NeighborState::UNAVAILABLE &&
            entry.state != NeighborState::UNENROLLED &&
            entry.last_seen_ms > 0 &&
            now_ms >= entry.last_seen_ms &&
            (now_ms - entry.last_seen_ms) >= kDefaultNeighborTimeoutMs) {
            entry.state = NeighborState::UNAVAILABLE;
            entry.tx_ready = false;
            entry.rx_ready = false;

            const std::int64_t ep = entry.accepted_epoch.has_value()
                                        ? static_cast<std::int64_t>(*entry.accepted_epoch)
                                        : 0;
            recap::log("MSG_DROP", entry.peer_id, "HELLO", "-", 0,
                       ep, ep, ep, 0, false, "NEIGHBOR_TIMEOUT", "{}");

            if (on_unavailable_cb_) {
                on_unavailable_cb_(entry.peer_id, now_ms);
            }
            continue;
        }

        // Send periodic HELLO every 1000ms to READY peers.
        if (entry.state == NeighborState::READY) {
            if (entry.last_hello_sent_ms == 0 ||
                (now_ms >= entry.last_hello_sent_ms &&
                 (now_ms - entry.last_hello_sent_ms) >= kDefaultHelloIntervalMs)) {
                entry.last_hello_sent_ms = now_ms;

                const std::int64_t ep = entry.accepted_epoch.has_value()
                                            ? static_cast<std::int64_t>(*entry.accepted_epoch)
                                            : 0;
                recap::log("MSG_SEND", entry.peer_id, "HELLO", "-", 0,
                           ep, ep, ep, 0, true, "", "{}");

                if (send_hello_cb_) {
                    send_hello_cb_(entry.peer_id, now_ms);
                }
            }
        }
    }
}

std::vector<std::string> NeighborManager::due_for_reconciliation(std::uint64_t now_ms) {
    std::vector<std::string> due;
    for (auto& kv : peers_) {
        NeighborEntry& entry = kv.second;
        if (entry.state == NeighborState::UNAVAILABLE) {
            if (entry.last_reconcile_attempt_ms == 0 ||
                (now_ms >= entry.last_reconcile_attempt_ms &&
                 (now_ms - entry.last_reconcile_attempt_ms) >= kDefaultReconcileRetryIntervalMs)) {
                entry.last_reconcile_attempt_ms = now_ms;
                due.push_back(entry.peer_id);
            }
        }
    }
    return due;
}

const char* to_string(NeighborState state) {
    switch (state) {
        case NeighborState::UNENROLLED:
            return "UNENROLLED";
        case NeighborState::AUTHENTICATING:
            return "AUTHENTICATING";
        case NeighborState::COMMITTING:
            return "COMMITTING";
        case NeighborState::PENDING:
            return "PENDING";
        case NeighborState::READY:
            return "READY";
        case NeighborState::UNAVAILABLE:
            return "UNAVAILABLE";
    }
    return "UNKNOWN";
}

} // namespace recap