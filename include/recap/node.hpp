#ifndef RECAP_NODE_HPP
#define RECAP_NODE_HPP

#include "recap/aodv.hpp"
#include "recap/message_codec.hpp"
#include "recap/gbrc.hpp"
#include "recap/route_table.hpp"
#include "recap/types.hpp"
#include "recap/udp_transport.hpp"

#include <csignal>
#include <cstdint>
#include <functional>
#include <string>
#include <unordered_map>
#include <vector>

namespace recap {

// Loads node configuration from config/node_*.json.
bool load_node_config(const std::string& path, NodeConfig& out_config, std::string& error);

// Loads the 32-byte pairwise/shared HMAC key (raw 32 B or 64-char hex).
bool load_hmac_key(const std::string& path, std::string& out_key, std::string& error);

// External integration callbacks so Crypto, Epoch/Storage, Neighbor/Recovery,
// RouteTable/DataForward, and GBRC/RERR modules can plug into NodeRuntime
// without modifying owned files.
struct ProtocolHooks {
    // Crypto hooks (default: OpenSSL HMAC-SHA-256)
    std::function<std::string(const std::string& peer_id, const std::string& signed_bytes)> compute_hmac;
    std::function<bool(const std::string& peer_id, const std::string& signed_bytes, const std::string& mac_hex)> verify_hmac;

    // Epoch & replay checks (returning false triggers MSG_DROP with out_reason)
    std::function<bool(const Message& msg, std::string& out_reason)> check_epoch_and_replay;

    // Module dispatch hooks for messages handled outside NodeRuntime defaults
    std::function<bool(const Message& msg, const std::string& peer_id)> on_recovery_message;
    std::function<bool(const Message& msg, const std::string& peer_id)> on_rerr_message;
    std::function<bool(const Message& msg, const std::string& peer_id)> on_data_message;

    // Periodic timer hook invoked on every event-loop tick
    std::function<void(std::int64_t now_ms)> on_tick;
};

// Runtime track of a configured direct peer.
struct PeerRuntime {
    PeerConfig config;
    NeighborState state = NeighborState::UNENROLLED;
    bool tx_ready = false;
    bool rx_ready = false;
    std::uint64_t accepted_epoch = 0;
    bool has_accepted_epoch = false;
    std::uint64_t next_link_seq = 1;
    std::int64_t last_heard_ms = 0;
    std::int64_t last_hello_sent_ms = 0;
    // Reconciliation (contract section 9) state for this neighbour.
    std::string pending_nonce;      // challenge this node issued, waiting for EPOCH_PROOF
    std::int64_t challenge_sent_ms = 0;
    // Replay window (contract section 7 REPLAY_WINDOW = 64, section 8: it is
    // zeroed when this neighbour's epoch is adopted). Bit i of rx_seq_bitmap means
    // sequence number (rx_seq_max - i) has already been received in this epoch.
    std::uint64_t rx_seq_max = 0;
    std::uint64_t rx_seq_bitmap = 0;
    std::string tx_id;              // transaction this node granted (neighbour side)
    std::string my_tx_id;           // transaction id this node expects back (returning side)
    bool rejoin_confirmed = false;  // REJOIN_CONFIRM received for tx_id
    std::int64_t last_announce_ms = 0;
    std::size_t announce_attempts = 0;
};

// Single-process UDP node runtime, Receive Pipeline, and lifecycle manager.
class NodeRuntime {
public:
    explicit NodeRuntime(NodeConfig config);

    void set_hooks(ProtocolHooks hooks);

    // Initializes state files, boot epoch, HMAC key, UDP socket, and logger BOOT event.
    bool init(std::string& error);

    // Runs single-threaded poll-based event loop until stop() is requested.
    int run();

    // Signals event loop to stop cleanly (safe from signal handlers if using volatile flag).
    void request_stop();

    // Performs one poll iteration (exposed for unit testing).
    void step(int poll_timeout_ms = 10);

    // Signs, checks size <= 1400, sends over UDP, and logs MSG_SEND with extra.bytes.
    // log_reason/log_ok let a refusal (EPOCH_NACK) be logged as result=FAIL with its
    // contract reason, in the one place that writes the wire log.
    bool send_message(const std::string& peer_id, Message msg,
                      const std::string& log_reason = std::string(), bool log_ok = true);

    NodeState state() const { return state_; }
    std::uint64_t boot_epoch() const { return boot_epoch_; }
    std::uint64_t own_dest_seq() const { return own_dest_seq_; }
    const NodeConfig& config() const { return config_; }
    std::uint16_t bound_port() const { return transport_.bound_port(); }

private:
    bool init_persistent_state(std::string& error);
    void handle_incoming(const RecvResult& recv, std::int64_t now_ms);
    void handle_decoded_message(const Message& msg, const std::string& peer_id, std::int64_t now_ms);
    void handle_timers(std::int64_t now_ms);
    void update_node_state();
    void sync_aodv_neighbors();
    // DATA: deliver here if this node is the final destination, otherwise
    // re-encapsulate the frame and send it to the next hop of the route.
    void handle_data_message(const Message& msg, const std::string& peer_id, std::int64_t now_ms);

    // RERR / RERR_ACK, contract sections 6 and 10.
    void handle_rerr_message(const Message& msg, const std::string& peer_id, std::int64_t now_ms);
    void handle_rerr_ack_message(const Message& msg, const std::string& peer_id,
                                 std::int64_t now_ms);

    // Reconciliation, contract section 9 (REJOIN_ANNOUNCE -> CHALLENGE ->
    // EPOCH_PROOF -> REJOIN_ACK -> REJOIN_CONFIRM -> REJOIN_READY).
    void handle_rejoin_announce(const Message& msg, const std::string& peer_id, std::int64_t now_ms);
    void handle_challenge(const Message& msg, const std::string& peer_id, std::int64_t now_ms);
    void handle_epoch_proof(const Message& msg, const std::string& peer_id, std::int64_t now_ms);
    void handle_rejoin_ack(const Message& msg, const std::string& peer_id, std::int64_t now_ms);
    void handle_rejoin_confirm(const Message& msg, const std::string& peer_id, std::int64_t now_ms);
    void handle_rejoin_ready(const Message& msg, const std::string& peer_id, std::int64_t now_ms);
    void send_epoch_nack(const std::string& peer_id, const std::string& reason);
    void mark_peer_ready(PeerRuntime& peer);
    bool persist_peer_epochs();
    std::string proof_hex(const std::string& nonce, std::uint64_t epoch) const;
    std::string transaction_id_for(const std::string& nonce, std::uint64_t epoch) const;

    const PeerRuntime* find_peer_by_id(const std::string& id) const;
    PeerRuntime* find_peer_by_id_mut(const std::string& id);

    // Replay window over the received link_sequence numbers of one neighbour
    // (contract section 7 REPLAY_WINDOW = 64). Returns true when the sequence is
    // fresh and records it, false when it is already inside the window or older.
    bool replay_window_accept(PeerRuntime& peer, std::uint64_t link_sequence);
    void replay_window_reset(PeerRuntime& peer);

    std::string compute_hmac_hex(const std::string& peer_id, const std::string& signed_bytes) const;
    bool verify_hmac_hex(const std::string& peer_id,
                         const std::string& signed_bytes,
                         const std::string& mac_hex) const;

    NodeConfig config_;
    ProtocolHooks hooks_;
    UdpTransport transport_;
    AodvEngine aodv_;
    // DATA forwarding decisions (contract section 6, Aya's module). Configured in
    // init(), because it asks the node for routes and for discovery.
    DataForwarder data_forward_;
    // RERR outbox (contract section 10, Doha's module): queued RERRs, their
    // retries and their ACKs.
    RerrOutbox rerr_outbox_;

    NodeState state_ = NodeState::BOOTSTRAP;
    volatile std::sig_atomic_t stop_requested_ = 0;

    std::string hmac_key_;
    std::uint64_t boot_epoch_ = BOOT_EPOCH_START;
    std::uint64_t own_dest_seq_ = 1;
    std::uint64_t next_tx_ = 1;
    std::uint64_t next_rreq_id_ = 1;
    std::uint64_t next_packet_num_ = 1;
    // Wire size of the datagram currently being handled (extra.bytes on MSG_RECV).
    std::size_t last_recv_bytes_ = 0;
    // DATA packets the test traffic generator has already sent: it stops at
    // test_traffic.count (contract section 12, scenario 1: 50 packets).
    std::uint64_t data_packets_sent_ = 0;
    // First tick at which this node was ACTIVE/DEGRADED (test generator settle).
    std::int64_t first_active_ms_ = 0;
    // Next hop of the generator's current route and when it appeared: the first
    // DATA waits one interval so a shorter route that answers a millisecond later
    // wins before anything is sent.
    std::string traffic_next_hop_;
    std::int64_t traffic_route_since_ms_ = 0;

    std::int64_t last_rreq_sent_ms_ = 0;
    std::int64_t last_data_sent_ms_ = 0;

    std::unordered_map<std::string, PeerRuntime> peers_;
    std::vector<std::string> peer_order_;
};

}  // namespace recap

#endif  // RECAP_NODE_HPP
