#ifndef RECAP_TYPES_HPP
#define RECAP_TYPES_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace recap {

// ---------------------------------------------------------------------------
// Contract Section 7: Frozen Protocol Constants (DO NOT MODIFY WITHOUT APPROVAL)
// ---------------------------------------------------------------------------
inline constexpr std::int64_t HELLO_INTERVAL_MS = 1000;
inline constexpr std::int64_t NEIGHBOR_TIMEOUT_MS = 3000;
inline constexpr std::int64_t RECONCILE_STEP_MS = 1000;
inline constexpr std::size_t RECONCILE_ATTEMPTS = 5;
inline constexpr std::int64_t ROUTE_LIFETIME_MS = 30000;
inline constexpr std::uint32_t RREQ_TTL = 8;
inline constexpr std::int64_t RREP_WAIT_MS = 2000;
inline constexpr std::size_t RREQ_RETRIES = 2;
inline constexpr std::int64_t REQUEST_CACHE_MS = 10000;
inline constexpr std::array<std::int64_t, 3> RERR_RETRY_MS{500, 1000, 2000};
inline constexpr std::size_t REPLAY_WINDOW = 64;
inline constexpr std::size_t MAX_DATAGRAM_BYTES = 1400;
inline constexpr std::uint64_t DEST_SEQ_STEP = 1;
inline constexpr std::uint64_t BOOT_EPOCH_START = 1;

// Contract Section 5: Wire Frame Constants
inline constexpr char FRAME_SEPARATOR = '\x1f';
inline constexpr std::size_t HMAC_HEX_LENGTH = 64;
inline constexpr std::size_t HMAC_KEY_BYTES = 32;
inline constexpr std::size_t MAX_APP_PAYLOAD_BYTES = 512;

// ---------------------------------------------------------------------------
// Frozen Event & Drop Reason Strings (Contract Section 11 & docs/DECISIONS.md)
// ---------------------------------------------------------------------------
namespace events {
inline constexpr const char* BOOT = "BOOT";
inline constexpr const char* MSG_SEND = "MSG_SEND";
inline constexpr const char* MSG_RECV = "MSG_RECV";
inline constexpr const char* MSG_DROP = "MSG_DROP";
inline constexpr const char* RETRY_PENDING = "RETRY_PENDING";
}  // namespace events

namespace reasons {
inline constexpr const char* HMAC_FAIL = "HMAC_FAIL";
inline constexpr const char* EPOCH_MISMATCH = "EPOCH_MISMATCH";
inline constexpr const char* STALE_EPOCH = "STALE_EPOCH";
inline constexpr const char* REPLAY = "REPLAY";
inline constexpr const char* INVALID_FRAME = "INVALID_FRAME";
inline constexpr const char* OVERSIZE = "OVERSIZE";
inline constexpr const char* UNKNOWN_PEER = "UNKNOWN_PEER";
inline constexpr const char* NOT_READY = "NOT_READY";
inline constexpr const char* TTL_EXPIRED = "TTL_EXPIRED";
}  // namespace reasons

// ---------------------------------------------------------------------------
// Message Types (Contract Section 6 & docs/DECISIONS.md)
// ---------------------------------------------------------------------------
enum class MessageType {
    HELLO,
    RREQ,
    RREP,
    RERR,
    RERR_ACK,
    DATA,
    REJOIN_ANNOUNCE,
    CHALLENGE,
    EPOCH_PROOF,
    REJOIN_ACK,
    REJOIN_CONFIRM,
    REJOIN_READY,
    EPOCH_NACK
};

// ---------------------------------------------------------------------------
// Node & Neighbor States (Contract Guide Section 7)
// ---------------------------------------------------------------------------
enum class NodeState {
    BOOTSTRAP,
    REJOINING,
    ACTIVE,
    DEGRADED,
    RECOVERY_LOCKED
};

enum class NeighborState {
    UNENROLLED,
    AUTHENTICATING,
    COMMITTING,
    PENDING,
    READY,
    UNAVAILABLE
};

// ---------------------------------------------------------------------------
// Configuration Structures (config/node_*.json)
// ---------------------------------------------------------------------------
struct PeerConfig {
    std::string id;
    std::string host;
    std::uint16_t port = 0;
};

struct TrafficConfig {
    bool enabled = false;
    std::uint64_t count = 0;
    std::int64_t interval_ms = 20;
    std::string dest;
    // Sustained load: after a burst of `count` packets, wait this long and send
    // another burst. 0 = one burst and stop (contract section 12, scenario 1).
    std::int64_t repeat_interval_ms = 0;
};

struct NodeConfig {
    std::string node_id;
    std::uint16_t listen_port = 0;
    std::string bind_ip = "127.0.0.1";
    std::vector<PeerConfig> peers;
    std::string boot_epoch_file;
    std::string own_dest_seq_file;
    std::string peer_epoch_file;
    std::string log_path;
    std::string hmac_key_file;
    TrafficConfig test_traffic;
};

// ---------------------------------------------------------------------------
// Unified Canonical Message Structure (Contract Sections 5 & 6)
// ---------------------------------------------------------------------------
struct Message {
    // Common header fields (always serialized first: type, src, dst, tx)
    MessageType type = MessageType::HELLO;
    std::string src;
    std::string dst;
    std::uint64_t tx = 0;

    // Shared / control fields
    std::uint64_t boot_epoch = 0;       // HELLO, REJOIN_*, EPOCH_PROOF, optional DATA
    std::int64_t ts = 0;                // HELLO, REJOIN_ANNOUNCE

    // RREQ / RREP / RERR fields
    std::uint64_t rreq_id = 0;          // RREQ
    std::string dest;                   // RREQ, RREP
    std::optional<std::uint64_t> dest_seq;  // RREQ (nullable), RREP, RERR
    std::string originator;             // RREQ, RREP
    std::uint32_t ttl = 0;              // RREQ, DATA
    std::uint32_t hop_count = 0;        // RREQ, RREP
    std::string next_hop;               // RREP
    std::string rerr_id;                // RERR, RERR_ACK
    std::string unreachable;            // RERR
    std::vector<std::string> precursors;  // RERR

    // DATA fields
    std::string packet_id;              // DATA
    std::uint64_t link_sequence = 0;    // DATA
    std::string app_payload;            // DATA

    // Reconciliation fields
    std::string challenge_nonce;        // CHALLENGE, EPOCH_PROOF
    std::string proof;                  // EPOCH_PROOF
    std::uint64_t accepted_epoch = 0;   // REJOIN_ACK
    std::string transaction_id;         // REJOIN_CONFIRM
    std::string reason;                 // EPOCH_NACK ("STALE_EPOCH" or "REPLAY")
    std::uint64_t current_epoch = 0;    // EPOCH_NACK
};

// Raw split wire datagram before trusting JSON contents.
struct RawFrame {
    std::string json_prefix;   // Exact JSON prefix before 0x1F
    std::string signed_bytes;  // Exact bytes covered by HMAC (the JSON prefix only)
    std::string hmac_hex;      // 64 lowercase hex characters
};

inline std::string to_string(MessageType type) {
    switch (type) {
        case MessageType::HELLO: return "HELLO";
        case MessageType::RREQ: return "RREQ";
        case MessageType::RREP: return "RREP";
        case MessageType::RERR: return "RERR";
        case MessageType::RERR_ACK: return "RERR_ACK";
        case MessageType::DATA: return "DATA";
        case MessageType::REJOIN_ANNOUNCE: return "REJOIN_ANNOUNCE";
        case MessageType::CHALLENGE: return "CHALLENGE";
        case MessageType::EPOCH_PROOF: return "EPOCH_PROOF";
        case MessageType::REJOIN_ACK: return "REJOIN_ACK";
        case MessageType::REJOIN_CONFIRM: return "REJOIN_CONFIRM";
        case MessageType::REJOIN_READY: return "REJOIN_READY";
        case MessageType::EPOCH_NACK: return "EPOCH_NACK";
    }
    return "UNKNOWN";
}

inline std::optional<MessageType> message_type_from_string(const std::string& s) {
    if (s == "HELLO") return MessageType::HELLO;
    if (s == "RREQ") return MessageType::RREQ;
    if (s == "RREP") return MessageType::RREP;
    if (s == "RERR") return MessageType::RERR;
    if (s == "RERR_ACK") return MessageType::RERR_ACK;
    if (s == "DATA") return MessageType::DATA;
    if (s == "REJOIN_ANNOUNCE") return MessageType::REJOIN_ANNOUNCE;
    if (s == "CHALLENGE") return MessageType::CHALLENGE;
    if (s == "EPOCH_PROOF") return MessageType::EPOCH_PROOF;
    if (s == "REJOIN_ACK") return MessageType::REJOIN_ACK;
    if (s == "REJOIN_CONFIRM") return MessageType::REJOIN_CONFIRM;
    if (s == "REJOIN_READY") return MessageType::REJOIN_READY;
    if (s == "EPOCH_NACK") return MessageType::EPOCH_NACK;
    return std::nullopt;
}

inline bool is_recovery_message(MessageType type) {
    switch (type) {
        case MessageType::HELLO:
        case MessageType::REJOIN_ANNOUNCE:
        case MessageType::CHALLENGE:
        case MessageType::EPOCH_PROOF:
        case MessageType::REJOIN_ACK:
        case MessageType::REJOIN_CONFIRM:
        case MessageType::REJOIN_READY:
        case MessageType::EPOCH_NACK:
            return true;
        case MessageType::RREQ:
        case MessageType::RREP:
        case MessageType::RERR:
        case MessageType::RERR_ACK:
        case MessageType::DATA:
            return false;
    }
    return false;
}

}  // namespace recap

#endif  // RECAP_TYPES_HPP
