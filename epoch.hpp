// include/recap/epoch.hpp
// RECAP-AODV Epoch Manager, Epoch Fencing, and 64-window Replay Protection
// (Contract sections 1, 2, 5, 6, 7, 8, 9, 10, 11, 12 & docs/DECISIONS.md).
// Author: Eng. Ziad Emad
//
// Compiles standalone with C++17 standard library + recap/storage.hpp +
// recap/logger.hpp. Does not include types.hpp so frozen types are never touched.

#ifndef RECAP_EPOCH_HPP
#define RECAP_EPOCH_HPP

#include "recap/storage.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>

namespace recap {

// Frozen contract constant (Contract section 7).
inline constexpr std::size_t kReplayWindow = 64;

// Logical message types matching Contract section 6 and docs/DECISIONS.md.
enum class EpochMsgKind {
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

std::optional<EpochMsgKind> parse_epoch_msg_kind(const std::string& name);
const char* to_string(EpochMsgKind kind);

// 64-packet sliding window anti-replay filter per (peer, accepted_epoch) direction.
// Tracks highest accepted sequence and a 64-bit bitmap of [highest - 63, highest].
struct ReplayWindowState {
    std::uint64_t highest_seq = 0;
    std::uint64_t bitmap = 0;

    // Validates `seq` (>= 1) and updates the sliding window if accepted.
    bool accept(std::uint64_t seq) noexcept;

    // Checks whether `seq` would be accepted without mutating the window.
    bool would_accept(std::uint64_t seq) const noexcept;

    void reset() noexcept;
};

// Per-peer epoch & directional replay state (std::nullopt before first enrollment).
struct PeerEpochEntry {
    std::optional<std::uint64_t> accepted_epoch;
    std::string last_tx_id;
    ReplayWindowState rx_replay;
    std::uint64_t next_tx_link_seq = 1;
};

enum class FenceStatus {
    kOk = 0,
    kEpochMismatch,
    kReplay
};

// Inputs extracted from an authenticated incoming wire frame for Epoch Fencing & Replay check.
struct EpochCheckRequest {
    EpochMsgKind msg_type = EpochMsgKind::DATA;
    std::string peer_id;
    std::uint64_t sender_epoch = 0;            // 0 if field omitted on wire (e.g. RREQ/RREP/RERR)
    std::uint64_t expected_receiver_epoch = 0; // 0 if omitted on wire (MVP frames)
    std::uint64_t link_sequence = 0;           // Required (>= 1) on DATA
    std::string packet_id;
    std::uint64_t tx = 0;
};

struct EpochCheckResult {
    bool ok = false;
    FenceStatus status = FenceStatus::kOk;
    // MSG_DROP reason per Contract section 11 & docs/DECISIONS.md (2026-12-15):
    // empty when ok; "EPOCH_MISMATCH" for both epoch mismatch and in-window replay.
    std::string reason;
    // EPOCH_NACK reason per Contract section 6: "" | "STALE_EPOCH" | "REPLAY".
    std::string nack_reason;
    std::uint64_t expected_peer_epoch = 0;
    std::uint64_t current_epoch = 0;
    std::uint64_t window_max_before = 0;
    // Pre-serialized JSON extra for recap::log (on replay: link_sequence, window_max, window=64).
    std::string extra_json = "{}";

    explicit operator bool() const noexcept { return ok; }
};

// Manages local Boot_Epoch, monotonic Own_Dest_Seq, Peer accepted epochs,
// per-hop Epoch Fencing, and 64-packet Replay Protection.
class EpochManager {
public:
    EpochManager() = default;

    // Initializes persistent storage, loads/increments boot_epoch & own_dest_seq,
    // and hydrates enrolled peer epochs into memory.
    bool init(const StorageConfig& config, std::string& error);

    bool initialized() const noexcept { return storage_.initialized(); }
    std::uint64_t current_epoch() const noexcept { return storage_.boot_epoch(); }
    std::uint64_t own_dest_seq() const noexcept { return storage_.own_dest_seq(); }

    // Advances local destination sequence number atomically (never decreases).
    bool advance_own_dest_seq(std::uint64_t step, std::string& error);
    bool ensure_own_dest_seq_at_least(std::uint64_t min_seq, std::string& error);

    // Returns accepted epoch for `peer_id`, or std::nullopt if UNENROLLED.
    std::optional<std::uint64_t> accepted_epoch(const std::string& peer_id) const;
    std::optional<PeerEpochEntry> peer_state(const std::string& peer_id) const;

    // Validates a peer's proposed epoch during reconciliation (REJOIN_ANNOUNCE / EPOCH_PROOF).
    // Returns true if peer is UNENROLLED and proposed >= 1, or proposed > accepted_epoch.
    // On false, sets out_reason to "STALE_EPOCH" (or "EPOCH_MISMATCH" if peer_id is empty).
    bool validate_rejoin_proposal(const std::string& peer_id,
                                  std::uint64_t proposed_epoch,
                                  std::string& out_reason) const;

    // Checks if (peer_id, tx_id) was already committed (for REJOIN_CONFIRM / GBRC idempotency).
    std::optional<PeerEpochRecord> find_committed_transaction(const std::string& peer_id,
                                                              const std::string& tx_id) const;

    // Detailed atomic commit: persists accepted epoch + tx_id via StorageManager,
    // resets incoming replay window and outgoing link_sequence on a NEW commit,
    // and preserves the live window on an idempotent replay.
    CommitResult commit_peer_epoch_detailed(const std::string& peer_id,
                                            std::uint64_t new_epoch,
                                            const std::string& tx_id);

    // Boolean convenience wrapper over commit_peer_epoch_detailed().
    bool commit_peer_epoch(const std::string& peer_id,
                           std::uint64_t new_epoch,
                           const std::string& tx_id,
                           std::string& error);

    // Returns and increments the outgoing link_sequence (1, 2, 3...) for DATA to `peer_id`.
    std::uint64_t allocate_link_sequence(const std::string& peer_id);

    // Performs Epoch Fencing and 64-packet Replay Protection for an incoming frame.
    // Epoch checks run BEFORE replay window mutation so stale packets never pollute the window.
    // Does NOT emit MSG_DROP logs so NodeRuntime's Receive Pipeline can log once.
    EpochCheckResult validate_incoming(const EpochCheckRequest& req);

    // Same validation as validate_incoming(), and logs MSG_DROP via recap::log on failure
    // following Contract section 11 and docs/DECISIONS.md (2026-12-15).
    bool check_and_log_incoming(const EpochCheckRequest& req, std::string& out_reason);

    // Logs local BOOT state via recap::log (useful in standalone runs/tests).
    void log_boot_event() const;

    const StorageManager& storage() const noexcept { return storage_; }

private:
    StorageManager storage_;
    std::map<std::string, PeerEpochEntry> peers_;
};

}  // namespace recap

#endif  // RECAP_EPOCH_HPP
