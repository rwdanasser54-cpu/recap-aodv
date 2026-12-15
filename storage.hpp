// include/recap/storage.hpp
// RECAP-AODV persistent state storage (Contract sections 1, 2, 4, 7, 8, 9, 10).
// Author: Eng. Ziad Emad
//
// Manages atomic persistence of the three per-node MVP state files:
//   - state/boot_epoch_<ID>.txt   : single integer >= 1 (+1 on every boot)
//   - state/own_dest_seq_<ID>.txt : single monotonic integer (+1 on boot before first msg)
//   - state/peer_epoch_<ID>.json  : {"B":{"epoch":3,"tx_id":"..."}}
//
// All writes use temp-file + flush + close + atomic rename so a kill -9 never
// leaves a half-written file. C++17 standard library only; no external deps.

#ifndef RECAP_STORAGE_HPP
#define RECAP_STORAGE_HPP

#include <cstdint>
#include <map>
#include <optional>
#include <string>

namespace recap {

// Frozen contract constants (Contract section 7).
inline constexpr std::uint64_t kBootEpochStart = 1;
inline constexpr std::uint64_t kDestSeqStep = 1;

// Paths and node identity for persistent state files (Contract sections 4 & 8).
struct StorageConfig {
    std::string node_id;
    std::string boot_epoch_file;
    std::string own_dest_seq_file;
    std::string peer_epoch_file;
};

// Persisted accepted epoch and GBRC transaction ID for a direct neighbor.
struct PeerEpochRecord {
    std::uint64_t epoch = 0;
    std::string tx_id;

    bool operator==(const PeerEpochRecord& other) const noexcept {
        return epoch == other.epoch && tx_id == other.tx_id;
    }
    bool operator!=(const PeerEpochRecord& other) const noexcept {
        return !(*this == other);
    }
};

// Ordered map guarantees deterministic, canonical JSON serialization.
using PeerEpochMap = std::map<std::string, PeerEpochRecord>;

enum class StorageError {
    kOk = 0,
    kIoError,
    kCorruptData,
    kInvalidValue
};

enum class CommitStatus {
    kCommitted = 0,           // New epoch persisted atomically
    kIdempotentReplay,        // Same (peer_id, tx_id, epoch) already committed; disk untouched
    kRejectedStaleEpoch,      // proposed_epoch invalid or <= accepted_epoch; disk untouched
    kConflictingTransaction,  // Same (peer_id, tx_id) already committed with a different epoch
    kInvalidArgument,         // Empty peer_id / tx_id or uninitialized manager
    kStorageError             // Disk persistence failed; in-memory state unchanged
};

struct CommitResult {
    CommitStatus status = CommitStatus::kStorageError;
    std::uint64_t accepted_epoch = 0;
    std::string tx_id;
    std::string reason;       // "STALE_EPOCH" on stale/forged epoch, or error details

    bool ok() const noexcept {
        return status == CommitStatus::kCommitted ||
               status == CommitStatus::kIdempotentReplay;
    }
    bool is_new_commit() const noexcept {
        return status == CommitStatus::kCommitted;
    }
    explicit operator bool() const noexcept { return ok(); }
};

class StorageManager {
public:
    StorageManager() = default;

    // Loads existing state files, validates integrity, increments boot_epoch
    // (+1, starting at 1) and own_dest_seq (+1 before first message), and
    // persists both atomically. Loads peer_epoch.json without rewriting it.
    // Fails loudly on corrupted files.
    bool init(const StorageConfig& config, std::string& error);

    bool initialized() const noexcept { return initialized_; }
    const StorageConfig& config() const noexcept { return config_; }

    std::uint64_t boot_epoch() const noexcept { return boot_epoch_; }
    std::uint64_t own_dest_seq() const noexcept { return own_dest_seq_; }

    // Increments own_dest_seq by `step` (typically kDestSeqStep) and persists
    // atomically before returning.
    bool advance_own_dest_seq(std::uint64_t step, std::string& error);

    // Raises own_dest_seq to at least `min_seq` and persists atomically if changed.
    bool ensure_own_dest_seq_at_least(std::uint64_t min_seq, std::string& error);

    // Returns the committed record for `peer_id`, or std::nullopt if UNENROLLED.
    std::optional<PeerEpochRecord> get_peer_epoch(const std::string& peer_id) const;

    // Returns all enrolled peer epoch records ordered by peer_id.
    const PeerEpochMap& peer_epochs() const noexcept { return peer_epochs_; }

    // Checks whether (peer_id, tx_id) was already committed (GBRC / REJOIN_CONFIRM idempotency).
    std::optional<PeerEpochRecord> find_committed_transaction(const std::string& peer_id,
                                                              const std::string& tx_id) const;

    // Detailed atomic commit returning CommitStatus so GBRC can distinguish a
    // brand-new commit (invalidate routes) from an idempotent replay (skip re-invalidation).
    CommitResult commit_peer_epoch_detailed(const std::string& peer_id,
                                            std::uint64_t new_epoch,
                                            const std::string& tx_id);

    // Boolean convenience wrapper over commit_peer_epoch_detailed().
    bool commit_peer_epoch(const std::string& peer_id,
                           std::uint64_t new_epoch,
                           const std::string& tx_id,
                           std::string& error);

    // Deterministic canonical JSON helpers for peer_epoch.json.
    static std::string serialize_peer_epochs(const PeerEpochMap& peers);
    static StorageError parse_peer_epochs(const std::string& json,
                                          PeerEpochMap& out_peers,
                                          std::string& error);

    // Parses a single non-negative integer file; returns std::nullopt if missing/empty.
    static bool read_uint64_file(const std::string& path,
                                 std::optional<std::uint64_t>& out_value,
                                 std::string& error);

    // Writes `content` to `path` via `<path>.tmp`, flush, close, and atomic rename.
    static bool write_file_atomic(const std::string& path,
                                  const std::string& content,
                                  std::string& error);

private:
    bool load_peer_epochs_file(std::string& error);
    bool persist_peer_epochs(const PeerEpochMap& next_map,
                             std::string& error) const;

    StorageConfig config_;
    bool initialized_ = false;
    std::uint64_t boot_epoch_ = kBootEpochStart;
    std::uint64_t own_dest_seq_ = kDestSeqStep;
    PeerEpochMap peer_epochs_;
    std::map<std::string, std::map<std::string, std::uint64_t>> tx_history_;
};

}  // namespace recap

#endif  // RECAP_STORAGE_HPP
