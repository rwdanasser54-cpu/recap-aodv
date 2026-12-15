// src/epoch.cpp
// RECAP-AODV Epoch Manager, Epoch Fencing, and 64-window Replay Protection
// (Contract sections 1, 2, 5, 6, 7, 8, 9, 10, 11, 12 & docs/DECISIONS.md).
// Author: Eng. Ziad Emad
//
// All log events go through recap::Logger. No cout/printf, no threads, no sleep.

#include "recap/epoch.hpp"
#include "recap/logger.hpp"

#include <utility>

namespace recap {

std::optional<EpochMsgKind> parse_epoch_msg_kind(const std::string& name) {
    if (name == "HELLO") return EpochMsgKind::HELLO;
    if (name == "RREQ") return EpochMsgKind::RREQ;
    if (name == "RREP") return EpochMsgKind::RREP;
    if (name == "RERR") return EpochMsgKind::RERR;
    if (name == "RERR_ACK") return EpochMsgKind::RERR_ACK;
    if (name == "DATA") return EpochMsgKind::DATA;
    if (name == "REJOIN_ANNOUNCE") return EpochMsgKind::REJOIN_ANNOUNCE;
    if (name == "CHALLENGE") return EpochMsgKind::CHALLENGE;
    if (name == "EPOCH_PROOF") return EpochMsgKind::EPOCH_PROOF;
    if (name == "REJOIN_ACK") return EpochMsgKind::REJOIN_ACK;
    if (name == "REJOIN_CONFIRM") return EpochMsgKind::REJOIN_CONFIRM;
    if (name == "REJOIN_READY") return EpochMsgKind::REJOIN_READY;
    if (name == "EPOCH_NACK") return EpochMsgKind::EPOCH_NACK;
    return std::nullopt;
}

const char* to_string(EpochMsgKind kind) {
    switch (kind) {
        case EpochMsgKind::HELLO: return "HELLO";
        case EpochMsgKind::RREQ: return "RREQ";
        case EpochMsgKind::RREP: return "RREP";
        case EpochMsgKind::RERR: return "RERR";
        case EpochMsgKind::RERR_ACK: return "RERR_ACK";
        case EpochMsgKind::DATA: return "DATA";
        case EpochMsgKind::REJOIN_ANNOUNCE: return "REJOIN_ANNOUNCE";
        case EpochMsgKind::CHALLENGE: return "CHALLENGE";
        case EpochMsgKind::EPOCH_PROOF: return "EPOCH_PROOF";
        case EpochMsgKind::REJOIN_ACK: return "REJOIN_ACK";
        case EpochMsgKind::REJOIN_CONFIRM: return "REJOIN_CONFIRM";
        case EpochMsgKind::REJOIN_READY: return "REJOIN_READY";
        case EpochMsgKind::EPOCH_NACK: return "EPOCH_NACK";
    }
    return "UNKNOWN";
}

bool ReplayWindowState::would_accept(std::uint64_t seq) const noexcept {
    if (seq == 0) {
        return false;
    }
    if (highest_seq == 0 || seq > highest_seq) {
        return true;
    }
    const std::uint64_t diff = highest_seq - seq;
    if (diff >= kReplayWindow) {
        return false;
    }
    const std::uint64_t mask = std::uint64_t{1} << diff;
    return (bitmap & mask) == 0;
}

bool ReplayWindowState::accept(std::uint64_t seq) noexcept {
    if (!would_accept(seq)) {
        return false;
    }
    if (highest_seq == 0) {
        highest_seq = seq;
        bitmap = 1ULL;
        return true;
    }
    if (seq > highest_seq) {
        const std::uint64_t diff = seq - highest_seq;
        if (diff >= kReplayWindow) {
            bitmap = 1ULL;
        } else {
            bitmap = (bitmap << diff) | 1ULL;
        }
        highest_seq = seq;
        return true;
    }
    const std::uint64_t diff = highest_seq - seq;
    bitmap |= (std::uint64_t{1} << diff);
    return true;
}

void ReplayWindowState::reset() noexcept {
    highest_seq = 0;
    bitmap = 0;
}

bool EpochManager::init(const StorageConfig& config, std::string& error) {
    peers_.clear();
    if (!storage_.init(config, error)) {
        return false;
    }
    for (const auto& [peer_id, rec] : storage_.peer_epochs()) {
        PeerEpochEntry entry;
        entry.accepted_epoch = rec.epoch;
        entry.last_tx_id = rec.tx_id;
        entry.rx_replay.reset();
        entry.next_tx_link_seq = 1;
        peers_.emplace(peer_id, std::move(entry));
    }
    return true;
}

bool EpochManager::advance_own_dest_seq(std::uint64_t step, std::string& error) {
    return storage_.advance_own_dest_seq(step, error);
}

bool EpochManager::ensure_own_dest_seq_at_least(std::uint64_t min_seq, std::string& error) {
    return storage_.ensure_own_dest_seq_at_least(min_seq, error);
}

std::optional<std::uint64_t> EpochManager::accepted_epoch(const std::string& peer_id) const {
    const auto it = peers_.find(peer_id);
    if (it == peers_.end()) {
        return std::nullopt;
    }
    return it->second.accepted_epoch;
}

std::optional<PeerEpochEntry> EpochManager::peer_state(const std::string& peer_id) const {
    const auto it = peers_.find(peer_id);
    if (it == peers_.end()) {
        return std::nullopt;
    }
    return it->second;
}

bool EpochManager::validate_rejoin_proposal(const std::string& peer_id,
                                            std::uint64_t proposed_epoch,
                                            std::string& out_reason) const {
    if (peer_id.empty()) {
        out_reason = "EPOCH_MISMATCH";
        return false;
    }
    if (proposed_epoch < kBootEpochStart) {
        out_reason = "STALE_EPOCH";
        return false;
    }
    const auto it = peers_.find(peer_id);
    if (it != peers_.end() && it->second.accepted_epoch.has_value()) {
        if (proposed_epoch <= *it->second.accepted_epoch) {
            out_reason = "STALE_EPOCH";
            return false;
        }
    }
    out_reason.clear();
    return true;
}

std::optional<PeerEpochRecord> EpochManager::find_committed_transaction(
    const std::string& peer_id,
    const std::string& tx_id) const {
    return storage_.find_committed_transaction(peer_id, tx_id);
}

CommitResult EpochManager::commit_peer_epoch_detailed(const std::string& peer_id,
                                                      std::uint64_t new_epoch,
                                                      const std::string& tx_id) {
    const CommitResult res = storage_.commit_peer_epoch_detailed(peer_id, new_epoch, tx_id);
    if (res.status == CommitStatus::kIdempotentReplay) {
        // Idempotent repeat of an already committed transaction must NOT reset the live window.
        PeerEpochEntry& entry = peers_[peer_id];
        if (!entry.accepted_epoch.has_value()) {
            entry.accepted_epoch = res.accepted_epoch;
            entry.last_tx_id = res.tx_id;
        }
        return res;
    }
    if (res.status != CommitStatus::kCommitted) {
        return res;
    }

    // Contract section 8: adopting a new peer epoch resets link_sequence and
    // the 64-packet replay window in that direction.
    PeerEpochEntry& entry = peers_[peer_id];
    entry.accepted_epoch = new_epoch;
    entry.last_tx_id = tx_id;
    entry.rx_replay.reset();
    entry.next_tx_link_seq = 1;
    return res;
}

bool EpochManager::commit_peer_epoch(const std::string& peer_id,
                                     std::uint64_t new_epoch,
                                     const std::string& tx_id,
                                     std::string& error) {
    const CommitResult res = commit_peer_epoch_detailed(peer_id, new_epoch, tx_id);
    if (res.ok()) {
        error.clear();
        return true;
    }
    error = res.reason;
    return false;
}

std::uint64_t EpochManager::allocate_link_sequence(const std::string& peer_id) {
    PeerEpochEntry& entry = peers_[peer_id];
    const std::uint64_t seq = entry.next_tx_link_seq;
    ++entry.next_tx_link_seq;
    return seq;
}

EpochCheckResult EpochManager::validate_incoming(const EpochCheckRequest& req) {
    EpochCheckResult res;
    res.current_epoch = current_epoch();

    if (!initialized() || req.peer_id.empty()) {
        res.ok = false;
        res.status = FenceStatus::kEpochMismatch;
        res.reason = "EPOCH_MISMATCH";
        res.nack_reason = "STALE_EPOCH";
        return res;
    }

    auto peer_it = peers_.find(req.peer_id);
    const std::optional<std::uint64_t> enrolled =
        (peer_it != peers_.end()) ? peer_it->second.accepted_epoch : std::nullopt;
    res.expected_peer_epoch = enrolled.value_or(0);

    // 1. Receiver epoch fencing when expected_receiver_epoch is explicitly present.
    if (req.expected_receiver_epoch > 0 && req.expected_receiver_epoch != res.current_epoch) {
        res.ok = false;
        res.status = FenceStatus::kEpochMismatch;
        res.reason = "EPOCH_MISMATCH";
        res.nack_reason = "STALE_EPOCH";
        return res;
    }

    switch (req.msg_type) {
        case EpochMsgKind::DATA: {
            // DATA requires an enrolled peer and exact matching sender_epoch.
            if (!enrolled.has_value() || req.sender_epoch == 0 || req.sender_epoch != *enrolled) {
                res.ok = false;
                res.status = FenceStatus::kEpochMismatch;
                res.reason = "EPOCH_MISMATCH";
                res.nack_reason = "STALE_EPOCH";
                return res;
            }
            // Enforce 64-packet sliding window anti-replay ONLY after epoch matches.
            // Per docs/DECISIONS.md (2026-12-15), MSG_DROP uses reason="EPOCH_MISMATCH"
            // with extra={"link_sequence":...,"window_max":...,"window":64}.
            const std::uint64_t window_max_before = peer_it->second.rx_replay.highest_seq;
            res.window_max_before = window_max_before;
            if (!peer_it->second.rx_replay.accept(req.link_sequence)) {
                res.ok = false;
                res.status = FenceStatus::kReplay;
                res.reason = "EPOCH_MISMATCH";
                res.nack_reason = "REPLAY";
                res.extra_json =
                    "{\"link_sequence\":" + std::to_string(req.link_sequence) +
                    ",\"window_max\":" + std::to_string(window_max_before) +
                    ",\"window\":" + std::to_string(kReplayWindow) + "}";
                return res;
            }
            res.ok = true;
            res.status = FenceStatus::kOk;
            return res;
        }

        case EpochMsgKind::HELLO: {
            if (req.sender_epoch < kBootEpochStart) {
                res.ok = false;
                res.status = FenceStatus::kEpochMismatch;
                res.reason = "EPOCH_MISMATCH";
                res.nack_reason = "STALE_EPOCH";
                return res;
            }
            // Drop stale HELLOs from an older generation; allow equal (keepalive) or
            // higher (peer reboot signal for Neighbor/Recovery) to pass through.
            if (enrolled.has_value() && req.sender_epoch < *enrolled) {
                res.ok = false;
                res.status = FenceStatus::kEpochMismatch;
                res.reason = "EPOCH_MISMATCH";
                res.nack_reason = "STALE_EPOCH";
                return res;
            }
            res.ok = true;
            res.status = FenceStatus::kOk;
            return res;
        }

        case EpochMsgKind::REJOIN_ANNOUNCE:
        case EpochMsgKind::CHALLENGE:
        case EpochMsgKind::EPOCH_PROOF:
        case EpochMsgKind::REJOIN_ACK:
        case EpochMsgKind::REJOIN_CONFIRM:
        case EpochMsgKind::REJOIN_READY:
        case EpochMsgKind::EPOCH_NACK: {
            // Recovery control messages pass to Neighbor/Recovery so forged or
            // stale claims produce EPOCH_NACK (Contract section 9 & scenario s5).
            res.ok = true;
            res.status = FenceStatus::kOk;
            return res;
        }

        case EpochMsgKind::RREQ:
        case EpochMsgKind::RREP:
        case EpochMsgKind::RERR:
        case EpochMsgKind::RERR_ACK: {
            // MVP wire format omits boot_epoch on RREQ/RREP/RERR/RERR_ACK; when
            // present (> 0) and peer is enrolled, enforce exact epoch match.
            if (req.sender_epoch > 0 && enrolled.has_value() && req.sender_epoch != *enrolled) {
                res.ok = false;
                res.status = FenceStatus::kEpochMismatch;
                res.reason = "EPOCH_MISMATCH";
                res.nack_reason = "STALE_EPOCH";
                return res;
            }
            res.ok = true;
            res.status = FenceStatus::kOk;
            return res;
        }
    }

    res.ok = false;
    res.status = FenceStatus::kEpochMismatch;
    res.reason = "EPOCH_MISMATCH";
    res.nack_reason = "STALE_EPOCH";
    return res;
}

bool EpochManager::check_and_log_incoming(const EpochCheckRequest& req, std::string& out_reason) {
    const EpochCheckResult res = validate_incoming(req);
    if (res.ok) {
        out_reason.clear();
        return true;
    }

    out_reason = res.reason;
    const std::uint64_t logged_expected_rx =
        (req.expected_receiver_epoch > 0) ? req.expected_receiver_epoch : res.current_epoch;

    recap::log("MSG_DROP",
               req.peer_id.empty() ? std::string("-") : req.peer_id,
               to_string(req.msg_type),
               req.packet_id.empty() ? std::string("-") : req.packet_id,
               static_cast<std::int64_t>(req.tx),
               static_cast<std::int64_t>(req.sender_epoch),
               static_cast<std::int64_t>(logged_expected_rx),
               static_cast<std::int64_t>(res.current_epoch),
               static_cast<std::int64_t>(req.link_sequence),
               false,
               res.reason,
               res.extra_json);
    return false;
}

void EpochManager::log_boot_event() const {
    const std::int64_t ep = static_cast<std::int64_t>(current_epoch());
    recap::log("BOOT",
               "-",
               "-",
               "-",
               0,
               ep,
               0,
               ep,
               0,
               true,
               "",
               "{}");
}

}  // namespace recap
