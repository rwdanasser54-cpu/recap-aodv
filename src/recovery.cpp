#include "recap/recovery.hpp"
#include "recap/logger.hpp"

#include <utility>

namespace recap {

namespace {

std::int64_t to_signed_epoch(std::uint64_t ep) {
    return static_cast<std::int64_t>(ep);
}

std::int64_t to_signed_tx(std::uint64_t tx) {
    return static_cast<std::int64_t>(tx);
}

} // namespace

RecoveryManager::RecoveryManager(std::string self_id)
    : self_id_(std::move(self_id)) {}

void RecoveryManager::set_commit_callback(CommitEpochCallback cb) {
    commit_cb_ = std::move(cb);
}

void RecoveryManager::set_send_callbacks(SendAnnounceCb announce_cb,
                                       SendChallengeCb challenge_cb,
                                       SendProofCb proof_cb,
                                       SendAckCb ack_cb,
                                       SendConfirmCb confirm_cb,
                                       SendReadyCb ready_cb,
                                       SendNackCb nack_cb) {
    send_announce_cb_ = std::move(announce_cb);
    send_challenge_cb_ = std::move(challenge_cb);
    send_proof_cb_ = std::move(proof_cb);
    send_ack_cb_ = std::move(ack_cb);
    send_confirm_cb_ = std::move(confirm_cb);
    send_ready_cb_ = std::move(ready_cb);
    send_nack_cb_ = std::move(nack_cb);
}

void RecoveryManager::set_readiness_callbacks(SetRxReadyCb rx_cb,
                                          SetTxReadyCb tx_cb,
                                          SetPeerEpochAndReadyCb epoch_ready_cb) {
    set_rx_ready_cb_ = std::move(rx_cb);
    set_tx_ready_cb_ = std::move(tx_cb);
    set_peer_epoch_ready_cb_ = std::move(epoch_ready_cb);
}

bool RecoveryManager::start_reconciliation(const std::string& peer_id,
                                           std::uint64_t self_boot_epoch,
                                           std::uint64_t now_ms) {
    ReconcileSession& session = sessions_[peer_id];
    session.peer_id = peer_id;
    session.transaction_id = self_id_ + "-" + peer_id + "-txn-" + std::to_string(next_txn_seq_++);
    session.role = ReconcileRole::RETURNING_NODE;
    session.phase = ReconcilePhase::SENT_ANNOUNCE;
    session.peer_boot_epoch = 0;
    session.challenge_nonce.clear();
    session.retries = 0;
    session.last_sent_ms = now_ms;
    session.committed = false;

    if (set_rx_ready_cb_) {
        set_rx_ready_cb_(peer_id, false);
    }
    if (set_tx_ready_cb_) {
        set_tx_ready_cb_(peer_id, false);
    }

    RejoinAnnounceMsg msg;
    msg.src = self_id_;
    msg.dst = peer_id;
    msg.tx = next_tx_++;
    msg.boot_epoch = self_boot_epoch;
    msg.ts_ms = now_ms;
    msg.transaction_id = session.transaction_id;

    const std::int64_t ep = to_signed_epoch(self_boot_epoch);
    recap::log("MSG_SEND", peer_id, "REJOIN_ANNOUNCE", "-",
               to_signed_tx(msg.tx), ep, 0, ep, 0, true, "", "{}");

    if (send_announce_cb_) {
        send_announce_cb_(msg);
    }
    return true;
}

bool RecoveryManager::handle_rejoin_announce(const RejoinAnnounceMsg& msg,
                                           std::uint64_t self_boot_epoch,
                                           std::optional<std::uint64_t> current_accepted_epoch,
                                           const std::string& fresh_nonce,
                                           std::uint64_t now_ms) {
    const std::int64_t self_ep = to_signed_epoch(self_boot_epoch);
    const std::int64_t sender_ep = to_signed_epoch(msg.boot_epoch);

    recap::log("MSG_RECV", msg.src, "REJOIN_ANNOUNCE", "-",
               to_signed_tx(msg.tx), sender_ep, self_ep, self_ep, 0, true, "", "{}");

    // First enrollment accepts any boot_epoch >= 1 after full signed proof;
    // subsequent joins must carry a strictly newer boot_epoch than accepted_epoch.
    if (msg.boot_epoch == 0 ||
        (current_accepted_epoch.has_value() && msg.boot_epoch <= *current_accepted_epoch)) {
        recap::log("MSG_DROP", msg.src, "REJOIN_ANNOUNCE", "-",
                   to_signed_tx(msg.tx), sender_ep, self_ep, self_ep, 0,
                   false, "EPOCH_MISMATCH", "{}");
        send_epoch_nack(msg.src, "-", EpochNackReason::STALE_EPOCH, self_boot_epoch, now_ms);
        return false;
    }

    ReconcileSession& session = sessions_[msg.src];
    session.peer_id = msg.src;
    session.transaction_id = msg.transaction_id;
    session.role = ReconcileRole::PEER_VERIFIER;
    session.phase = ReconcilePhase::SENT_CHALLENGE;
    session.peer_boot_epoch = msg.boot_epoch;
    session.challenge_nonce = fresh_nonce;
    session.retries = 0;
    session.last_sent_ms = now_ms;
    session.committed = false;

    ChallengeMsg challenge;
    challenge.src = self_id_;
    challenge.dst = msg.src;
    challenge.tx = next_tx_++;
    challenge.transaction_id = msg.transaction_id;
    challenge.challenge_nonce = fresh_nonce;
    challenge.neighbor_epoch = self_boot_epoch;

    recap::log("MSG_SEND", msg.src, "CHALLENGE", "-",
               to_signed_tx(challenge.tx), self_ep, sender_ep, self_ep, 0, true, "", "{}");

    if (send_challenge_cb_) {
        send_challenge_cb_(challenge);
    }
    return true;
}

bool RecoveryManager::handle_challenge(const ChallengeMsg& msg,
                                     std::uint64_t self_boot_epoch,
                                     const std::string& computed_proof,
                                     std::uint64_t now_ms) {
    const std::int64_t self_ep = to_signed_epoch(self_boot_epoch);
    const std::int64_t sender_ep = to_signed_epoch(msg.neighbor_epoch);

    recap::log("MSG_RECV", msg.src, "CHALLENGE", "-",
               to_signed_tx(msg.tx), sender_ep, self_ep, self_ep, 0, true, "", "{}");

    auto it = sessions_.find(msg.src);
    if (it == sessions_.end() || it->second.transaction_id != msg.transaction_id) {
        recap::log("MSG_DROP", msg.src, "CHALLENGE", "-",
                   to_signed_tx(msg.tx), sender_ep, self_ep, self_ep, 0,
                   false, "INVALID_SESSION", "{}");
        return false;
    }

    ReconcileSession& session = it->second;
    session.challenge_nonce = msg.challenge_nonce;
    session.peer_boot_epoch = msg.neighbor_epoch;
    session.phase = ReconcilePhase::SENT_PROOF;
    session.retries = 0;
    session.last_sent_ms = now_ms;

    EpochProofMsg proof_msg;
    proof_msg.src = self_id_;
    proof_msg.dst = msg.src;
    proof_msg.tx = next_tx_++;
    proof_msg.transaction_id = session.transaction_id;
    proof_msg.challenge_nonce = msg.challenge_nonce;
    proof_msg.boot_epoch = self_boot_epoch;
    proof_msg.proof = computed_proof;

    recap::log("MSG_SEND", msg.src, "EPOCH_PROOF", "-",
               to_signed_tx(proof_msg.tx), self_ep, sender_ep, self_ep, 0, true, "", "{}");

    if (send_proof_cb_) {
        send_proof_cb_(proof_msg);
    }
    return true;
}

bool RecoveryManager::handle_epoch_proof(const EpochProofMsg& msg,
                                       std::uint64_t self_boot_epoch,
                                       std::optional<std::uint64_t> current_accepted_epoch,
                                       bool proof_valid,
                                       std::uint64_t now_ms) {
    const std::int64_t self_ep = to_signed_epoch(self_boot_epoch);
    const std::int64_t sender_ep = to_signed_epoch(msg.boot_epoch);

    recap::log("MSG_RECV", msg.src, "EPOCH_PROOF", "-",
               to_signed_tx(msg.tx), sender_ep, self_ep, self_ep, 0, true, "", "{}");

    auto it = sessions_.find(msg.src);
    if (it == sessions_.end() ||
        it->second.transaction_id != msg.transaction_id ||
        msg.challenge_nonce != it->second.challenge_nonce) {
        recap::log("MSG_DROP", msg.src, "EPOCH_PROOF", "-",
                   to_signed_tx(msg.tx), sender_ep, self_ep, self_ep, 0,
                   false, "NONCE_OR_TX_MISMATCH", "{}");
        return false;
    }

    if (!proof_valid) {
        recap::log("MSG_DROP", msg.src, "EPOCH_PROOF", "-",
                   to_signed_tx(msg.tx), sender_ep, self_ep, self_ep, 0,
                   false, "HMAC_FAIL", "{}");
        send_epoch_nack(msg.src, "-", EpochNackReason::STALE_EPOCH, self_boot_epoch, now_ms);
        return false;
    }

    if (msg.boot_epoch == 0 ||
        (current_accepted_epoch.has_value() && msg.boot_epoch <= *current_accepted_epoch)) {
        recap::log("MSG_DROP", msg.src, "EPOCH_PROOF", "-",
                   to_signed_tx(msg.tx), sender_ep, self_ep, self_ep, 0,
                   false, "EPOCH_MISMATCH", "{}");
        send_epoch_nack(msg.src, "-", EpochNackReason::STALE_EPOCH, self_boot_epoch, now_ms);
        return false;
    }

    ReconcileSession& session = it->second;
    session.peer_boot_epoch = msg.boot_epoch;
    session.phase = ReconcilePhase::SENT_ACK;
    session.retries = 0;
    session.last_sent_ms = now_ms;

    // Commit GBRC / epoch update before sending REJOIN_ACK.
    bool committed = true;
    if (commit_cb_) {
        committed = commit_cb_(msg.src, msg.boot_epoch, msg.transaction_id);
    }

    if (!committed) {
        session.phase = ReconcilePhase::FAILED;
        recap::log("MSG_DROP", msg.src, "EPOCH_PROOF", "-",
                   to_signed_tx(msg.tx), sender_ep, self_ep, self_ep, 0,
                   false, "GBRC_COMMIT_FAIL", "{}");
        return false;
    }

    session.committed = true;
    committed_txn_by_peer_[msg.src] = msg.transaction_id;

    if (set_peer_epoch_ready_cb_) {
        set_peer_epoch_ready_cb_(msg.src, msg.boot_epoch);
    }

    RejoinAckMsg ack;
    ack.src = self_id_;
    ack.dst = msg.src;
    ack.tx = next_tx_++;
    ack.transaction_id = msg.transaction_id;
    ack.boot_epoch = self_boot_epoch;
    ack.accepted_epoch = msg.boot_epoch;
    ack.commit_ok = true;

    recap::log("MSG_SEND", msg.src, "REJOIN_ACK", "-",
               to_signed_tx(ack.tx), self_ep, sender_ep, self_ep, 0, true, "", "{}");

    if (send_ack_cb_) {
        send_ack_cb_(ack);
    }
    return true;
}

bool RecoveryManager::handle_rejoin_ack(const RejoinAckMsg& msg,
                                      std::uint64_t self_boot_epoch,
                                      std::uint64_t now_ms) {
    const std::int64_t self_ep = to_signed_epoch(self_boot_epoch);
    const std::int64_t sender_ep = to_signed_epoch(msg.boot_epoch);

    recap::log("MSG_RECV", msg.src, "REJOIN_ACK", "-",
               to_signed_tx(msg.tx), sender_ep, self_ep, self_ep, 0, true, "", "{}");

    auto it = sessions_.find(msg.src);
    if (it == sessions_.end() ||
        it->second.transaction_id != msg.transaction_id ||
        !msg.commit_ok) {
        recap::log("MSG_DROP", msg.src, "REJOIN_ACK", "-",
                   to_signed_tx(msg.tx), sender_ep, self_ep, self_ep, 0,
                   false, "INVALID_ACK", "{}");
        return false;
    }

    ReconcileSession& session = it->second;
    session.peer_boot_epoch = msg.boot_epoch;
    session.phase = ReconcilePhase::SENT_CONFIRM;
    session.retries = 0;
    session.last_sent_ms = now_ms;

    // Enable receive readiness on the returning node after ACK as specified.
    if (set_rx_ready_cb_) {
        set_rx_ready_cb_(msg.src, true);
    }

    RejoinConfirmMsg confirm;
    confirm.src = self_id_;
    confirm.dst = msg.src;
    confirm.tx = next_tx_++;
    confirm.transaction_id = msg.transaction_id;
    confirm.boot_epoch = self_boot_epoch;

    recap::log("MSG_SEND", msg.src, "REJOIN_CONFIRM", "-",
               to_signed_tx(confirm.tx), self_ep, sender_ep, self_ep, 0, true, "", "{}");

    if (send_confirm_cb_) {
        send_confirm_cb_(confirm);
    }
    return true;
}

bool RecoveryManager::handle_rejoin_confirm(const RejoinConfirmMsg& msg,
                                          std::uint64_t self_boot_epoch,
                                          std::uint64_t now_ms) {
    const std::int64_t self_ep = to_signed_epoch(self_boot_epoch);
    const std::int64_t sender_ep = to_signed_epoch(msg.boot_epoch);

    recap::log("MSG_RECV", msg.src, "REJOIN_CONFIRM", "-",
               to_signed_tx(msg.tx), sender_ep, self_ep, self_ep, 0, true, "", "{}");

    // Idempotent handling if a duplicate REJOIN_CONFIRM arrives for an already
    // committed transaction_id: do not re-run commit side effects, just send READY.
    auto committed_it = committed_txn_by_peer_.find(msg.src);
    const bool already_committed =
        (committed_it != committed_txn_by_peer_.end() &&
         committed_it->second == msg.transaction_id);

    ReconcileSession& session = sessions_[msg.src];
    session.peer_id = msg.src;
    session.transaction_id = msg.transaction_id;
    session.peer_boot_epoch = msg.boot_epoch;
    session.phase = ReconcilePhase::COMPLETED;
    session.committed = already_committed || session.committed;
    session.last_sent_ms = now_ms;

    if (set_rx_ready_cb_) {
        set_rx_ready_cb_(msg.src, true);
    }
    if (set_tx_ready_cb_) {
        set_tx_ready_cb_(msg.src, true);
    }

    RejoinReadyMsg ready;
    ready.src = self_id_;
    ready.dst = msg.src;
    ready.tx = next_tx_++;
    ready.transaction_id = msg.transaction_id;
    ready.boot_epoch = self_boot_epoch;

    recap::log("MSG_SEND", msg.src, "REJOIN_READY", "-",
               to_signed_tx(ready.tx), self_ep, sender_ep, self_ep, 0, true, "", "{}");

    if (send_ready_cb_) {
        send_ready_cb_(ready);
    }
    return true;
}

bool RecoveryManager::handle_rejoin_ready(const RejoinReadyMsg& msg,
                                        std::uint64_t self_boot_epoch,
                                        std::uint64_t now_ms) {
    const std::int64_t self_ep = to_signed_epoch(self_boot_epoch);
    const std::int64_t sender_ep = to_signed_epoch(msg.boot_epoch);

    recap::log("MSG_RECV", msg.src, "REJOIN_READY", "-",
               to_signed_tx(msg.tx), sender_ep, self_ep, self_ep, 0, true, "", "{}");

    auto it = sessions_.find(msg.src);
    if (it == sessions_.end() || it->second.transaction_id != msg.transaction_id) {
        recap::log("MSG_DROP", msg.src, "REJOIN_READY", "-",
                   to_signed_tx(msg.tx), sender_ep, self_ep, self_ep, 0,
                   false, "INVALID_READY", "{}");
        return false;
    }

    ReconcileSession& session = it->second;
    session.peer_boot_epoch = msg.boot_epoch;
    session.phase = ReconcilePhase::COMPLETED;
    session.last_sent_ms = now_ms;

    // Enable normal transmit/receive after REJOIN_READY.
    if (set_rx_ready_cb_) {
        set_rx_ready_cb_(msg.src, true);
    }
    if (set_tx_ready_cb_) {
        set_tx_ready_cb_(msg.src, true);
    }

    return true;
}

void RecoveryManager::send_epoch_nack(const std::string& peer_id,
                                      const std::string& packet_id,
                                      EpochNackReason reason,
                                      std::uint64_t self_current_epoch,
                                      std::uint64_t now_ms) {
    (void)now_ms;
    EpochNackMsg nack;
    nack.src = self_id_;
    nack.dst = peer_id;
    nack.tx = next_tx_++;
    nack.reason = reason;
    nack.current_epoch = self_current_epoch;
    nack.packet_id = packet_id.empty() ? "-" : packet_id;

    const std::int64_t self_ep = to_signed_epoch(self_current_epoch);
    recap::log("MSG_SEND", peer_id, "EPOCH_NACK", nack.packet_id,
               to_signed_tx(nack.tx), self_ep, 0, self_ep, 0,
               true, to_string(reason), "{}");

    if (send_nack_cb_) {
        send_nack_cb_(nack);
    }
}

bool RecoveryManager::handle_epoch_nack(const EpochNackMsg& msg,
                                        std::uint64_t self_boot_epoch,
                                        bool expected_packet_matched,
                                        std::uint64_t now_ms) {
    const std::int64_t self_ep = to_signed_epoch(self_boot_epoch);
    const std::int64_t sender_ep = to_signed_epoch(msg.current_epoch);

    recap::log("MSG_RECV", msg.src, "EPOCH_NACK",
               msg.packet_id.empty() ? "-" : msg.packet_id,
               to_signed_tx(msg.tx), sender_ep, self_ep, self_ep, 0,
               true, to_string(msg.reason), "{}");

    if (!expected_packet_matched) {
        recap::log("MSG_DROP", msg.src, "EPOCH_NACK",
                   msg.packet_id.empty() ? "-" : msg.packet_id,
                   to_signed_tx(msg.tx), sender_ep, self_ep, self_ep, 0,
                   false, "UNMATCHED_PACKET_ID", "{}");
        return false;
    }

    // Never accept an epoch blindly on NACK alone; trigger full reconciliation.
    return start_reconciliation(msg.src, self_boot_epoch, now_ms);
}

void RecoveryManager::tick(std::uint64_t self_boot_epoch, std::uint64_t now_ms) {
    const std::int64_t self_ep = to_signed_epoch(self_boot_epoch);

    for (auto& kv : sessions_) {
        ReconcileSession& s = kv.second;
        if (s.phase == ReconcilePhase::IDLE ||
            s.phase == ReconcilePhase::COMPLETED ||
            s.phase == ReconcilePhase::FAILED) {
            continue;
        }

        if (now_ms < s.last_sent_ms ||
            (now_ms - s.last_sent_ms) < kDefaultReconcileStepTimeoutMs) {
            continue;
        }

        if (s.retries >= kDefaultMaxReconcileRetries) {
            s.phase = ReconcilePhase::FAILED;
            recap::log("RETRY_PENDING", s.peer_id, "REJOIN_ANNOUNCE", "-",
                       0, self_ep, to_signed_epoch(s.peer_boot_epoch), self_ep, 0,
                       false, "RECONCILE_TIMEOUT", "{}");
            continue;
        }

        s.retries += 1;
        s.last_sent_ms = now_ms;

        if (s.phase == ReconcilePhase::SENT_ANNOUNCE) {
            RejoinAnnounceMsg msg;
            msg.src = self_id_;
            msg.dst = s.peer_id;
            msg.tx = next_tx_++;
            msg.boot_epoch = self_boot_epoch;
            msg.ts_ms = now_ms;
            msg.transaction_id = s.transaction_id;

            recap::log("MSG_SEND", s.peer_id, "REJOIN_ANNOUNCE", "-",
                       to_signed_tx(msg.tx), self_ep, 0, self_ep, 0, true, "", "{}");
            if (send_announce_cb_) {
                send_announce_cb_(msg);
            }
        } else if (s.phase == ReconcilePhase::SENT_CHALLENGE) {
            ChallengeMsg msg;
            msg.src = self_id_;
            msg.dst = s.peer_id;
            msg.tx = next_tx_++;
            msg.transaction_id = s.transaction_id;
            msg.challenge_nonce = s.challenge_nonce;
            msg.neighbor_epoch = self_boot_epoch;

            recap::log("MSG_SEND", s.peer_id, "CHALLENGE", "-",
                       to_signed_tx(msg.tx), self_ep, to_signed_epoch(s.peer_boot_epoch),
                       self_ep, 0, true, "", "{}");
            if (send_challenge_cb_) {
                send_challenge_cb_(msg);
            }
        } else if (s.phase == ReconcilePhase::SENT_CONFIRM) {
            RejoinConfirmMsg msg;
            msg.src = self_id_;
            msg.dst = s.peer_id;
            msg.tx = next_tx_++;
            msg.transaction_id = s.transaction_id;
            msg.boot_epoch = self_boot_epoch;

            recap::log("MSG_SEND", s.peer_id, "REJOIN_CONFIRM", "-",
                       to_signed_tx(msg.tx), self_ep, to_signed_epoch(s.peer_boot_epoch),
                       self_ep, 0, true, "", "{}");
            if (send_confirm_cb_) {
                send_confirm_cb_(msg);
            }
        }
    }
}

std::optional<ReconcileSession> RecoveryManager::get_session(const std::string& peer_id) const {
    auto it = sessions_.find(peer_id);
    if (it == sessions_.end()) {
        return std::nullopt;
    }
    return it->second;
}

const char* to_string(ReconcilePhase phase) {
    switch (phase) {
        case ReconcilePhase::IDLE:
            return "IDLE";
        case ReconcilePhase::SENT_ANNOUNCE:
            return "SENT_ANNOUNCE";
        case ReconcilePhase::SENT_CHALLENGE:
            return "SENT_CHALLENGE";
        case ReconcilePhase::SENT_PROOF:
            return "SENT_PROOF";
        case ReconcilePhase::SENT_ACK:
            return "SENT_ACK";
        case ReconcilePhase::SENT_CONFIRM:
            return "SENT_CONFIRM";
        case ReconcilePhase::COMPLETED:
            return "COMPLETED";
        case ReconcilePhase::FAILED:
            return "FAILED";
    }
    return "UNKNOWN";
}

const char* to_string(EpochNackReason reason) {
    switch (reason) {
        case EpochNackReason::STALE_EPOCH:
            return "STALE_EPOCH";
        case EpochNackReason::REPLAY:
            return "REPLAY";
    }
    return "STALE_EPOCH";
}

} // namespace recap