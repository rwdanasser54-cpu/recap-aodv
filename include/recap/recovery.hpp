#ifndef RECAP_RECOVERY_HPP
#define RECAP_RECOVERY_HPP

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <unordered_map>

namespace recap {

inline constexpr std::uint64_t kDefaultReconcileStepTimeoutMs = 1000;
inline constexpr std::uint32_t kDefaultMaxReconcileRetries = 5;

enum class ReconcileRole {
    NONE,
    RETURNING_NODE,
    PEER_VERIFIER
};

enum class ReconcilePhase {
    IDLE,
    SENT_ANNOUNCE,
    SENT_CHALLENGE,
    SENT_PROOF,
    SENT_ACK,
    SENT_CONFIRM,
    COMPLETED,
    FAILED
};

enum class EpochNackReason {
    STALE_EPOCH,
    REPLAY
};

struct RejoinAnnounceMsg {
    std::string src;
    std::string dst;
    std::uint64_t tx{0};
    std::uint64_t boot_epoch{0};
    std::uint64_t ts_ms{0};
    std::string transaction_id;
};

struct ChallengeMsg {
    std::string src;
    std::string dst;
    std::uint64_t tx{0};
    std::string transaction_id;
    std::string challenge_nonce;
    std::uint64_t neighbor_epoch{0};
};

struct EpochProofMsg {
    std::string src;
    std::string dst;
    std::uint64_t tx{0};
    std::string transaction_id;
    std::string challenge_nonce;
    std::uint64_t boot_epoch{0};
    std::string proof;
};

struct RejoinAckMsg {
    std::string src;
    std::string dst;
    std::uint64_t tx{0};
    std::string transaction_id;
    std::uint64_t boot_epoch{0};
    std::uint64_t accepted_epoch{0};
    bool commit_ok{false};
};

struct RejoinConfirmMsg {
    std::string src;
    std::string dst;
    std::uint64_t tx{0};
    std::string transaction_id;
    std::uint64_t boot_epoch{0};
};

struct RejoinReadyMsg {
    std::string src;
    std::string dst;
    std::uint64_t tx{0};
    std::string transaction_id;
    std::uint64_t boot_epoch{0};
};

struct EpochNackMsg {
    std::string src;
    std::string dst;
    std::uint64_t tx{0};
    EpochNackReason reason{EpochNackReason::STALE_EPOCH};
    std::uint64_t current_epoch{0};
    std::string packet_id;
};

struct ReconcileSession {
    std::string peer_id;
    std::string transaction_id;
    ReconcileRole role{ReconcileRole::NONE};
    ReconcilePhase phase{ReconcilePhase::IDLE};
    std::uint64_t peer_boot_epoch{0};
    std::string challenge_nonce;
    std::uint32_t retries{0};
    std::uint64_t last_sent_ms{0};
    bool committed{false};
};

class RecoveryManager {
public:
    // Commit hook for GBRC/persistence: returns true if epoch & invalidation committed.
    using CommitEpochCallback = std::function<bool(const std::string& peer_id,
                                                   std::uint64_t proposed_epoch,
                                                   const std::string& transaction_id)>;

    using SendAnnounceCb = std::function<void(const RejoinAnnounceMsg&)>;
    using SendChallengeCb = std::function<void(const ChallengeMsg&)>;
    using SendProofCb = std::function<void(const EpochProofMsg&)>;
    using SendAckCb = std::function<void(const RejoinAckMsg&)>;
    using SendConfirmCb = std::function<void(const RejoinConfirmMsg&)>;
    using SendReadyCb = std::function<void(const RejoinReadyMsg&)>;
    using SendNackCb = std::function<void(const EpochNackMsg&)>;

    // Callbacks to update neighbor readiness flags & state
    using SetRxReadyCb = std::function<void(const std::string& peer_id, bool ready)>;
    using SetTxReadyCb = std::function<void(const std::string& peer_id, bool ready)>;
    using SetPeerEpochAndReadyCb = std::function<void(const std::string& peer_id,
                                                      std::uint64_t accepted_epoch)>;

    explicit RecoveryManager(std::string self_id);

    void set_commit_callback(CommitEpochCallback cb);
    void set_send_callbacks(SendAnnounceCb announce_cb,
                            SendChallengeCb challenge_cb,
                            SendProofCb proof_cb,
                            SendAckCb ack_cb,
                            SendConfirmCb confirm_cb,
                            SendReadyCb ready_cb,
                            SendNackCb nack_cb);
    void set_readiness_callbacks(SetRxReadyCb rx_cb,
                               SetTxReadyCb tx_cb,
                               SetPeerEpochAndReadyCb epoch_ready_cb);

    // Start reconciliation as the returning/restarted node toward a peer.
    bool start_reconciliation(const std::string& peer_id,
                              std::uint64_t self_boot_epoch,
                              std::uint64_t now_ms);

    // Handshake message handlers
    bool handle_rejoin_announce(const RejoinAnnounceMsg& msg,
                                std::uint64_t self_boot_epoch,
                                std::optional<std::uint64_t> current_accepted_epoch,
                                const std::string& fresh_nonce,
                                std::uint64_t now_ms);

    bool handle_challenge(const ChallengeMsg& msg,
                          std::uint64_t self_boot_epoch,
                          const std::string& computed_proof,
                          std::uint64_t now_ms);

    bool handle_epoch_proof(const EpochProofMsg& msg,
                            std::uint64_t self_boot_epoch,
                            std::optional<std::uint64_t> current_accepted_epoch,
                            bool proof_valid,
                            std::uint64_t now_ms);

    bool handle_rejoin_ack(const RejoinAckMsg& msg,
                           std::uint64_t self_boot_epoch,
                           std::uint64_t now_ms);

    bool handle_rejoin_confirm(const RejoinConfirmMsg& msg,
                               std::uint64_t self_boot_epoch,
                               std::uint64_t now_ms);

    bool handle_rejoin_ready(const RejoinReadyMsg& msg,
                             std::uint64_t self_boot_epoch,
                             std::uint64_t now_ms);

    // EPOCH_NACK handling
    void send_epoch_nack(const std::string& peer_id,
                         const std::string& packet_id,
                         EpochNackReason reason,
                         std::uint64_t self_current_epoch,
                         std::uint64_t now_ms);

    bool handle_epoch_nack(const EpochNackMsg& msg,
                           std::uint64_t self_boot_epoch,
                           bool expected_packet_matched,
                           std::uint64_t now_ms);

    // Periodic timer tick for step timeouts/retries (1000ms step, up to 5 retries).
    void tick(std::uint64_t self_boot_epoch, std::uint64_t now_ms);

    std::optional<ReconcileSession> get_session(const std::string& peer_id) const;

private:
    std::string self_id_;
    std::uint64_t next_tx_{1};
    std::uint64_t next_txn_seq_{1};
    std::unordered_map<std::string, ReconcileSession> sessions_;
    std::unordered_map<std::string, std::string> committed_txn_by_peer_;

    CommitEpochCallback commit_cb_;
    SendAnnounceCb send_announce_cb_;
    SendChallengeCb send_challenge_cb_;
    SendProofCb send_proof_cb_;
    SendAckCb send_ack_cb_;
    SendConfirmCb send_confirm_cb_;
    SendReadyCb send_ready_cb_;
    SendNackCb send_nack_cb_;
    SetRxReadyCb set_rx_ready_cb_;
    SetTxReadyCb set_tx_ready_cb_;
    SetPeerEpochAndReadyCb set_peer_epoch_ready_cb_;
};

const char* to_string(ReconcilePhase phase);
const char* to_string(EpochNackReason reason);

} // namespace recap

#endif // RECAP_RECOVERY_HPP