// tests/test_epoch_storage.cpp
// Standalone unit tests for Ziad Emad's Storage & Epoch Manager module.
// Build & run from repo root:
//   g++ -std=c++17 -Wall -Wextra -Wpedantic -Iinclude src/storage.cpp src/epoch.cpp src/logger.cpp tests/test_epoch_storage.cpp -o /tmp/test_epoch_storage && /tmp/test_epoch_storage

#include "recap/epoch.hpp"
#include "recap/logger.hpp"
#include "recap/storage.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

#define CHECK(expr)                                                           \
    do {                                                                      \
        if (!(expr)) {                                                        \
            std::cerr << __FILE__ << ':' << __LINE__                          \
                      << ": CHECK failed: " << #expr << '\n';                 \
            return 1;                                                         \
        }                                                                     \
    } while (false)

namespace {

std::string read_text(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

void write_text(const std::filesystem::path& path, const std::string& content) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
}

}  // namespace

int main() {
    using namespace recap;
    namespace fs = std::filesystem;

    const fs::path temp_root = fs::temp_directory_path() / "recap_ziad_final_test";
    std::error_code ec;
    fs::remove_all(temp_root, ec);
    fs::create_directories(temp_root, ec);

    const fs::path log_path = temp_root / "logs" / "E.log";
    auto& logger = Logger::instance();
    CHECK(logger.init("E", log_path.string()));

    StorageConfig cfg;
    cfg.node_id = "E";
    cfg.boot_epoch_file = (temp_root / "state" / "boot_epoch_E.txt").string();
    cfg.own_dest_seq_file = (temp_root / "state" / "own_dest_seq_E.txt").string();
    cfg.peer_epoch_file = (temp_root / "state" / "peer_epoch_E.json").string();

    std::string err;

    // 1. Fresh boot: boot_epoch=1, own_dest_seq=1 (Contract sec 8), peers UNENROLLED.
    {
        EpochManager em;
        CHECK(em.init(cfg, err));
        CHECK(em.initialized());
        CHECK(em.current_epoch() == 1);
        CHECK(em.own_dest_seq() == 1);
        CHECK(!em.accepted_epoch("B").has_value());
        CHECK(!fs::exists(cfg.peer_epoch_file));
        CHECK(read_text(cfg.boot_epoch_file) == "1\n");
        CHECK(read_text(cfg.own_dest_seq_file) == "1\n");
        em.log_boot_event();

        CHECK(em.advance_own_dest_seq(kDestSeqStep, err));
        CHECK(em.own_dest_seq() == 2);
        CHECK(em.ensure_own_dest_seq_at_least(10, err));
        CHECK(em.own_dest_seq() == 10);
        CHECK(em.ensure_own_dest_seq_at_least(5, err));  // Must never regress.
        CHECK(em.own_dest_seq() == 10);
    }

    // 2. Restart monotonicity: boot_epoch 1 -> 2, own_dest_seq 10 -> 11.
    {
        EpochManager em;
        CHECK(em.init(cfg, err));
        CHECK(em.current_epoch() == 2);
        CHECK(em.own_dest_seq() == 11);
        CHECK(!em.accepted_epoch("B").has_value());
    }

    // 3. Peer enrollment, CommitStatus, idempotency, Epoch Fencing, and DECISIONS.md replay logs.
    {
        EpochManager em;
        CHECK(em.init(cfg, err));
        CHECK(em.current_epoch() == 3);
        CHECK(em.own_dest_seq() == 12);

        // DATA from unenrolled peer fails with EPOCH_MISMATCH.
        EpochCheckRequest data_req;
        data_req.msg_type = EpochMsgKind::DATA;
        data_req.peer_id = "B";
        data_req.sender_epoch = 1;
        data_req.link_sequence = 1;
        data_req.packet_id = "A-1-1";
        data_req.tx = 10;
        std::string reason;
        CHECK(!em.check_and_log_incoming(data_req, reason));
        CHECK(reason == "EPOCH_MISMATCH");

        // Commit peer B epoch 1 with tx-1 -> CommitStatus::kCommitted.
        auto c1 = em.commit_peer_epoch_detailed("B", 1, "tx-1");
        CHECK(c1.ok() && c1.is_new_commit() && c1.status == CommitStatus::kCommitted);
        CHECK(em.accepted_epoch("B") == 1);
        const std::string bytes_after_commit1 = read_text(cfg.peer_epoch_file);
        CHECK(bytes_after_commit1 == "{\"B\":{\"epoch\":1,\"tx_id\":\"tx-1\"}}\n");

        // Accept valid DATA at epoch 1, seq 1..3.
        CHECK(em.check_and_log_incoming(data_req, reason));
        data_req.link_sequence = 2;
        CHECK(em.check_and_log_incoming(data_req, reason));
        data_req.link_sequence = 3;
        CHECK(em.check_and_log_incoming(data_req, reason));

        // Duplicate seq 2 -> FenceStatus::kReplay, MSG_DROP reason="EPOCH_MISMATCH"
        // (docs/DECISIONS.md 2026-12-15), nack_reason="REPLAY", extra with window_max=3 & window=64.
        data_req.link_sequence = 2;
        auto replay_res = em.validate_incoming(data_req);
        CHECK(!replay_res.ok);
        CHECK(replay_res.status == FenceStatus::kReplay);
        CHECK(replay_res.reason == "EPOCH_MISMATCH");
        CHECK(replay_res.nack_reason == "REPLAY");
        CHECK(replay_res.window_max_before == 3);
        CHECK(replay_res.extra_json == "{\"link_sequence\":2,\"window_max\":3,\"window\":64}");
        CHECK(!em.check_and_log_incoming(data_req, reason));
        CHECK(reason == "EPOCH_MISMATCH");

        // Idempotent repeat of ("B", 1, "tx-1") -> kIdempotentReplay, no disk write,
        // and MUST NOT reset the active replay window.
        auto idem = em.commit_peer_epoch_detailed("B", 1, "tx-1");
        CHECK(idem.ok() && !idem.is_new_commit() && idem.status == CommitStatus::kIdempotentReplay);
        CHECK(read_text(cfg.peer_epoch_file) == bytes_after_commit1);
        CHECK(!em.validate_incoming(data_req).ok);  // seq 2 still rejected

        // Conflicting tx_id or non-increasing epoch must fail cleanly without touching disk.
        auto conflict = em.commit_peer_epoch_detailed("B", 2, "tx-1");
        CHECK(!conflict.ok() && conflict.status == CommitStatus::kConflictingTransaction);
        auto stale_commit = em.commit_peer_epoch_detailed("B", 1, "tx-2");
        CHECK(!stale_commit.ok() && stale_commit.status == CommitStatus::kRejectedStaleEpoch);
        CHECK(stale_commit.reason == "STALE_EPOCH");
        CHECK(em.accepted_epoch("B") == 1);
        CHECK(read_text(cfg.peer_epoch_file) == bytes_after_commit1);

        // Validate rejoin proposals (scenario s5).
        CHECK(!em.validate_rejoin_proposal("B", 0, reason) && reason == "STALE_EPOCH");
        CHECK(!em.validate_rejoin_proposal("B", 1, reason) && reason == "STALE_EPOCH");
        CHECK(em.validate_rejoin_proposal("B", 2, reason));

        // Outgoing link_sequence increments and resets on new epoch commit.
        CHECK(em.allocate_link_sequence("B") == 1);
        CHECK(em.allocate_link_sequence("B") == 2);

        // Commit peer B epoch 2 -> resets replay window and outgoing link_sequence.
        CHECK(em.commit_peer_epoch("B", 2, "tx-2", err));
        CHECK(em.accepted_epoch("B") == 2);
        CHECK(em.allocate_link_sequence("B") == 1);

        // Scenario s4: replayed packet from old epoch 1 -> EPOCH_MISMATCH and does NOT pollute window.
        data_req.sender_epoch = 1;
        data_req.link_sequence = 1;
        CHECK(!em.check_and_log_incoming(data_req, reason));
        CHECK(reason == "EPOCH_MISMATCH");

        // Fresh packet at epoch 2, seq 1 is accepted cleanly.
        data_req.sender_epoch = 2;
        data_req.link_sequence = 1;
        CHECK(em.check_and_log_incoming(data_req, reason));

        // Receiver epoch fencing: wrong expected_receiver_epoch -> EPOCH_MISMATCH without polluting window.
        data_req.link_sequence = 2;
        data_req.expected_receiver_epoch = 999;
        CHECK(!em.check_and_log_incoming(data_req, reason));
        CHECK(reason == "EPOCH_MISMATCH");
        data_req.expected_receiver_epoch = em.current_epoch();
        CHECK(em.check_and_log_incoming(data_req, reason));

        // Stale HELLO dropped; equal/higher HELLO allowed through for reconciliation.
        EpochCheckRequest hello_req;
        hello_req.msg_type = EpochMsgKind::HELLO;
        hello_req.peer_id = "B";
        hello_req.sender_epoch = 1;
        CHECK(!em.check_and_log_incoming(hello_req, reason) && reason == "EPOCH_MISMATCH");
        hello_req.sender_epoch = 2;
        CHECK(em.check_and_log_incoming(hello_req, reason));
        hello_req.sender_epoch = 3;
        CHECK(em.check_and_log_incoming(hello_req, reason));

        // Recovery messages pass so Neighbor/Recovery can emit EPOCH_NACK.
        EpochCheckRequest proof_req;
        proof_req.msg_type = EpochMsgKind::EPOCH_PROOF;
        proof_req.peer_id = "B";
        proof_req.sender_epoch = 7;
        CHECK(em.check_and_log_incoming(proof_req, reason));

        // RREQ/RREP/RERR/RERR_ACK without boot_epoch (MVP) pass; with wrong boot_epoch drop.
        EpochCheckRequest rreq;
        rreq.msg_type = EpochMsgKind::RREQ;
        rreq.peer_id = "B";
        rreq.sender_epoch = 0;
        CHECK(em.check_and_log_incoming(rreq, reason));
        rreq.sender_epoch = 1;
        CHECK(!em.check_and_log_incoming(rreq, reason) && reason == "EPOCH_MISMATCH");
    }

    // 4. Persisted peer_epoch.json survives restart + idempotent transaction lookup works.
    {
        EpochManager em;
        CHECK(em.init(cfg, err));
        CHECK(em.accepted_epoch("B") == 2);
        const auto tx_rec = em.find_committed_transaction("B", "tx-2");
        CHECK(tx_rec.has_value() && tx_rec->epoch == 2 && tx_rec->tx_id == "tx-2");
        CHECK(!em.validate_rejoin_proposal("B", 2, err) && err == "STALE_EPOCH");
    }

    // 5. 64-packet sliding replay window boundary tests.
    {
        ReplayWindowState rw;
        CHECK(!rw.accept(0));
        CHECK(rw.accept(1));
        CHECK(!rw.accept(1));

        CHECK(rw.accept(65));
        CHECK(!rw.accept(1));   // diff == 64 -> outside window
        CHECK(rw.accept(2));    // diff == 63 -> inside window
        CHECK(!rw.accept(2));   // duplicate inside window
        CHECK(rw.accept(64));
        CHECK(!rw.accept(64));

        // Large forward jump >= 64 without UB.
        CHECK(rw.accept(200));
        CHECK(!rw.accept(136));
        CHECK(rw.accept(137));
        CHECK(rw.accept(199));
        CHECK(!rw.accept(199));
    }

    // 6. Canonical JSON round-trip & strict schema validation (rejects duplicates & unknown fields).
    {
        PeerEpochMap sample{
            {"B", {3, "tx-B-3"}},
            {"C", {1, "tx-C-1"}}
        };
        const std::string json = StorageManager::serialize_peer_epochs(sample);
        CHECK(json == R"({"B":{"epoch":3,"tx_id":"tx-B-3"},"C":{"epoch":1,"tx_id":"tx-C-1"}})");
        PeerEpochMap parsed;
        CHECK(StorageManager::parse_peer_epochs(json, parsed, err) == StorageError::kOk);
        CHECK(parsed == sample);

        PeerEpochMap bad;
        CHECK(StorageManager::parse_peer_epochs(R"({"B":{"epoch":0,"tx_id":"x"}})", bad, err) != StorageError::kOk);
        CHECK(StorageManager::parse_peer_epochs(R"({"B":{"epoch":2}})", bad, err) != StorageError::kOk);
        CHECK(StorageManager::parse_peer_epochs(R"({"B":{"epoch":2,"tx_id":"x","extra":1}})", bad, err) != StorageError::kOk);
        CHECK(StorageManager::parse_peer_epochs(R"({"B":{"epoch":2,"tx_id":"x"},"B":{"epoch":3,"tx_id":"y"}})", bad, err) != StorageError::kOk);
        CHECK(StorageManager::parse_peer_epochs(R"(not json)", bad, err) != StorageError::kOk);
    }

    // 7. Corrupted state files fail loudly; atomic write failure leaves memory unchanged.
    {
        StorageConfig bad_cfg = cfg;
        const fs::path bad_boot = temp_root / "bad" / "boot.txt";
        write_text(bad_boot, "not_a_number\n");
        bad_cfg.boot_epoch_file = bad_boot.string();
        EpochManager bad_em;
        CHECK(!bad_em.init(bad_cfg, err));

        write_text(bad_boot, "0\n");
        CHECK(!bad_em.init(bad_cfg, err));

        const fs::path blocker_file = temp_root / "regular_blocker";
        write_text(blocker_file, "x");
        const fs::path impossible_path = blocker_file / "nested" / "peer_epoch.json";
        CHECK(!StorageManager::write_file_atomic(impossible_path.string(), "{}", err));
    }

    // 8. Verify logger output conforms to Contract section 11 & DECISIONS.md (2026-12-15).
    logger.shutdown();
    const std::string log_contents = read_text(log_path);
    CHECK(log_contents.find("\"event\":\"BOOT\"") != std::string::npos);
    CHECK(log_contents.find("\"event\":\"MSG_DROP\"") != std::string::npos);
    CHECK(log_contents.find("\"reason\":\"EPOCH_MISMATCH\"") != std::string::npos);
    CHECK(log_contents.find("\"link_sequence\":2,\"window_max\":3,\"window\":64") != std::string::npos);
    CHECK(log_contents.find("\"expected_receiver_epoch\":999") != std::string::npos);
    CHECK(log_contents.find("\"hmac\"") == std::string::npos);
    CHECK(log_contents.find("\"app_payload\"") == std::string::npos);

    fs::remove_all(temp_root, ec);
    std::cout << "All storage & epoch tests passed.\n";
    return 0;
}
