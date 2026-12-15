// src/storage.cpp
// RECAP-AODV persistent state storage (Contract sections 1, 2, 4, 7, 8, 9, 10).
// Author: Eng. Ziad Emad
//
// No cout/printf, no threads, no sleep (Contract section 14).

#include "recap/storage.hpp"

#include <cctype>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <utility>

namespace recap {
namespace {

std::string trim_whitespace(const std::string& in) {
    const std::size_t first = in.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const std::size_t last = in.find_last_not_of(" \t\r\n");
    return in.substr(first, last - first + 1);
}

bool parse_strict_uint64(const std::string& raw, std::uint64_t& out) {
    const std::string s = trim_whitespace(raw);
    if (s.empty()) return false;
    std::uint64_t value = 0;
    constexpr std::uint64_t kMax = std::numeric_limits<std::uint64_t>::max();
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        const std::uint64_t digit = static_cast<std::uint64_t>(c - '0');
        if (value > (kMax - digit) / 10) return false;
        value = value * 10 + digit;
    }
    out = value;
    return true;
}

bool read_all_bytes(const std::string& path, std::string& out, bool& exists) {
    std::error_code ec;
    exists = std::filesystem::exists(path, ec);
    if (ec) {
        return false;
    }
    if (!exists) {
        out.clear();
        return true;
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return false;
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    if (in.bad()) {
        return false;
    }
    out = ss.str();
    return true;
}

std::string escape_json_string(const std::string& in) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) {
                    out += "\\u00";
                    out += kHex[(c >> 4) & 0x0F];
                    out += kHex[c & 0x0F];
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

// Strict schema-validating JSON parser for state/peer_epoch.json:
//   { "<peer_id>": { "epoch": <uint64 >= 1>, "tx_id": "<string>" }, ... }
// Rejects duplicate peer keys, duplicate record fields, unknown fields, and epoch < 1.
class PeerJsonParser {
public:
    explicit PeerJsonParser(const std::string& src) : src_(src) {}

    StorageError parse(PeerEpochMap& out, std::string& err) {
        out.clear();
        pos_ = 0;
        skip_ws();
        if (!consume('{')) {
            err = "expected '{' at start of peer_epoch.json";
            return StorageError::kCorruptData;
        }
        skip_ws();
        if (peek() == '}') {
            ++pos_;
            skip_ws();
            if (pos_ != src_.size()) {
                err = "trailing data after JSON root";
                return StorageError::kCorruptData;
            }
            return StorageError::kOk;
        }

        while (true) {
            skip_ws();
            std::string peer_id;
            if (!parse_string(peer_id) || peer_id.empty()) {
                err = "invalid peer_id key in peer_epoch.json";
                return StorageError::kCorruptData;
            }
            skip_ws();
            if (!consume(':')) {
                err = "expected ':' after peer_id in peer_epoch.json";
                return StorageError::kCorruptData;
            }
            skip_ws();

            PeerEpochRecord rec;
            const StorageError rec_err = parse_record(rec, err);
            if (rec_err != StorageError::kOk) {
                return rec_err;
            }
            if (out.find(peer_id) != out.end()) {
                err = "duplicate peer_id '" + peer_id + "' in peer_epoch.json";
                return StorageError::kCorruptData;
            }
            out.emplace(std::move(peer_id), std::move(rec));

            skip_ws();
            if (consume(',')) continue;
            if (consume('}')) break;
            err = "expected ',' or '}' in peer_epoch.json";
            return StorageError::kCorruptData;
        }

        skip_ws();
        if (pos_ != src_.size()) {
            err = "trailing characters after JSON object in peer_epoch.json";
            return StorageError::kCorruptData;
        }
        return StorageError::kOk;
    }

private:
    char peek() const noexcept {
        return pos_ < src_.size() ? src_[pos_] : '\0';
    }

    void skip_ws() noexcept {
        while (pos_ < src_.size() &&
               std::isspace(static_cast<unsigned char>(src_[pos_])) != 0) {
            ++pos_;
        }
    }

    bool consume(char expected) noexcept {
        if (pos_ < src_.size() && src_[pos_] == expected) {
            ++pos_;
            return true;
        }
        return false;
    }

    bool parse_string(std::string& out) {
        out.clear();
        if (!consume('"')) return false;
        while (pos_ < src_.size()) {
            const char c = src_[pos_++];
            if (c == '"') return true;
            if (static_cast<unsigned char>(c) < 0x20) return false;
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (pos_ >= src_.size()) return false;
            const char esc = src_[pos_++];
            switch (esc) {
                case '"':  out.push_back('"');  break;
                case '\\': out.push_back('\\'); break;
                case '/':  out.push_back('/');  break;
                case 'b':  out.push_back('\b'); break;
                case 'f':  out.push_back('\f'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                case 'u': {
                    if (pos_ + 4 > src_.size()) return false;
                    unsigned int code = 0;
                    for (int i = 0; i < 4; ++i) {
                        const char h = src_[pos_++];
                        code <<= 4;
                        if (h >= '0' && h <= '9') {
                            code |= static_cast<unsigned int>(h - '0');
                        } else if (h >= 'a' && h <= 'f') {
                            code |= static_cast<unsigned int>(h - 'a' + 10);
                        } else if (h >= 'A' && h <= 'F') {
                            code |= static_cast<unsigned int>(h - 'A' + 10);
                        } else {
                            return false;
                        }
                    }
                    if (code > 0x7F) return false;
                    out.push_back(static_cast<char>(code));
                    break;
                }
                default:
                    return false;
            }
        }
        return false;
    }

    bool parse_uint64(std::uint64_t& out) {
        const std::size_t start = pos_;
        while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') {
            ++pos_;
        }
        if (pos_ == start) return false;
        if (pos_ < src_.size() &&
            (src_[pos_] == '.' || src_[pos_] == 'e' || src_[pos_] == 'E')) {
            return false;
        }
        return parse_strict_uint64(src_.substr(start, pos_ - start), out);
    }

    StorageError parse_record(PeerEpochRecord& rec, std::string& err) {
        if (!consume('{')) {
            err = "expected '{' for peer record";
            return StorageError::kCorruptData;
        }
        bool has_epoch = false;
        bool has_tx_id = false;
        skip_ws();
        if (peek() == '}') {
            err = "empty peer record in peer_epoch.json";
            return StorageError::kCorruptData;
        }

        while (true) {
            skip_ws();
            std::string key;
            if (!parse_string(key)) {
                err = "invalid field name in peer record";
                return StorageError::kCorruptData;
            }
            skip_ws();
            if (!consume(':')) {
                err = "expected ':' in peer record";
                return StorageError::kCorruptData;
            }
            skip_ws();

            if (key == "epoch") {
                if (has_epoch || !parse_uint64(rec.epoch) || rec.epoch < kBootEpochStart) {
                    err = "invalid epoch value in peer record";
                    return StorageError::kCorruptData;
                }
                has_epoch = true;
            } else if (key == "tx_id") {
                if (has_tx_id || !parse_string(rec.tx_id)) {
                    err = "invalid tx_id value in peer record";
                    return StorageError::kCorruptData;
                }
                has_tx_id = true;
            } else {
                err = "unexpected field '" + key + "' in peer record";
                return StorageError::kCorruptData;
            }

            skip_ws();
            if (consume(',')) continue;
            if (consume('}')) break;
            err = "expected ',' or '}' in peer record";
            return StorageError::kCorruptData;
        }

        if (!has_epoch || !has_tx_id) {
            err = "missing required epoch or tx_id field in peer record";
            return StorageError::kCorruptData;
        }
        return StorageError::kOk;
    }

    const std::string& src_;
    std::size_t pos_ = 0;
};

}  // namespace

std::string StorageManager::serialize_peer_epochs(const PeerEpochMap& peers) {
    std::string out;
    out.reserve(peers.size() * 48 + 2);
    out += '{';
    bool first = true;
    for (const auto& [peer_id, rec] : peers) {
        if (!first) out += ',';
        first = false;
        out += '"';
        out += escape_json_string(peer_id);
        out += "\":{\"epoch\":";
        out += std::to_string(rec.epoch);
        out += ",\"tx_id\":\"";
        out += escape_json_string(rec.tx_id);
        out += "\"}";
    }
    out += '}';
    return out;
}

StorageError StorageManager::parse_peer_epochs(const std::string& json,
                                               PeerEpochMap& out_peers,
                                               std::string& error) {
    PeerJsonParser parser(json);
    return parser.parse(out_peers, error);
}

bool StorageManager::read_uint64_file(const std::string& path,
                                      std::optional<std::uint64_t>& out_value,
                                      std::string& error) {
    out_value.reset();
    if (path.empty()) {
        return true;
    }

    std::string raw;
    bool exists = false;
    if (!read_all_bytes(path, raw, exists)) {
        error = "failed to read state file: " + path;
        return false;
    }
    if (!exists) {
        return true;
    }

    const std::string trimmed = trim_whitespace(raw);
    if (trimmed.empty()) {
        return true;
    }

    std::uint64_t parsed = 0;
    if (!parse_strict_uint64(trimmed, parsed)) {
        error = "corrupted integer in state file: " + path;
        return false;
    }
    out_value = parsed;
    return true;
}

bool StorageManager::write_file_atomic(const std::string& path,
                                       const std::string& content,
                                       std::string& error) {
    if (path.empty()) {
        error = "cannot write to empty file path";
        return false;
    }

    std::error_code ec;
    const std::filesystem::path target(path);
    if (target.has_parent_path()) {
        std::filesystem::create_directories(target.parent_path(), ec);
        if (ec) {
            error = "failed to create state directory: " + target.parent_path().string();
            return false;
        }
    }

    const std::filesystem::path tmp_path(path + ".tmp");
    {
        std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            error = "failed to open temp state file: " + tmp_path.string();
            return false;
        }
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
        out.flush();
        if (!out) {
            out.close();
            std::filesystem::remove(tmp_path, ec);
            error = "failed writing temp state file: " + tmp_path.string();
            return false;
        }
        out.close();
        if (!out) {
            std::filesystem::remove(tmp_path, ec);
            error = "failed closing temp state file: " + tmp_path.string();
            return false;
        }
    }

    std::filesystem::rename(tmp_path, target, ec);
    if (ec) {
        std::error_code rm_ec;
        std::filesystem::remove(tmp_path, rm_ec);
        error = "failed atomic rename for state file: " + path;
        return false;
    }
    return true;
}

bool StorageManager::init(const StorageConfig& config, std::string& error) {
    initialized_ = false;
    config_ = config;
    peer_epochs_.clear();
    tx_history_.clear();

    // 1. Boot Epoch: starts at BOOT_EPOCH_START (1) and increments +1 on each boot.
    std::uint64_t next_boot_epoch = kBootEpochStart;
    if (!config_.boot_epoch_file.empty()) {
        std::optional<std::uint64_t> prev;
        if (!read_uint64_file(config_.boot_epoch_file, prev, error)) {
            return false;
        }
        if (prev.has_value()) {
            if (*prev < kBootEpochStart) {
                error = "corrupted boot_epoch (< 1) in: " + config_.boot_epoch_file;
                return false;
            }
            if (*prev == std::numeric_limits<std::uint64_t>::max()) {
                error = "boot_epoch overflow in: " + config_.boot_epoch_file;
                return false;
            }
            next_boot_epoch = *prev + 1;
        }
        if (!write_file_atomic(config_.boot_epoch_file,
                               std::to_string(next_boot_epoch) + "\n",
                               error)) {
            return false;
        }
    }

    // 2. Own Dest Seq: never decreases across restarts; read + 1 before first message.
    std::uint64_t next_dest_seq = kDestSeqStep;
    if (!config_.own_dest_seq_file.empty()) {
        std::optional<std::uint64_t> prev;
        if (!read_uint64_file(config_.own_dest_seq_file, prev, error)) {
            return false;
        }
        if (prev.has_value()) {
            if (*prev > std::numeric_limits<std::uint64_t>::max() - kDestSeqStep) {
                error = "own_dest_seq overflow in: " + config_.own_dest_seq_file;
                return false;
            }
            next_dest_seq = *prev + kDestSeqStep;
        }
        if (!write_file_atomic(config_.own_dest_seq_file,
                               std::to_string(next_dest_seq) + "\n",
                               error)) {
            return false;
        }
    }

    // 3. Peer Epochs: load existing enrolled records without modifying the file.
    if (!load_peer_epochs_file(error)) {
        return false;
    }

    boot_epoch_ = next_boot_epoch;
    own_dest_seq_ = next_dest_seq;
    initialized_ = true;
    error.clear();
    return true;
}

bool StorageManager::load_peer_epochs_file(std::string& error) {
    if (config_.peer_epoch_file.empty()) {
        return true;
    }

    std::string raw;
    bool exists = false;
    if (!read_all_bytes(config_.peer_epoch_file, raw, exists)) {
        error = "failed to read peer_epoch_file: " + config_.peer_epoch_file;
        return false;
    }
    if (!exists) {
        return true;
    }

    const std::string trimmed = trim_whitespace(raw);
    if (trimmed.empty()) {
        return true;
    }

    PeerEpochMap loaded;
    std::string parse_err;
    if (parse_peer_epochs(trimmed, loaded, parse_err) != StorageError::kOk) {
        error = "corrupted peer_epoch_file (" + config_.peer_epoch_file + "): " + parse_err;
        return false;
    }

    std::map<std::string, std::map<std::string, std::uint64_t>> loaded_tx;
    for (const auto& [peer_id, rec] : loaded) {
        if (!rec.tx_id.empty()) {
            loaded_tx[peer_id][rec.tx_id] = rec.epoch;
        }
    }

    peer_epochs_ = std::move(loaded);
    tx_history_ = std::move(loaded_tx);
    return true;
}

bool StorageManager::persist_peer_epochs(const PeerEpochMap& next_map,
                                         std::string& error) const {
    if (config_.peer_epoch_file.empty()) {
        return true;
    }
    return write_file_atomic(config_.peer_epoch_file,
                             serialize_peer_epochs(next_map) + "\n",
                             error);
}

bool StorageManager::advance_own_dest_seq(std::uint64_t step, std::string& error) {
    if (!initialized_) {
        error = "StorageManager is not initialized";
        return false;
    }
    if (step == 0) {
        error.clear();
        return true;
    }
    if (own_dest_seq_ > std::numeric_limits<std::uint64_t>::max() - step) {
        error = "own_dest_seq overflow";
        return false;
    }
    const std::uint64_t candidate = own_dest_seq_ + step;
    if (!config_.own_dest_seq_file.empty()) {
        if (!write_file_atomic(config_.own_dest_seq_file,
                               std::to_string(candidate) + "\n",
                               error)) {
            return false;
        }
    }
    own_dest_seq_ = candidate;
    error.clear();
    return true;
}

bool StorageManager::ensure_own_dest_seq_at_least(std::uint64_t min_seq, std::string& error) {
    if (!initialized_) {
        error = "StorageManager is not initialized";
        return false;
    }
    if (min_seq <= own_dest_seq_) {
        error.clear();
        return true;
    }
    return advance_own_dest_seq(min_seq - own_dest_seq_, error);
}

std::optional<PeerEpochRecord> StorageManager::get_peer_epoch(const std::string& peer_id) const {
    const auto it = peer_epochs_.find(peer_id);
    if (it == peer_epochs_.end()) {
        return std::nullopt;
    }
    return it->second;
}

std::optional<PeerEpochRecord> StorageManager::find_committed_transaction(
    const std::string& peer_id,
    const std::string& tx_id) const {
    if (peer_id.empty() || tx_id.empty()) {
        return std::nullopt;
    }
    const auto peer_it = tx_history_.find(peer_id);
    if (peer_it == tx_history_.end()) {
        return std::nullopt;
    }
    const auto tx_it = peer_it->second.find(tx_id);
    if (tx_it == peer_it->second.end()) {
        return std::nullopt;
    }
    return PeerEpochRecord{tx_it->second, tx_id};
}

CommitResult StorageManager::commit_peer_epoch_detailed(const std::string& peer_id,
                                                        std::uint64_t new_epoch,
                                                        const std::string& tx_id) {
    if (!initialized_) {
        return {CommitStatus::kInvalidArgument, 0, "", "StorageManager is not initialized"};
    }
    if (peer_id.empty()) {
        return {CommitStatus::kInvalidArgument, 0, "", "peer_id cannot be empty"};
    }
    if (tx_id.empty()) {
        return {CommitStatus::kInvalidArgument, 0, "", "transaction_id cannot be empty"};
    }
    if (new_epoch < kBootEpochStart) {
        const auto existing = get_peer_epoch(peer_id);
        return {CommitStatus::kRejectedStaleEpoch,
                existing ? existing->epoch : 0,
                "",
                "STALE_EPOCH"};
    }

    // Idempotent replay check for GBRC / REJOIN_CONFIRM (Contract section 9 step 7).
    if (const auto existing_tx = find_committed_transaction(peer_id, tx_id)) {
        if (existing_tx->epoch == new_epoch) {
            return {CommitStatus::kIdempotentReplay, existing_tx->epoch, tx_id, ""};
        }
        return {CommitStatus::kConflictingTransaction,
                existing_tx->epoch,
                tx_id,
                "transaction_id already committed with a different epoch"};
    }

    // Strict monotonic peer epoch invariant (Contract sections 9 & 10).
    const auto existing_peer = peer_epochs_.find(peer_id);
    if (existing_peer != peer_epochs_.end() && new_epoch <= existing_peer->second.epoch) {
        return {CommitStatus::kRejectedStaleEpoch,
                existing_peer->second.epoch,
                existing_peer->second.tx_id,
                "STALE_EPOCH"};
    }

    PeerEpochMap next_map = peer_epochs_;
    next_map[peer_id] = PeerEpochRecord{new_epoch, tx_id};

    // Atomic persistence first: any failure leaves in-memory state untouched.
    std::string io_err;
    if (!persist_peer_epochs(next_map, io_err)) {
        return {CommitStatus::kStorageError,
                existing_peer != peer_epochs_.end() ? existing_peer->second.epoch : 0,
                "",
                io_err};
    }

    peer_epochs_ = std::move(next_map);
    tx_history_[peer_id][tx_id] = new_epoch;
    return {CommitStatus::kCommitted, new_epoch, tx_id, ""};
}

bool StorageManager::commit_peer_epoch(const std::string& peer_id,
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

}  // namespace recap
