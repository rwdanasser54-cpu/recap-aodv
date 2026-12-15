#include "recap/node.hpp"
#include "recap/crypto.hpp"
#include "recap/logger.hpp"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <unordered_map>
#include <utility>
#include <vector>

namespace recap {
namespace {

std::int64_t unix_now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

std::string trim_str(const std::string& s) {
    const std::size_t first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const std::size_t last = s.find_last_not_of(" \t\r\n");
    return s.substr(first, last - first + 1);
}

bool read_file_bytes(const std::string& path, std::string& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::ostringstream ss;
    ss << in.rdbuf();
    out = ss.str();
    return true;
}

bool write_file_atomic_text(const std::string& path, const std::string& text) {
    if (path.empty()) return false;
    std::error_code ec;
    const std::filesystem::path p(path);
    if (p.has_parent_path()) {
        std::filesystem::create_directories(p.parent_path(), ec);
    }
    const std::string tmp = path + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
        out.flush();
        if (!out) return false;
    }
    std::filesystem::rename(tmp, p, ec);
    if (ec) {
        std::filesystem::remove(tmp, ec);
        return false;
    }
    return true;
}

bool hex_to_bytes(const std::string& hex, std::string& out) {
    if (hex.size() % 2 != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        auto nibble = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        const int hi = nibble(hex[i]);
        const int lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<char>((hi << 4) | lo));
    }
    return true;
}

// Lightweight recursive-descent JSON reader for config/node_*.json.
struct CfgJson {
    enum class Kind { Null, Bool, Number, String, Array, Object };
    Kind kind = Kind::Null;
    bool b = false;
    std::int64_t num = 0;
    std::string str;
    std::vector<CfgJson> arr;
    // Object members are stored as a vector of pairs, not an unordered_map: the
    // container is a member of the type it holds, and the standard library cannot
    // instantiate a hash map node with a still-incomplete value type.
    std::vector<std::pair<std::string, CfgJson>> obj;

    const CfgJson* get(const std::string& key) const {
        if (kind != Kind::Object) return nullptr;
        for (const auto& kv : obj) {
            if (kv.first == key) return &kv.second;
        }
        return nullptr;
    }

    void set(const std::string& key, CfgJson value) {
        for (auto& kv : obj) {
            if (kv.first == key) {
                kv.second = std::move(value);
                return;
            }
        }
        obj.emplace_back(key, std::move(value));
    }
    std::string get_str(const std::string& key, const std::string& def = {}) const {
        const auto* v = get(key);
        return (v && v->kind == Kind::String) ? v->str : def;
    }
    std::int64_t get_i64(const std::string& key, std::int64_t def = 0) const {
        const auto* v = get(key);
        return (v && v->kind == Kind::Number) ? v->num : def;
    }
};

class CfgJsonParser {
public:
    explicit CfgJsonParser(const std::string& src) : src_(src) {}

    bool parse(CfgJson& out, std::string& err) {
        pos_ = 0;
        if (!parse_value(out, err)) return false;
        skip_ws();
        if (pos_ != src_.size()) {
            err = "trailing content in JSON config";
            return false;
        }
        return true;
    }

private:
    void skip_ws() {
        while (pos_ < src_.size() && std::isspace(static_cast<unsigned char>(src_[pos_]))) {
            ++pos_;
        }
    }

    bool parse_string(std::string& out, std::string& err) {
        if (pos_ >= src_.size() || src_[pos_] != '"') {
            err = "expected '\"'";
            return false;
        }
        ++pos_;
        out.clear();
        while (pos_ < src_.size()) {
            const char c = src_[pos_++];
            if (c == '"') return true;
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (pos_ >= src_.size()) {
                err = "unterminated string escape";
                return false;
            }
            const char esc = src_[pos_++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                default: out.push_back(esc); break;
            }
        }
        err = "unterminated string";
        return false;
    }

    bool parse_value(CfgJson& out, std::string& err) {
        skip_ws();
        if (pos_ >= src_.size()) {
            err = "unexpected end of config JSON";
            return false;
        }
        const char c = src_[pos_];
        if (c == '{') {
            out = CfgJson{};
            out.kind = CfgJson::Kind::Object;
            ++pos_;
            skip_ws();
            if (pos_ < src_.size() && src_[pos_] == '}') {
                ++pos_;
                return true;
            }
            while (true) {
                skip_ws();
                std::string key;
                if (!parse_string(key, err)) return false;
                skip_ws();
                if (pos_ >= src_.size() || src_[pos_] != ':') {
                    err = "expected ':'";
                    return false;
                }
                ++pos_;
                CfgJson val;
                if (!parse_value(val, err)) return false;
                out.set(key, std::move(val));
                skip_ws();
                if (pos_ < src_.size() && src_[pos_] == '}') {
                    ++pos_;
                    return true;
                }
                if (pos_ >= src_.size() || src_[pos_] != ',') {
                    err = "expected ',' or '}'";
                    return false;
                }
                ++pos_;
            }
        }
        if (c == '[') {
            out = CfgJson{};
            out.kind = CfgJson::Kind::Array;
            ++pos_;
            skip_ws();
            if (pos_ < src_.size() && src_[pos_] == ']') {
                ++pos_;
                return true;
            }
            while (true) {
                CfgJson elem;
                if (!parse_value(elem, err)) return false;
                out.arr.push_back(std::move(elem));
                skip_ws();
                if (pos_ < src_.size() && src_[pos_] == ']') {
                    ++pos_;
                    return true;
                }
                if (pos_ >= src_.size() || src_[pos_] != ',') {
                    err = "expected ',' or ']'";
                    return false;
                }
                ++pos_;
            }
        }
        if (c == '"') {
            out = CfgJson{};
            out.kind = CfgJson::Kind::String;
            return parse_string(out.str, err);
        }
        if (src_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            out = CfgJson{};
            out.kind = CfgJson::Kind::Bool;
            out.b = true;
            return true;
        }
        if (src_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            out = CfgJson{};
            out.kind = CfgJson::Kind::Bool;
            out.b = false;
            return true;
        }
        if (src_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            out = CfgJson{};
            return true;
        }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
            bool neg = false;
            if (c == '-') {
                neg = true;
                ++pos_;
            }
            if (pos_ >= src_.size() || !std::isdigit(static_cast<unsigned char>(src_[pos_]))) {
                err = "invalid number";
                return false;
            }
            std::int64_t val = 0;
            while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_]))) {
                val = val * 10 + (src_[pos_++] - '0');
            }
            out = CfgJson{};
            out.kind = CfgJson::Kind::Number;
            out.num = neg ? -val : val;
            return true;
        }
        err = "unexpected token in config JSON";
        return false;
    }

    const std::string& src_;
    std::size_t pos_ = 0;
};

}  // namespace

// ---------------------------------------------------------------------------
// PROVISIONAL DECISION (Rwda, 2026-12-14) - this is the ONE place to flip it.
//
// Contract section 6 gives DATA the fields packet_id, ttl, link_sequence and
// app_payload, and the frame's own "dst" is always the NEXT HOP, so the final
// destination has no field of its own on the wire. Decision taken for this
// build: the final destination travels as the first field of app_payload,
// "dest=<node_id>;" followed by the application bytes.
// To move the destination anywhere else, change these two functions only:
// nothing else in the node reads or writes the payload layout.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// DECISION OPEN (Rwda) - one line, marked here.
//
// Contract section 7 fixes REPLAY_WINDOW = 64 and section 8 says the window is
// zeroed when a neighbour's epoch is adopted, but the contract names no MSG_DROP
// reason for a frame whose sequence is a duplicate inside the window: its
// MSG_DROP reasons are HMAC_FAIL (section 5) and EPOCH_MISMATCH (section 12,
// scenario 4, pinned in docs/DECISIONS.md), and REPLAY appears only as an
// EPOCH_NACK reason (section 6). Until Rwda decides, a replayed frame is logged
// with EPOCH_MISMATCH, the contract's own reason for a replayed frame.
// Change this one constant to reasons::REPLAY if she prefers the REPLAY string.
// ---------------------------------------------------------------------------
const std::string kReplayDropReason = reasons::EPOCH_MISMATCH;

const std::string kAppPayloadDestPrefix = "dest=";

std::string encode_app_payload(const std::string& final_dest, const std::string& body) {
    return kAppPayloadDestPrefix + final_dest + ";" + body;
}

bool decode_app_payload(const std::string& payload, std::string& out_dest, std::string& out_body) {
    if (payload.compare(0, kAppPayloadDestPrefix.size(), kAppPayloadDestPrefix) != 0) return false;
    const std::size_t semi = payload.find(';', kAppPayloadDestPrefix.size());
    if (semi == std::string::npos) return false;
    out_dest = payload.substr(kAppPayloadDestPrefix.size(), semi - kAppPayloadDestPrefix.size());
    out_body = payload.substr(semi + 1);
    return !out_dest.empty();
}

// ---------------------------------------------------------------------------
// CONTRACT CHOICE (section 9.3) - this is the ONE place the proof is defined.
//
// Section 9.3 says proof = HMAC(key, nonce || boot_epoch) and does not say how
// the two are concatenated. Decision taken for this build: the challenge nonce
// is used as its ASCII hex text (as it travels in the CHALLENGE frame) and the
// epoch as its decimal text, concatenated with nothing in between, signed with
// the same shared HMAC key as the frames. Both sides call proof_hex(), so
// changing the recipe here changes it everywhere.
// ---------------------------------------------------------------------------
std::string hex_of(const unsigned char* data, std::size_t len) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 0x0F]);
    }
    return out;
}

std::string random_hex(std::size_t bytes) {
    std::vector<unsigned char> buf(bytes, 0);
    if (RAND_bytes(buf.data(), static_cast<int>(bytes)) != 1) {
        const std::int64_t seed = unix_now_ms();
        for (std::size_t i = 0; i < bytes; ++i) {
            buf[i] = static_cast<unsigned char>((seed >> ((i % 8) * 8)) ^ (i * 151 + 13));
        }
    }
    return hex_of(buf.data(), buf.size());
}

bool load_node_config(const std::string& path, NodeConfig& out_config, std::string& error) {
    std::string raw;
    if (!read_file_bytes(path, raw)) {
        error = "cannot read config file: " + path;
        return false;
    }

    CfgJson root;
    CfgJsonParser parser(raw);
    if (!parser.parse(root, error) || root.kind != CfgJson::Kind::Object) {
        if (error.empty()) error = "config root must be a JSON object";
        return false;
    }

    NodeConfig cfg;
    cfg.node_id = root.get_str("node_id");
    const std::int64_t listen_port = root.get_i64("listen_port", -1);
    cfg.bind_ip = root.get_str("bind_ip", "127.0.0.1");
    cfg.boot_epoch_file = root.get_str("boot_epoch_file");
    cfg.own_dest_seq_file = root.get_str("own_dest_seq_file");
    cfg.peer_epoch_file = root.get_str("peer_epoch_file");
    cfg.log_path = root.get_str("log_path", "logs/" + cfg.node_id + ".log");
    cfg.hmac_key_file = root.get_str("hmac_key_file", "secrets/hmac.key");

    if (cfg.node_id.empty()) {
        error = "missing node_id";
        return false;
    }
    if (listen_port <= 0 || listen_port > 65535) {
        error = "invalid listen_port";
        return false;
    }
    cfg.listen_port = static_cast<std::uint16_t>(listen_port);

    const CfgJson* peers_val = root.get("peers");
    if (!peers_val || peers_val->kind != CfgJson::Kind::Array) {
        error = "missing peers array";
        return false;
    }
    for (const auto& item : peers_val->arr) {
        if (item.kind != CfgJson::Kind::Object) {
            error = "peer entry must be an object";
            return false;
        }
        PeerConfig peer;
        peer.id = item.get_str("id");
        peer.host = item.get_str("host", "127.0.0.1");
        const std::int64_t pport = item.get_i64("port", -1);
        if (peer.id.empty() || peer.host.empty() || pport <= 0 || pport > 65535) {
            error = "invalid peer entry";
            return false;
        }
        peer.port = static_cast<std::uint16_t>(pport);
        cfg.peers.push_back(std::move(peer));
    }

    const CfgJson* traffic = root.get("test_traffic");
    if (traffic && traffic->kind == CfgJson::Kind::Object) {
        cfg.test_traffic.dest = traffic->get_str("dest");
        const std::int64_t cnt = traffic->get_i64("count", 0);
        const std::int64_t interval = traffic->get_i64("interval_ms", 20);
        const std::int64_t repeat = traffic->get_i64("repeat_interval_ms", 0);
        if (!cfg.test_traffic.dest.empty() && cnt > 0) {
            cfg.test_traffic.enabled = true;
            cfg.test_traffic.count = static_cast<std::uint64_t>(cnt);
            cfg.test_traffic.interval_ms = interval > 0 ? interval : 20;
            cfg.test_traffic.repeat_interval_ms = repeat > 0 ? repeat : 0;
        }
    }

    out_config = std::move(cfg);
    return true;
}

bool load_hmac_key(const std::string& path, std::string& out_key, std::string& error) {
    std::string raw;
    if (!read_file_bytes(path, raw)) {
        error = "cannot open hmac key file: " + path;
        return false;
    }
    if (raw.size() == HMAC_KEY_BYTES) {
        out_key.swap(raw);  // same result as a move; avoids a GCC 11 -Wstringop-overread false positive
        return true;
    }
    const std::string trimmed = trim_str(raw);
    if (trimmed.size() == HMAC_HEX_LENGTH) {
        std::string decoded;
        if (hex_to_bytes(trimmed, decoded) && decoded.size() == HMAC_KEY_BYTES) {
            out_key = std::move(decoded);
            return true;
        }
    }
    if (raw.size() > HMAC_KEY_BYTES) {
        out_key = raw.substr(0, HMAC_KEY_BYTES);
        return true;
    }
    error = "hmac key must be 32 raw bytes or 64 hex chars";
    return false;
}

NodeRuntime::NodeRuntime(NodeConfig config)
    : config_(std::move(config)), aodv_(config_.node_id) {
    for (const auto& peer : config_.peers) {
        PeerRuntime rt;
        rt.config = peer;
        peers_.emplace(peer.id, std::move(rt));
        peer_order_.push_back(peer.id);
    }
}

void NodeRuntime::set_hooks(ProtocolHooks hooks) {
    hooks_ = std::move(hooks);
}

bool NodeRuntime::init(std::string& error) {
    state_ = NodeState::BOOTSTRAP;

    if (!Logger::instance().init(config_.node_id, config_.log_path)) {
        error = "failed to initialize logger at: " + config_.log_path;
        return false;
    }

    if (!load_hmac_key(config_.hmac_key_file, hmac_key_, error)) {
        state_ = NodeState::RECOVERY_LOCKED;
        recap::log(events::BOOT, "-", "-", "-", 0, 0, 0, 0, 0, false, "HMAC_KEY_MISSING", "{}");
        return false;
    }

    if (!init_persistent_state(error)) {
        state_ = NodeState::RECOVERY_LOCKED;
        recap::log(events::BOOT, "-", "-", "-", 0, 0, 0, 0, 0, false, "STATE_ERROR", "{}");
        return false;
    }

    if (!transport_.bind(config_.bind_ip, config_.listen_port)) {
        error = "failed to bind UDP port " + std::to_string(config_.listen_port);
        state_ = NodeState::RECOVERY_LOCKED;
        recap::log(events::BOOT,
                   "-",
                   "-",
                   "-",
                   0,
                   static_cast<std::int64_t>(boot_epoch_),
                   0,
                   static_cast<std::int64_t>(boot_epoch_),
                   0,
                   false,
                   "BIND_FAILED",
                   "{}");
        return false;
    }

    aodv_.set_send_callbacks(
        [this](const std::string& peer_id, const Rreq& req) {
            Message m;
            m.type = MessageType::RREQ;
            m.dst = peer_id;
            m.rreq_id = req.rreq_id;
            m.dest = req.destination_id;
            if (req.destination_sequence > 0) {
                m.dest_seq = req.destination_sequence;
            }
            m.originator = req.originator_id;
            m.ttl = req.ttl;
            m.hop_count = req.hop_count;
            send_message(peer_id, std::move(m));
        },
        [this](const std::string& peer_id, const Rrep& rep) {
            Message m;
            m.type = MessageType::RREP;
            m.dst = peer_id;
            m.dest = rep.destination_id;
            m.dest_seq = rep.destination_sequence;
            m.originator = rep.originator_id;
            m.hop_count = rep.hop_count;
            m.next_hop = peer_id;
            send_message(peer_id, std::move(m));
        });

    // DATA forwarding module (contract section 6, Aya's files). It asks the node
    // for a route and, when there is none, for a discovery; the node keeps the
    // AODV engine, the pacing of discovery, the wire log and the transport.
    data_forward_.configure(
        config_.node_id,
        [this](const std::string& destination) -> std::optional<RouteEntry> {
            const auto route = aodv_.find_route(destination);
            if (!route) return std::nullopt;
            return RouteEntry{route->destination_id, route->next_hop,
                              route->destination_sequence, route->hop_count};
        },
        [this](const std::string& destination, std::int64_t now_ms) {
            // At most one discovery request per RREP_WAIT_MS, on the same timer
            // the traffic generator uses.
            if (last_rreq_sent_ms_ != 0 && (now_ms - last_rreq_sent_ms_) < RREP_WAIT_MS) return;
            aodv_.start_route_discovery(destination, own_dest_seq_, boot_epoch_, next_rreq_id_++);
            last_rreq_sent_ms_ = now_ms;
        });

    recap::log(events::BOOT,

               "-",
               "-",
               "-",
               0,
               static_cast<std::int64_t>(boot_epoch_),
               0,
               static_cast<std::int64_t>(boot_epoch_),
               0,
               true,
               "",
               "{\"port\":" + std::to_string(transport_.bound_port()) + "}");

    state_ = NodeState::REJOINING;
    return true;
}

bool NodeRuntime::init_persistent_state(std::string& error) {
    // 1. Boot Epoch: starts at 1 and increments +1 on every successful boot.
    if (!config_.boot_epoch_file.empty()) {
        std::string text;
        if (read_file_bytes(config_.boot_epoch_file, text)) {
            const std::string trimmed = trim_str(text);
            if (!trimmed.empty()) {
                try {
                    const std::uint64_t prev = std::stoull(trimmed);
                    boot_epoch_ = prev + 1;
                } catch (...) {
                    error = "corrupted boot_epoch_file: " + config_.boot_epoch_file;
                    return false;
                }
            } else {
                boot_epoch_ = BOOT_EPOCH_START;
            }
        } else {
            boot_epoch_ = BOOT_EPOCH_START;
        }
        if (!write_file_atomic_text(config_.boot_epoch_file, std::to_string(boot_epoch_) + "\n")) {
            error = "failed writing boot_epoch_file: " + config_.boot_epoch_file;
            return false;
        }
    }

    // 2. Own Dest Seq: never decreases across restarts; +1 before first message.
    if (!config_.own_dest_seq_file.empty()) {
        std::string text;
        std::uint64_t seq = 0;
        if (read_file_bytes(config_.own_dest_seq_file, text)) {
            const std::string trimmed = trim_str(text);
            if (!trimmed.empty()) {
                try {
                    seq = std::stoull(trimmed);
                } catch (...) {
                    error = "corrupted own_dest_seq_file: " + config_.own_dest_seq_file;
                    return false;
                }
            }
        }
        own_dest_seq_ = seq + DEST_SEQ_STEP;
        if (!write_file_atomic_text(config_.own_dest_seq_file, std::to_string(own_dest_seq_) + "\n")) {
            error = "failed writing own_dest_seq_file: " + config_.own_dest_seq_file;
            return false;
        }
    }

    // 3. Peer Epochs: loaded if present; remains empty before first enrollment.
    if (!config_.peer_epoch_file.empty()) {
        std::string text;
        if (read_file_bytes(config_.peer_epoch_file, text)) {
            CfgJson parsed;
            std::string parse_err;
            CfgJsonParser parser(text);
            if (parser.parse(parsed, parse_err) && parsed.kind == CfgJson::Kind::Object) {
                for (const auto& kv : parsed.obj) {
                    PeerRuntime* peer = find_peer_by_id_mut(kv.first);
                    if (!peer || kv.second.kind != CfgJson::Kind::Object) continue;
                    const std::int64_t ep = kv.second.get_i64("epoch", 0);
                    if (ep > 0) {
                        peer->accepted_epoch = static_cast<std::uint64_t>(ep);
                        peer->has_accepted_epoch = true;
                    }
                }
            }
        }
    }
    return true;
}

void NodeRuntime::request_stop() {
    stop_requested_ = 1;
}

int NodeRuntime::run() {
    if (!transport_.is_open()) {
        return 1;
    }
    // Emit initial timers right away (HELLO + reconciliation startup) so nodes announce promptly.
    handle_timers(unix_now_ms());

    while (!stop_requested_) {
        step(10);
    }

    transport_.close();
    Logger::instance().shutdown();
    return 0;
}

void NodeRuntime::step(int poll_timeout_ms) {
    const RecvResult recv = transport_.receive(poll_timeout_ms);
    const std::int64_t now_ms = unix_now_ms();

    if (recv.status == RecvStatus::Ok) {
        handle_incoming(recv, now_ms);
    } else if (recv.status == RecvStatus::Oversize) {
        recap::log(events::MSG_DROP,
                   "-",
                   "-",
                   "-",
                   0,
                   0,
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(boot_epoch_),
                   0,
                   false,
                   reasons::OVERSIZE,
                   "{}");
    }

    handle_timers(now_ms);
}

std::string NodeRuntime::compute_hmac_hex(const std::string& peer_id,
                                          const std::string& signed_bytes) const {
    if (hooks_.compute_hmac) {
        return hooks_.compute_hmac(peer_id, signed_bytes);
    }
    // The crypto module is the single HMAC implementation in the project
    // (src/crypto.cpp). The covered bytes are the JSON prefix only, decided in
    // section 5, and they are passed in by the caller.
    const std::vector<std::uint8_t> key(hmac_key_.begin(), hmac_key_.end());
    try {
        return crypto::hmac_sha256_hex(key, signed_bytes);
    } catch (const std::exception&) {
        return std::string();  // same as an HMAC that cannot be produced: the frame is not sent
    }
}

bool NodeRuntime::verify_hmac_hex(const std::string& peer_id,
                                  const std::string& signed_bytes,
                                  const std::string& mac_hex) const {
    if (hooks_.verify_hmac) {
        return hooks_.verify_hmac(peer_id, signed_bytes, mac_hex);
    }
    if (!MessageCodec::is_valid_hmac_hex(mac_hex)) return false;
    // Same module, same bytes, constant-time compare inside the module.
    const std::vector<std::uint8_t> key(hmac_key_.begin(), hmac_key_.end());
    try {
        return crypto::verify_hmac_sha256_hex(key, signed_bytes, mac_hex);
    } catch (const std::exception&) {
        return false;
    }
}

bool NodeRuntime::send_message(const std::string& peer_id, Message msg,
                               const std::string& log_reason, bool log_ok) {
    PeerRuntime* peer = find_peer_by_id_mut(peer_id);
    if (!peer) return false;

    msg.src = config_.node_id;
    msg.dst = peer_id;
    msg.tx = next_tx_++;
    if (msg.type == MessageType::HELLO || msg.type == MessageType::REJOIN_ANNOUNCE ||
        msg.type == MessageType::EPOCH_PROOF || msg.type == MessageType::REJOIN_ACK ||
        msg.type == MessageType::REJOIN_CONFIRM || msg.type == MessageType::REJOIN_READY) {
        msg.boot_epoch = boot_epoch_;
    } else if (msg.type == MessageType::DATA && msg.boot_epoch == 0) {
        msg.boot_epoch = boot_epoch_;
    }
    if (msg.type == MessageType::DATA && msg.link_sequence == 0) {
        msg.link_sequence = peer->next_link_seq++;
    }
    if (msg.type == MessageType::HELLO || msg.type == MessageType::REJOIN_ANNOUNCE) {
        msg.ts = unix_now_ms();
    }

    std::string prefix;
    std::string err;
    if (!MessageCodec::encode_prefix(msg, prefix, err)) {
        return false;
    }

    // PROJECT DECISION (section 5, 2026-12-15): the HMAC covers the JSON prefix
    // only, not the 0x1F separator. The receiver uses RawFrame::signed_bytes,
    // which MessageCodec::split_datagram fills with the same prefix, so signing
    // and verification cannot drift apart. Change it here and there, nowhere else.
    const std::string signed_bytes = prefix;
    const std::string hmac_hex = compute_hmac_hex(peer_id, signed_bytes);

    std::string frame;
    if (!MessageCodec::finalize_frame(prefix, hmac_hex, frame, err)) {
        return false;
    }

    if (!transport_.send_to(peer->config.host, peer->config.port, frame)) {
        return false;
    }

    const std::string pid = msg.packet_id.empty() ? std::string("-") : msg.packet_id;
    const std::int64_t expected_peer_epoch =
        peer->has_accepted_epoch ? static_cast<std::int64_t>(peer->accepted_epoch) : 0;

    recap::log(events::MSG_SEND,
               peer_id,
               to_string(msg.type),
               pid,
               static_cast<std::int64_t>(msg.tx),
               static_cast<std::int64_t>(boot_epoch_),
               expected_peer_epoch,
               static_cast<std::int64_t>(boot_epoch_),
               static_cast<std::int64_t>(msg.link_sequence),
               log_ok,
               log_reason,
               "{\"bytes\":" + std::to_string(frame.size()) + "}");
    return true;
}

void NodeRuntime::handle_incoming(const RecvResult& recv, std::int64_t now_ms) {
    last_recv_bytes_ = recv.data.size();

    // Stage 1: Split frame at 0x1F before trusting JSON contents.
    RawFrame raw_frame;
    std::string err;
    if (!MessageCodec::split_datagram(recv.data, raw_frame, err)) {
        recap::log(events::MSG_DROP,
                   "-",
                   "-",
                   "-",
                   0,
                   0,
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(boot_epoch_),
                   0,
                   false,
                   reasons::HMAC_FAIL,
                   "{}");
        return;
    }

    // Stage 2: Parse prefix only to resolve peer key / log context, WITHOUT trusting payload
    // until HMAC verification succeeds on exact received signed_bytes.
    Message msg;
    if (!MessageCodec::decode_prefix(raw_frame.json_prefix, msg, err)) {
        recap::log(events::MSG_DROP,
                   "-",
                   "-",
                   "-",
                   0,
                   0,
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(boot_epoch_),
                   0,
                   false,
                   reasons::INVALID_FRAME,
                   "{}");
        return;
    }

    // Stage 3: Authenticate direct neighbor by BOTH Node_ID (src) and peer host IP.
    PeerRuntime* peer = find_peer_by_id_mut(msg.src);
    if (!peer || msg.dst != config_.node_id ||
        (!peer->config.host.empty() && !recv.sender_ip.empty() && peer->config.host != recv.sender_ip)) {
        recap::log(events::MSG_DROP,
                   msg.src.empty() ? std::string("-") : msg.src,
                   to_string(msg.type),
                   msg.packet_id.empty() ? std::string("-") : msg.packet_id,
                   static_cast<std::int64_t>(msg.tx),
                   static_cast<std::int64_t>(msg.boot_epoch),
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(msg.link_sequence),
                   false,
                   reasons::UNKNOWN_PEER,
                   "{}");
        return;
    }

    // Stage 4: Verify HMAC-SHA-256 on exact received bytes (prefix + 0x1F) BEFORE using payload!
    if (!verify_hmac_hex(msg.src, raw_frame.signed_bytes, raw_frame.hmac_hex)) {
        recap::log(events::MSG_DROP,
                   msg.src,
                   to_string(msg.type),
                   msg.packet_id.empty() ? std::string("-") : msg.packet_id,
                   static_cast<std::int64_t>(msg.tx),
                   static_cast<std::int64_t>(msg.boot_epoch),
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(msg.link_sequence),
                   false,
                   reasons::HMAC_FAIL,
                   "{}");
        return;
    }

    // Stage 5: Check readiness rules for non-recovery messages.
    if (!is_recovery_message(msg.type) && !peer->rx_ready) {
        recap::log(events::MSG_DROP,
                   msg.src,
                   to_string(msg.type),
                   msg.packet_id.empty() ? std::string("-") : msg.packet_id,
                   static_cast<std::int64_t>(msg.tx),
                   static_cast<std::int64_t>(msg.boot_epoch),
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(msg.link_sequence),
                   false,
                   reasons::NOT_READY,
                   "{}");
        return;
    }

    // Stage 6: Epoch Fencing and Replay Protection check.
    if (hooks_.check_epoch_and_replay) {
        std::string drop_reason;
        if (!hooks_.check_epoch_and_replay(msg, drop_reason)) {
            recap::log(events::MSG_DROP,
                       msg.src,
                       to_string(msg.type),
                       msg.packet_id.empty() ? std::string("-") : msg.packet_id,
                       static_cast<std::int64_t>(msg.tx),
                       static_cast<std::int64_t>(msg.boot_epoch),
                       static_cast<std::int64_t>(boot_epoch_),
                       static_cast<std::int64_t>(boot_epoch_),
                       static_cast<std::int64_t>(msg.link_sequence),
                       false,
                       drop_reason.empty() ? reasons::EPOCH_MISMATCH : drop_reason,
                       "{}");
            return;
        }
    } else if (msg.type == MessageType::DATA && peer->has_accepted_epoch &&
               msg.boot_epoch > 0 && msg.boot_epoch != peer->accepted_epoch) {
        recap::log(events::MSG_DROP,
                   msg.src,
                   to_string(msg.type),
                   msg.packet_id.empty() ? std::string("-") : msg.packet_id,
                   static_cast<std::int64_t>(msg.tx),
                   static_cast<std::int64_t>(msg.boot_epoch),
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(msg.link_sequence),
                   false,
                   reasons::EPOCH_MISMATCH,
                   "{}");
        return;
    }

    // Stage 7 (contract section 7 REPLAY_WINDOW = 64): a frame whose sequence was
    // already seen inside the window, or that is older than the window, is a
    // replay. Checked before the message is acted on, in the same place as the
    // HMAC and epoch checks.
    const std::uint64_t window_max_before = peer->rx_seq_max;
    if (!replay_window_accept(*peer, msg.link_sequence)) {
        recap::log(events::MSG_DROP,
                   msg.src,
                   to_string(msg.type),
                   msg.packet_id.empty() ? std::string("-") : msg.packet_id,
                   static_cast<std::int64_t>(msg.tx),
                   static_cast<std::int64_t>(msg.boot_epoch),
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(msg.link_sequence),
                   false,
                   kReplayDropReason,
                   "{\"link_sequence\":" + std::to_string(msg.link_sequence) +
                       ",\"window_max\":" + std::to_string(window_max_before) +
                       ",\"window\":" + std::to_string(REPLAY_WINDOW) + "}");
        return;
    }

    peer->last_heard_ms = now_ms;
    handle_decoded_message(msg, peer->config.id, now_ms);
}

void NodeRuntime::handle_decoded_message(const Message& msg,
                                         const std::string& peer_id,
                                         std::int64_t now_ms) {
    PeerRuntime* peer = find_peer_by_id_mut(peer_id);
    if (!peer) return;

    const std::string pid = msg.packet_id.empty() ? std::string("-") : msg.packet_id;
    const std::int64_t sender_ep = static_cast<std::int64_t>(msg.boot_epoch);
    const std::int64_t curr_ep = static_cast<std::int64_t>(boot_epoch_);

    if (is_recovery_message(msg.type)) {
        if (hooks_.on_recovery_message && hooks_.on_recovery_message(msg, peer_id)) {
            update_node_state();
            sync_aodv_neighbors();
            return;
        }
        switch (msg.type) {
            case MessageType::REJOIN_ANNOUNCE:
                handle_rejoin_announce(msg, peer_id, now_ms);
                return;
            case MessageType::CHALLENGE:
                handle_challenge(msg, peer_id, now_ms);
                return;
            case MessageType::EPOCH_PROOF:
                handle_epoch_proof(msg, peer_id, now_ms);
                return;
            case MessageType::REJOIN_ACK:
                handle_rejoin_ack(msg, peer_id, now_ms);
                return;
            case MessageType::REJOIN_CONFIRM:
                handle_rejoin_confirm(msg, peer_id, now_ms);
                return;
            case MessageType::REJOIN_READY:
                handle_rejoin_ready(msg, peer_id, now_ms);
                return;
            case MessageType::EPOCH_NACK:
                recap::log(events::MSG_RECV,
                           peer_id,
                           "EPOCH_NACK",
                           "-",
                           static_cast<std::int64_t>(msg.tx),
                           sender_ep,
                           curr_ep,
                           curr_ep,
                           0,
                           false,
                           msg.reason.empty() ? reasons::STALE_EPOCH : msg.reason,
                           "{\"bytes\":" + std::to_string(last_recv_bytes_) +
                               ",\"current_epoch\":" + std::to_string(msg.current_epoch) + "}");
                return;
            default:
                break;
        }
        // Built-in minimal HELLO handling for Day-1/Day-2 readiness checks before
        // full Neighbor/Recovery modules are integrated.
        if (msg.type == MessageType::HELLO) {
            if (!peer->has_accepted_epoch && msg.boot_epoch >= BOOT_EPOCH_START) {
                peer->accepted_epoch = msg.boot_epoch;
                peer->has_accepted_epoch = true;
                replay_window_reset(*peer);  // section 8: the window belongs to one epoch
            }
            if (peer->has_accepted_epoch && msg.boot_epoch == peer->accepted_epoch) {
                // Section 9.6: after a restart, DATA exchange starts only once the
                // reconciliation handshake has finished (REJOIN_READY). A node that
                // came back with a new boot epoch is therefore not made READY by a
                // HELLO alone; a first boot still is, exactly as before.
                if (boot_epoch_ == BOOT_EPOCH_START || peer->state == NeighborState::READY) {
                    peer->state = NeighborState::READY;
                    peer->tx_ready = true;
                    peer->rx_ready = true;
                    update_node_state();
                    sync_aodv_neighbors();
                }
            }
            recap::log(events::MSG_RECV,
                       peer_id,
                       "HELLO",
                       "-",
                       static_cast<std::int64_t>(msg.tx),
                       sender_ep,
                       curr_ep,
                       curr_ep,
                       0,
                       true,
                       "",
                       "{\"bytes\":" + std::to_string(last_recv_bytes_) + "}");
            return;
        }
        recap::log(events::MSG_RECV,
                   peer_id,
                   to_string(msg.type),
                   pid,
                   static_cast<std::int64_t>(msg.tx),
                   sender_ep,
                   curr_ep,
                   curr_ep,
                   0,
                   true,
                   "",
                   "{\"bytes\":" + std::to_string(last_recv_bytes_) + "}");
        return;
    }

    switch (msg.type) {
        case MessageType::RREQ: {
            Rreq rreq;
            rreq.originator_id = msg.originator;
            rreq.originator_epoch = peer->has_accepted_epoch ? peer->accepted_epoch : msg.boot_epoch;
            rreq.rreq_id = msg.rreq_id;
            rreq.destination_id = msg.dest;
            rreq.destination_sequence = msg.dest_seq.value_or(0);
            rreq.hop_count = msg.hop_count;
            rreq.ttl = msg.ttl;
            aodv_.receive_rreq(rreq, peer_id, boot_epoch_);
            break;
        }
        case MessageType::RREP: {
            Rrep rrep;
            rrep.originator_id = msg.originator;
            rrep.destination_id = msg.dest;
            rrep.destination_sequence = msg.dest_seq.value_or(0);
            rrep.hop_count = msg.hop_count;
            aodv_.receive_rrep(rrep, peer_id);
            break;
        }
        case MessageType::RERR:
            if (hooks_.on_rerr_message) {
                hooks_.on_rerr_message(msg, peer_id);
            } else {
                handle_rerr_message(msg, peer_id, now_ms);
            }
            break;
        case MessageType::RERR_ACK:
            if (hooks_.on_rerr_message) {
                hooks_.on_rerr_message(msg, peer_id);
            } else {
                handle_rerr_ack_message(msg, peer_id, now_ms);
            }
            break;
        case MessageType::DATA:
            handle_data_message(msg, peer_id, now_ms);
            break;
        default:
            break;
    }
}

void NodeRuntime::handle_data_message(const Message& msg, const std::string& peer_id,
                                      std::int64_t now_ms) {
    if (hooks_.on_data_message) {
        hooks_.on_data_message(msg, peer_id);
        return;
    }

    const std::string pid = msg.packet_id.empty() ? std::string("-") : msg.packet_id;
    const std::int64_t sender_ep = static_cast<std::int64_t>(msg.boot_epoch);
    const std::int64_t curr_ep = static_cast<std::int64_t>(boot_epoch_);
    const std::string bytes_extra = "{\"bytes\":" + std::to_string(last_recv_bytes_);

    // The payload layout (the final destination travels inside app_payload) stays
    // in the one place that defines it. The forwarding decision itself lives in
    // src/data_forward.cpp: deliver, forward, TTL expired, no route, unaddressed.
    std::string final_dest;
    std::string body;
    const bool addressed = decode_app_payload(msg.app_payload, final_dest, body);

    const DataForwardDecision decision = data_forward_.on_receive_data(
        msg, addressed ? final_dest : std::string(), body.size(), now_ms);

    switch (decision.action) {
        case DataForwardDecision::Action::Deliver:
            recap::log(events::MSG_RECV,
                       peer_id,
                       "DATA",
                       pid,
                       static_cast<std::int64_t>(msg.tx),
                       sender_ep,
                       curr_ep,
                       curr_ep,
                       static_cast<std::int64_t>(msg.link_sequence),
                       true,
                       "",
                       bytes_extra + ",\"delivered\":true,\"payload_bytes\":" +
                           std::to_string(decision.payload_bytes) + "}");
            return;

        case DataForwardDecision::Action::DropTtlExpired:
            recap::log(events::MSG_DROP,
                       peer_id,
                       "DATA",
                       pid,
                       static_cast<std::int64_t>(msg.tx),
                       sender_ep,
                       curr_ep,
                       curr_ep,
                       static_cast<std::int64_t>(msg.link_sequence),
                       false,
                       reasons::TTL_EXPIRED,
                       bytes_extra + ",\"final_dest\":\"" + decision.final_dest + "\"}");
            return;

        case DataForwardDecision::Action::NoRoute:
            // Discovery has been requested; the packet itself is not queued in this
            // build and the contract defines no MSG_DROP reason for "no route", so
            // it is recorded as received and not forwarded.
            recap::log(events::MSG_RECV,
                       peer_id,
                       "DATA",
                       pid,
                       static_cast<std::int64_t>(msg.tx),
                       sender_ep,
                       curr_ep,
                       curr_ep,
                       static_cast<std::int64_t>(msg.link_sequence),
                       true,
                       "",
                       bytes_extra + ",\"delivered\":false,\"forwarded_to\":null,\"final_dest\":\"" +
                           decision.final_dest + "\"}");
            return;

        case DataForwardDecision::Action::Forward:
            recap::log(events::MSG_RECV,
                       peer_id,
                       "DATA",
                       pid,
                       static_cast<std::int64_t>(msg.tx),
                       sender_ep,
                       curr_ep,
                       curr_ep,
                       static_cast<std::int64_t>(msg.link_sequence),
                       true,
                       "",
                       bytes_extra + ",\"delivered\":false,\"forwarded_to\":\"" + decision.next_hop +
                           "\",\"final_dest\":\"" + decision.final_dest + "\"}");
            // One frame per hop: send_message stamps this node's epoch and the
            // per-hop link_sequence.
            send_message(decision.next_hop, decision.outbound);
            return;

        case DataForwardDecision::Action::Unaddressed:
            recap::log(events::MSG_RECV,
                       peer_id,
                       "DATA",
                       pid,
                       static_cast<std::int64_t>(msg.tx),
                       sender_ep,
                       curr_ep,
                       curr_ep,
                       static_cast<std::int64_t>(msg.link_sequence),
                       true,
                       "",
                       bytes_extra + ",\"delivered\":false,\"forwarded_to\":null}");
            return;
    }
}

void NodeRuntime::handle_rerr_message(const Message& msg, const std::string& peer_id,
                                      std::int64_t /*now_ms*/) {
    const std::string pid = msg.packet_id.empty() ? std::string("-") : msg.packet_id;
    const std::int64_t sender_ep = static_cast<std::int64_t>(msg.boot_epoch);
    const std::int64_t curr_ep = static_cast<std::int64_t>(boot_epoch_);

    // Contract section 10: the neighbour declares this destination unreachable
    // through it, so only the route that runs through that neighbour dies and the
    // next lookup starts a fresh discovery.
    const bool dropped = aodv_.drop_route_via(peer_id, msg.unreachable);
    recap::log(events::MSG_RECV,
               peer_id,
               "RERR",
               pid,
               static_cast<std::int64_t>(msg.tx),
               sender_ep,
               curr_ep,
               curr_ep,
               0,
               true,
               "",
               "{\"bytes\":" + std::to_string(last_recv_bytes_) + ",\"unreachable\":\"" +
                   msg.unreachable + "\",\"route_dropped\":" + (dropped ? "true" : "false") +
                   ",\"precursors\":" + std::to_string(msg.precursors.size()) + "}");

    // Section 6: RERR_ACK is what stops the sender's retries.
    Message ack;
    ack.type = MessageType::RERR_ACK;
    ack.rerr_id = msg.rerr_id;
    send_message(peer_id, std::move(ack));
}

void NodeRuntime::handle_rerr_ack_message(const Message& msg, const std::string& peer_id,
                                          std::int64_t /*now_ms*/) {
    const std::string pid = msg.packet_id.empty() ? std::string("-") : msg.packet_id;
    const std::int64_t sender_ep = static_cast<std::int64_t>(msg.boot_epoch);
    const std::int64_t curr_ep = static_cast<std::int64_t>(boot_epoch_);

    // Contract section 10: an ACK stops the retries for that RERR towards that
    // neighbour. A duplicate ACK changes nothing.
    const bool stopped = rerr_outbox_.on_ack(msg.rerr_id, peer_id);
    recap::log(events::MSG_RECV,
               peer_id,
               "RERR_ACK",
               pid,
               static_cast<std::int64_t>(msg.tx),
               sender_ep,
               curr_ep,
               curr_ep,
               0,
               true,
               "",
               "{\"bytes\":" + std::to_string(last_recv_bytes_) + ",\"retry_stopped\":" +
                   (stopped ? "true" : "false") + "}");
}

// ---------------------------------------------------------------------------
// Reconciliation (contract section 9) and epoch adoption (section 10).
// The wire messages, their fields and their order are the ones in the contract;
// no new message type is added. The only contract-level choice is the proof
// recipe, defined in one place at proof_hex().
// ---------------------------------------------------------------------------

std::string NodeRuntime::proof_hex(const std::string& nonce, std::uint64_t epoch) const {
    // Same recipe as the module's make_epoch_proof: HMAC(key, nonce || decimal
    // epoch). The module is the single implementation.
    const std::vector<std::uint8_t> key(hmac_key_.begin(), hmac_key_.end());
    try {
        return crypto::make_epoch_proof(key, nonce, epoch);
    } catch (const std::exception&) {
        return std::string();
    }
}

// CONTRACT CHOICE (section 9.5/9.6) - the second and last choice, one place.
//
// Section 9.5 says the neighbour answers REJOIN_ACK "with transaction_id", but the
// binding message catalog in section 6 gives REJOIN_ACK exactly two fields,
// boot_epoch and accepted_epoch, so adding a field would change the catalog. Both
// sides therefore derive the transaction id from the challenge instead:
// transaction_id = HMAC(key, nonce || boot_epoch || ":tx"), 16 hex characters.
// The neighbour records it when it adopts the epoch, the returning node derives
// the same value from the nonce it was challenged with, and REJOIN_CONFIRM
// carries it back (section 9.6/9.7 unchanged). Change the recipe here only.
std::string NodeRuntime::transaction_id_for(const std::string& nonce, std::uint64_t epoch) const {
    const std::vector<std::uint8_t> key(hmac_key_.begin(), hmac_key_.end());
    try {
        return crypto::hmac_sha256_hex(key, nonce + std::to_string(epoch) + ":tx").substr(0, 16);
    } catch (const std::exception&) {
        return std::string();
    }
}

bool NodeRuntime::persist_peer_epochs() {
    if (config_.peer_epoch_file.empty()) return true;
    std::string doc = "{";
    bool first = true;
    for (const auto& pid : peer_order_) {
        const PeerRuntime& p = peers_.at(pid);
        if (!p.has_accepted_epoch) continue;
        if (!first) doc += ",";
        first = false;
        doc += "\"" + pid + "\": {\"epoch\": " + std::to_string(p.accepted_epoch) +
               ", \"tx_id\": \"" + p.tx_id + "\"}";
    }
    doc += "}\n";
    return write_file_atomic_text(config_.peer_epoch_file, doc);
}

void NodeRuntime::replay_window_reset(PeerRuntime& peer) {
    // Section 8: adopting a new epoch for a neighbour zeroes the replay window in
    // that direction, because the sequence numbers belong to one epoch.
    peer.rx_seq_max = 0;
    peer.rx_seq_bitmap = 0;
}

bool NodeRuntime::replay_window_accept(PeerRuntime& peer, std::uint64_t link_sequence) {
    // Frames that carry no sequence number (everything except DATA, section 6) are
    // not windowed.
    if (link_sequence == 0) return true;

    if (peer.rx_seq_max == 0) {  // first frame of this epoch
        peer.rx_seq_max = link_sequence;
        peer.rx_seq_bitmap = 1;
        return true;
    }
    if (link_sequence > peer.rx_seq_max) {
        const std::uint64_t advance = link_sequence - peer.rx_seq_max;
        peer.rx_seq_bitmap =
            (advance >= REPLAY_WINDOW) ? 0 : (peer.rx_seq_bitmap << advance);
        peer.rx_seq_bitmap |= 1;  // bit 0 is the newest sequence
        peer.rx_seq_max = link_sequence;
        return true;
    }
    const std::uint64_t behind = peer.rx_seq_max - link_sequence;
    if (behind >= REPLAY_WINDOW) return false;  // older than the window: cannot be checked
    const std::uint64_t bit = std::uint64_t{1} << behind;
    if ((peer.rx_seq_bitmap & bit) != 0) return false;  // already seen inside the window
    peer.rx_seq_bitmap |= bit;
    return true;
}

void NodeRuntime::mark_peer_ready(PeerRuntime& peer) {
    // Recovery finished for this neighbour: if the generator is in sustained-load
    // mode, start a fresh burst now instead of waiting for the next repeat, so the
    // recovery time measured in section 12 scenario 2 is the protocol's, not the
    // generator's pause.
    if (config_.test_traffic.repeat_interval_ms > 0) {
        data_packets_sent_ = 0;
        last_data_sent_ms_ = 0;
    }
    peer.state = NeighborState::READY;
    peer.tx_ready = true;
    peer.rx_ready = true;
    peer.announce_attempts = RECONCILE_ATTEMPTS;
    update_node_state();
    sync_aodv_neighbors();
}

void NodeRuntime::send_epoch_nack(const std::string& peer_id, const std::string& reason) {
    PeerRuntime* peer = find_peer_by_id_mut(peer_id);
    if (!peer) return;
    Message nack;
    nack.type = MessageType::EPOCH_NACK;
    nack.reason = reason;
    nack.current_epoch = peer->has_accepted_epoch ? peer->accepted_epoch : boot_epoch_;
    nack.boot_epoch = boot_epoch_;
    // A refusal is logged as result=FAIL with its contract reason (section 6).
    send_message(peer_id, std::move(nack), reason, false);
}

void NodeRuntime::handle_rejoin_announce(const Message& msg, const std::string& peer_id,
                                         std::int64_t now_ms) {
    PeerRuntime* peer = find_peer_by_id_mut(peer_id);
    if (!peer) return;
    const std::int64_t curr_ep = static_cast<std::int64_t>(boot_epoch_);
    recap::log(events::MSG_RECV,
               peer_id,
               "REJOIN_ANNOUNCE",
               "-",
               static_cast<std::int64_t>(msg.tx),
               static_cast<std::int64_t>(msg.boot_epoch),
               curr_ep,
               curr_ep,
               0,
               true,
               "",
               "{\"bytes\":" + std::to_string(last_recv_bytes_) + "}");

    // Section 9.2: a neighbour that is behind the announced epoch answers with a
    // fresh challenge. A claim older than the epoch already committed is refused.
    if (peer->has_accepted_epoch && msg.boot_epoch < peer->accepted_epoch) {
        send_epoch_nack(peer_id, reasons::STALE_EPOCH);
        return;
    }
    if (peer->has_accepted_epoch && msg.boot_epoch == peer->accepted_epoch &&
        peer->state == NeighborState::READY) {
        // Already reconciled at this epoch: re-confirm the saved result and do
        // not run the transaction again (section 9.7).
        Message ready;
        ready.type = MessageType::REJOIN_READY;
        ready.boot_epoch = boot_epoch_;
        send_message(peer_id, std::move(ready));
        return;
    }
    peer->pending_nonce = random_hex(16);
    peer->challenge_sent_ms = now_ms;
    Message challenge;
    challenge.type = MessageType::CHALLENGE;
    challenge.challenge_nonce = peer->pending_nonce;
    send_message(peer_id, std::move(challenge));
}

void NodeRuntime::handle_challenge(const Message& msg, const std::string& peer_id,
                                   std::int64_t /*now_ms*/) {
    const std::int64_t curr_ep = static_cast<std::int64_t>(boot_epoch_);
    recap::log(events::MSG_RECV,
               peer_id,
               "CHALLENGE",
               "-",
               static_cast<std::int64_t>(msg.tx),
               static_cast<std::int64_t>(msg.boot_epoch),
               curr_ep,
               curr_ep,
               0,
               true,
               "",
               "{\"bytes\":" + std::to_string(last_recv_bytes_) + "}");
    // Section 9.3: the returning node proves its own boot epoch over that nonce.
    if (PeerRuntime* peer = find_peer_by_id_mut(peer_id)) {
        peer->my_tx_id = transaction_id_for(msg.challenge_nonce, boot_epoch_);
    }
    Message proof;
    proof.type = MessageType::EPOCH_PROOF;
    proof.boot_epoch = boot_epoch_;
    proof.challenge_nonce = msg.challenge_nonce;
    proof.proof = proof_hex(msg.challenge_nonce, boot_epoch_);
    send_message(peer_id, std::move(proof));
}

void NodeRuntime::handle_epoch_proof(const Message& msg, const std::string& peer_id,
                                     std::int64_t now_ms) {
    PeerRuntime* peer = find_peer_by_id_mut(peer_id);
    if (!peer) return;
    const std::int64_t curr_ep = static_cast<std::int64_t>(boot_epoch_);
    recap::log(events::MSG_RECV,
               peer_id,
               "EPOCH_PROOF",
               "-",
               static_cast<std::int64_t>(msg.tx),
               static_cast<std::int64_t>(msg.boot_epoch),
               curr_ep,
               curr_ep,
               0,
               true,
               "",
               "{\"bytes\":" + std::to_string(last_recv_bytes_) + "}");

    // Section 9.4: same nonce, valid signature, epoch greater than committed.
    std::string reason;
    if (peer->pending_nonce.empty() || msg.challenge_nonce != peer->pending_nonce) {
        reason = reasons::REPLAY;  // no challenge of ours is outstanding for this nonce
    } else {
        const std::string expected = proof_hex(msg.challenge_nonce, msg.boot_epoch);
        if (expected.size() != msg.proof.size() ||
            CRYPTO_memcmp(expected.data(), msg.proof.data(), expected.size()) != 0) {
            reason = reasons::STALE_EPOCH;
        } else if (peer->has_accepted_epoch && msg.boot_epoch < peer->accepted_epoch) {
            reason = reasons::STALE_EPOCH;
        }
    }
    if (!reason.empty()) {
        send_epoch_nack(peer_id, reason);
        return;
    }

    // GBRC order (section 10): verify -> persist -> invalidate -> send. The
    // transaction itself lives in src/gbrc.cpp; any failure leaves everything as
    // it was and no ACK goes out.
    const std::uint64_t previous_epoch = peer->has_accepted_epoch ? peer->accepted_epoch : 0;
    peer->accepted_epoch = msg.boot_epoch;
    peer->has_accepted_epoch = true;
    peer->tx_id = transaction_id_for(msg.challenge_nonce, msg.boot_epoch);
    peer->rejoin_confirmed = false;
    peer->pending_nonce.clear();

    // Who a RERR about a dead route is owed to: every neighbour that is READY now,
    // except the peer whose epoch is being committed. Section 10 says precursors;
    // this build keeps no precursor list, so these are the neighbours told.
    std::vector<std::string> rerr_neighbours;
    for (const auto& other_id : peer_order_) {
        const PeerRuntime& other = peers_.at(other_id);
        if (other_id == peer_id) continue;
        if (other.state == NeighborState::READY && other.tx_ready && other.rx_ready) {
            rerr_neighbours.push_back(other_id);
        }
    }

    GbrcSteps steps;
    steps.persist = [this]() { return persist_peer_epochs(); };
    steps.invalidate = [this](const std::string& next_hop) {
        std::vector<InvalidatedRoute> dead;
        for (const auto& destination : aodv_.invalidate_routes_via(next_hop)) {
            dead.emplace_back(destination, aodv_.route_seq_hint(destination).value_or(0));
        }
        return dead;
    };
    const GbrcOutcome outcome = gbrc_commit(steps, rerr_outbox_, peer_id, rerr_neighbours, now_ms);
    if (!outcome.committed) {
        peer->accepted_epoch = previous_epoch;
        peer->has_accepted_epoch = previous_epoch != 0;
        return;  // nothing changed, no ACK: the transaction did not happen
    }
    // Section 8: the new epoch gets a fresh replay window in that direction.
    replay_window_reset(*peer);
    peer->state = NeighborState::PENDING;
    peer->tx_ready = false;
    peer->rx_ready = false;
    update_node_state();
    sync_aodv_neighbors();

    Message ack;
    ack.type = MessageType::REJOIN_ACK;
    ack.boot_epoch = boot_epoch_;
    ack.accepted_epoch = peer->accepted_epoch;
    ack.transaction_id = peer->tx_id;
    send_message(peer_id, std::move(ack));
}

void NodeRuntime::handle_rejoin_ack(const Message& msg, const std::string& peer_id,
                                    std::int64_t /*now_ms*/) {
    const std::int64_t curr_ep = static_cast<std::int64_t>(boot_epoch_);
    recap::log(events::MSG_RECV,
               peer_id,
               "REJOIN_ACK",
               "-",
               static_cast<std::int64_t>(msg.tx),
               static_cast<std::int64_t>(msg.boot_epoch),
               curr_ep,
               curr_ep,
               0,
               true,
               "",
               "{\"bytes\":" + std::to_string(last_recv_bytes_) + "}");
    // Section 9.6: keep the transaction id and confirm it. The id is derived from
    // the challenge (see transaction_id_for), so REJOIN_ACK needs no extra field.
    PeerRuntime* peer = find_peer_by_id_mut(peer_id);
    if (!peer) return;
    Message confirm;
    confirm.type = MessageType::REJOIN_CONFIRM;
    confirm.boot_epoch = boot_epoch_;
    confirm.transaction_id = peer->my_tx_id;
    send_message(peer_id, std::move(confirm));
}

void NodeRuntime::handle_rejoin_confirm(const Message& msg, const std::string& peer_id,
                                        std::int64_t /*now_ms*/) {
    PeerRuntime* peer = find_peer_by_id_mut(peer_id);
    if (!peer) return;
    const std::int64_t curr_ep = static_cast<std::int64_t>(boot_epoch_);
    recap::log(events::MSG_RECV,
               peer_id,
               "REJOIN_CONFIRM",
               "-",
               static_cast<std::int64_t>(msg.tx),
               static_cast<std::int64_t>(msg.boot_epoch),
               curr_ep,
               curr_ep,
               0,
               true,
               "",
               "{\"bytes\":" + std::to_string(last_recv_bytes_) + "}");

    Message ready;
    ready.type = MessageType::REJOIN_READY;
    ready.boot_epoch = boot_epoch_;
    if (!peer->tx_id.empty() && msg.transaction_id == peer->tx_id) {
        peer->rejoin_confirmed = true;
        mark_peer_ready(*peer);
        send_message(peer_id, std::move(ready));
    } else if (peer->rejoin_confirmed) {
        // A repeated CONFIRM with the saved transaction: re-send the saved
        // result, do not execute anything again (section 9.7).
        send_message(peer_id, std::move(ready));
    } else {
        send_epoch_nack(peer_id, reasons::REPLAY);
    }
}

void NodeRuntime::handle_rejoin_ready(const Message& msg, const std::string& peer_id,
                                      std::int64_t /*now_ms*/) {
    PeerRuntime* peer = find_peer_by_id_mut(peer_id);
    if (!peer) return;
    const std::int64_t curr_ep = static_cast<std::int64_t>(boot_epoch_);
    recap::log(events::MSG_RECV,
               peer_id,
               "REJOIN_READY",
               "-",
               static_cast<std::int64_t>(msg.tx),
               static_cast<std::int64_t>(msg.boot_epoch),
               curr_ep,
               curr_ep,
               0,
               true,
               "",
               "{\"bytes\":" + std::to_string(last_recv_bytes_) + "}");
    mark_peer_ready(*peer);
}

void NodeRuntime::handle_timers(std::int64_t now_ms) {
    for (const auto& pid : peer_order_) {
        PeerRuntime& peer = peers_.at(pid);

        // Section 9.1: a node that came back with a new boot epoch announces itself
        // until the neighbour has adopted it (at most RECONCILE_ATTEMPTS times,
        // RECONCILE_STEP_MS apart). On a first boot nothing is announced: HELLO
        // enrols the link, exactly as before.
        // Only a node that itself restarted announces: its own boot_epoch moved.
        const bool came_back = boot_epoch_ > BOOT_EPOCH_START;
        if (came_back && peer.state != NeighborState::READY &&
            peer.announce_attempts < RECONCILE_ATTEMPTS &&
            (peer.last_announce_ms == 0 || (now_ms - peer.last_announce_ms) >= RECONCILE_STEP_MS)) {
            Message announce;
            announce.type = MessageType::REJOIN_ANNOUNCE;
            announce.boot_epoch = boot_epoch_;
            announce.ts = now_ms;
            if (send_message(pid, std::move(announce))) {
                ++peer.announce_attempts;
                peer.last_announce_ms = now_ms;
            }
        }

        if (peer.last_hello_sent_ms == 0 || (now_ms - peer.last_hello_sent_ms) >= HELLO_INTERVAL_MS) {
            Message hello;
            hello.type = MessageType::HELLO;
            hello.dst = pid;
            hello.boot_epoch = boot_epoch_;
            hello.ts = now_ms;
            send_message(pid, std::move(hello));
            peer.last_hello_sent_ms = now_ms;
        }

        if (peer.state == NeighborState::READY && peer.last_heard_ms > 0 &&
            (now_ms - peer.last_heard_ms) >= NEIGHBOR_TIMEOUT_MS) {
            peer.state = NeighborState::UNAVAILABLE;
            peer.tx_ready = false;
            peer.rx_ready = false;
            update_node_state();
            sync_aodv_neighbors();
        }
    }

    // Contract section 10: the RERR outbox. One RERR per affected destination per
    // neighbour, retried on RERR_RETRY_MS until a RERR_ACK stops it.
    for (const RerrEntry& entry : rerr_outbox_.ready(now_ms)) {
        Message rerr;
        rerr.type = MessageType::RERR;
        rerr.rerr_id = entry.rerr_id;
        rerr.unreachable = entry.destination;
        rerr.dest_seq = entry.dest_seq;
        rerr.precursors = entry.precursors;
        if (send_message(entry.neighbour, std::move(rerr))) {
            rerr_outbox_.mark_sent(entry, now_ms);
        }
    }
    for (const RerrEntry& entry : rerr_outbox_.reap(now_ms)) {
        // Section 10: after the three attempts RETRY_PENDING is logged and the
        // dead route stays out of the table.
        recap::log(events::RETRY_PENDING,
                   entry.neighbour,
                   "RERR",
                   entry.rerr_id,
                   0,
                   static_cast<std::int64_t>(boot_epoch_),
                   0,
                   static_cast<std::int64_t>(boot_epoch_),
                   0,
                   false,
                   "",
                   "{\"attempts\":" + std::to_string(entry.attempts) + ",\"unreachable\":\"" +
                       entry.destination + "\"}");
    }

    if (hooks_.on_tick) {
        hooks_.on_tick(now_ms);
    }

    // Optional traffic generator when configured (e.g., config/node_A.json).
    // Sends exactly test_traffic.count DATA packets, then stops (section 12).
    // Sustained-load mode: after a burst of `count` packets, wait
    // repeat_interval_ms and start another burst, so the restart scenarios have
    // traffic to measure. 0 keeps the single burst of section 12 scenario 1.
    if (config_.test_traffic.enabled && config_.test_traffic.repeat_interval_ms > 0 &&
        data_packets_sent_ >= config_.test_traffic.count && last_data_sent_ms_ > 0 &&
        (now_ms - last_data_sent_ms_) >= config_.test_traffic.repeat_interval_ms) {
        data_packets_sent_ = 0;
    }
    const bool traffic_state_ok = (state_ == NodeState::ACTIVE || state_ == NodeState::DEGRADED);
    if (config_.test_traffic.enabled && traffic_state_ok && first_active_ms_ == 0) {
        first_active_ms_ = now_ms;
    }
    // Generator settling rule: this node is ACTIVE as soon as it has heard its own
    // neighbours, which can be before those neighbours have heard each other. One
    // HELLO interval of grace means the first route discovery is not thrown away
    // and the shortest path is the one that answers (HELLO is the only way a
    // neighbour learns its other links). This is the test generator, not protocol.
    const bool settled = first_active_ms_ != 0 && (now_ms - first_active_ms_) >= HELLO_INTERVAL_MS;
    if (config_.test_traffic.enabled && settled && data_packets_sent_ < config_.test_traffic.count &&
        traffic_state_ok) {
        const auto route = aodv_.find_route(config_.test_traffic.dest);
        if (!route) {
            traffic_next_hop_.clear();
            traffic_route_since_ms_ = 0;
            if (last_rreq_sent_ms_ == 0 || (now_ms - last_rreq_sent_ms_) >= RREP_WAIT_MS) {
                aodv_.start_route_discovery(
                    config_.test_traffic.dest, own_dest_seq_, boot_epoch_, next_rreq_id_++);
                last_rreq_sent_ms_ = now_ms;
            }
        } else if (route->next_hop != traffic_next_hop_) {
            // A new or changed route: give a better RREP the chance to land first.
            traffic_next_hop_ = route->next_hop;
            traffic_route_since_ms_ = now_ms;
        } else if ((now_ms - traffic_route_since_ms_) >= config_.test_traffic.interval_ms &&
                   (last_data_sent_ms_ == 0 ||
                    (now_ms - last_data_sent_ms_) >= config_.test_traffic.interval_ms)) {
            Message data;
            data.type = MessageType::DATA;
            data.packet_id = config_.node_id + "-" + std::to_string(boot_epoch_) + "-" +
                             std::to_string(next_packet_num_++);
            data.ttl = RREQ_TTL;
            // The final destination goes inside the payload (see the PROVISIONAL
            // DECISION block above); the frame's dst is only the next hop.
            data.app_payload = encode_app_payload(config_.test_traffic.dest, "ping");
            data.boot_epoch = boot_epoch_;
            if (send_message(route->next_hop, std::move(data))) {
                ++data_packets_sent_;
            }
            last_data_sent_ms_ = now_ms;
        }
    }
}

void NodeRuntime::update_node_state() {
    if (state_ == NodeState::RECOVERY_LOCKED) return;

    std::size_t ready_count = 0;
    for (const auto& pid : peer_order_) {
        const auto& p = peers_.at(pid);
        if (p.state == NeighborState::READY && p.tx_ready && p.rx_ready) {
            ++ready_count;
        }
    }
    if (ready_count == 0) {
        state_ = NodeState::REJOINING;
    } else if (ready_count < peers_.size()) {
        state_ = NodeState::DEGRADED;
    } else {
        state_ = NodeState::ACTIVE;
    }
    if (ready_count > 0 && state_ == NodeState::DEGRADED) {
        // Active forwarding remains allowed across READY neighbors (contract section 7.1).
    }
}

void NodeRuntime::sync_aodv_neighbors() {
    std::vector<Neighbor> list;
    list.reserve(peer_order_.size());
    for (const auto& pid : peer_order_) {
        const auto& p = peers_.at(pid);
        list.push_back(Neighbor{pid, p.state == NeighborState::READY && p.tx_ready && p.rx_ready});
    }
    aodv_.set_neighbors(list);
}

const PeerRuntime* NodeRuntime::find_peer_by_id(const std::string& id) const {
    const auto it = peers_.find(id);
    return it == peers_.end() ? nullptr : &it->second;
}

PeerRuntime* NodeRuntime::find_peer_by_id_mut(const std::string& id) {
    const auto it = peers_.find(id);
    return it == peers_.end() ? nullptr : &it->second;
}

}  // namespace recap
