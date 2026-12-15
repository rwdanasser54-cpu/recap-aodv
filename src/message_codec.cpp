#include "recap/message_codec.hpp"

#include <cctype>
#include <limits>
#include <utility>
#include <vector>

namespace recap {
namespace {

// Escapes string as compact UTF-8 JSON literal.
std::string json_quote(const std::string& in) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(in.size() + 4);
    out.push_back('"');
    for (unsigned char c : in) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    out += "\\u00";
                    out.push_back(kHex[(c >> 4) & 0x0F]);
                    out.push_back(kHex[c & 0x0F]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
    return out;
}

// Strict ordered JSON parser for flat canonical frames (plus string arrays for precursors).
enum class JsonKind { Null, Bool, Int, String, Array };

struct JsonVal {
    JsonKind kind = JsonKind::Null;
    bool b = false;
    std::int64_t i = 0;
    std::string s;
    std::vector<std::string> arr;
};

struct OrderedField {
    std::string key;
    JsonVal val;
};

class StrictJsonObjectParser {
public:
    explicit StrictJsonObjectParser(const std::string& text) : src_(text) {}

    bool parse(std::vector<OrderedField>& out, std::string& error) {
        pos_ = 0;
        if (!expect('{', error)) return false;
        if (peek() == '}') {
            ++pos_;
            error = "empty JSON object";
            return false;
        }
        while (true) {
            std::string key;
            if (!parse_string(key, error)) return false;
            if (!expect(':', error)) return false;
            JsonVal val;
            if (!parse_value(val, error)) return false;
            out.push_back(OrderedField{std::move(key), std::move(val)});
            if (pos_ >= src_.size()) {
                error = "unterminated JSON object";
                return false;
            }
            if (src_[pos_] == '}') {
                ++pos_;
                break;
            }
            if (src_[pos_] != ',') {
                error = "expected ',' or '}' in JSON object";
                return false;
            }
            ++pos_;
        }
        if (pos_ != src_.size()) {
            error = "trailing bytes or whitespace after JSON object";
            return false;
        }
        return true;
    }

private:
    char peek() const { return pos_ < src_.size() ? src_[pos_] : '\0'; }

    bool expect(char c, std::string& error) {
        if (pos_ >= src_.size() || src_[pos_] != c) {
            error = std::string("expected '") + c + "'";
            return false;
        }
        ++pos_;
        return true;
    }

    bool parse_string(std::string& out, std::string& error) {
        if (!expect('"', error)) return false;
        out.clear();
        while (pos_ < src_.size()) {
            const unsigned char c = static_cast<unsigned char>(src_[pos_++]);
            if (c == '"') return true;
            if (c == '\x1f' || c < 0x20) {
                error = "unescaped control byte in JSON string";
                return false;
            }
            if (c != '\\') {
                out.push_back(static_cast<char>(c));
                continue;
            }
            if (pos_ >= src_.size()) {
                error = "unterminated escape in JSON string";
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
                case 'u': {
                    if (pos_ + 4 > src_.size()) {
                        error = "truncated \\u escape";
                        return false;
                    }
                    std::uint32_t cp = 0;
                    for (int k = 0; k < 4; ++k) {
                        const char h = src_[pos_++];
                        cp <<= 4;
                        if (h >= '0' && h <= '9') cp |= static_cast<std::uint32_t>(h - '0');
                        else if (h >= 'a' && h <= 'f') cp |= static_cast<std::uint32_t>(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') cp |= static_cast<std::uint32_t>(h - 'A' + 10);
                        else {
                            error = "invalid hex in \\u escape";
                            return false;
                        }
                    }
                    if (cp < 0x80) {
                        out.push_back(static_cast<char>(cp));
                    } else if (cp < 0x800) {
                        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    } else {
                        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    }
                    break;
                }
                default:
                    error = "unsupported JSON escape";
                    return false;
            }
        }
        error = "unterminated JSON string";
        return false;
    }

    bool parse_int(std::int64_t& out, std::string& error) {
        const std::size_t start = pos_;
        bool neg = false;
        if (pos_ < src_.size() && src_[pos_] == '-') {
            neg = true;
            ++pos_;
        }
        if (pos_ >= src_.size() || !std::isdigit(static_cast<unsigned char>(src_[pos_]))) {
            error = "invalid integer token";
            return false;
        }
        if (src_[pos_] == '0' && pos_ + 1 < src_.size() &&
            std::isdigit(static_cast<unsigned char>(src_[pos_ + 1]))) {
            error = "leading zero in integer";
            return false;
        }
        std::uint64_t acc = 0;
        while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_]))) {
            const std::uint64_t digit = static_cast<std::uint64_t>(src_[pos_++] - '0');
            if (acc > (static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) - digit) / 10) {
                error = "integer overflow";
                return false;
            }
            acc = acc * 10 + digit;
        }
        if (pos_ < src_.size() && (src_[pos_] == '.' || src_[pos_] == 'e' || src_[pos_] == 'E')) {
            error = "floating point numbers not permitted in wire frame";
            return false;
        }
        (void)start;
        out = neg ? -static_cast<std::int64_t>(acc) : static_cast<std::int64_t>(acc);
        return true;
    }

    bool parse_value(JsonVal& val, std::string& error) {
        if (pos_ >= src_.size()) {
            error = "unexpected end of JSON";
            return false;
        }
        const char c = src_[pos_];
        if (c == '"') {
            val.kind = JsonKind::String;
            return parse_string(val.s, error);
        }
        if (c == 'n' && src_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            val.kind = JsonKind::Null;
            return true;
        }
        if (c == 't' && src_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            val.kind = JsonKind::Bool;
            val.b = true;
            return true;
        }
        if (c == 'f' && src_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            val.kind = JsonKind::Bool;
            val.b = false;
            return true;
        }
        if (c == '[') {
            val.kind = JsonKind::Array;
            ++pos_;
            if (peek() == ']') {
                ++pos_;
                return true;
            }
            while (true) {
                std::string elem;
                if (!parse_string(elem, error)) {
                    error = "expected string element in array";
                    return false;
                }
                val.arr.push_back(std::move(elem));
                if (pos_ >= src_.size()) {
                    error = "unterminated array";
                    return false;
                }
                if (src_[pos_] == ']') {
                    ++pos_;
                    return true;
                }
                if (src_[pos_] != ',') {
                    error = "expected ',' or ']' in array";
                    return false;
                }
                ++pos_;
            }
        }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
            val.kind = JsonKind::Int;
            return parse_int(val.i, error);
        }
        error = "invalid JSON value token (no whitespace allowed)";
        return false;
    }

    const std::string& src_;
    std::size_t pos_ = 0;
};

bool require_str(const OrderedField& f, const char* expected_key, std::string& out, std::string& error) {
    if (f.key != expected_key || f.val.kind != JsonKind::String) {
        error = std::string("expected string field '") + expected_key + "', got '" + f.key + "'";
        return false;
    }
    out = f.val.s;
    return true;
}

bool require_u64(const OrderedField& f, const char* expected_key, std::uint64_t& out, std::string& error) {
    if (f.key != expected_key || f.val.kind != JsonKind::Int || f.val.i < 0) {
        error = std::string("expected non-negative int field '") + expected_key + "', got '" + f.key + "'";
        return false;
    }
    out = static_cast<std::uint64_t>(f.val.i);
    return true;
}

bool require_i64(const OrderedField& f, const char* expected_key, std::int64_t& out, std::string& error) {
    if (f.key != expected_key || f.val.kind != JsonKind::Int) {
        error = std::string("expected int field '") + expected_key + "', got '" + f.key + "'";
        return false;
    }
    out = f.val.i;
    return true;
}

bool require_u32(const OrderedField& f, const char* expected_key, std::uint32_t& out, std::string& error) {
    if (f.key != expected_key || f.val.kind != JsonKind::Int || f.val.i < 0 ||
        f.val.i > static_cast<std::int64_t>(std::numeric_limits<std::uint32_t>::max())) {
        error = std::string("expected uint32 field '") + expected_key + "', got '" + f.key + "'";
        return false;
    }
    out = static_cast<std::uint32_t>(f.val.i);
    return true;
}

}  // namespace

bool MessageCodec::is_valid_hmac_hex(const std::string& hex) {
    if (hex.size() != HMAC_HEX_LENGTH) return false;
    for (unsigned char c : hex) {
        const bool is_digit = (c >= '0' && c <= '9');
        const bool is_lower_hex = (c >= 'a' && c <= 'f');
        if (!is_digit && !is_lower_hex) return false;
    }
    return true;
}

bool MessageCodec::encode_prefix(const Message& msg, std::string& out_prefix, std::string& error) {
    if (msg.src.empty() || msg.dst.empty()) {
        error = "src and dst must be non-empty";
        return false;
    }
    if (msg.type == MessageType::DATA && msg.app_payload.size() > MAX_APP_PAYLOAD_BYTES) {
        error = "app_payload exceeds 512 bytes";
        return false;
    }

    std::string s;
    s.reserve(256);
    s += "{\"type\":";
    s += json_quote(to_string(msg.type));
    s += ",\"src\":";
    s += json_quote(msg.src);
    s += ",\"dst\":";
    s += json_quote(msg.dst);
    s += ",\"tx\":";
    s += std::to_string(msg.tx);

    switch (msg.type) {
        case MessageType::HELLO:
            s += ",\"boot_epoch\":" + std::to_string(msg.boot_epoch);
            s += ",\"ts\":" + std::to_string(msg.ts);
            break;
        case MessageType::RREQ:
            s += ",\"rreq_id\":" + std::to_string(msg.rreq_id);
            s += ",\"dest\":" + json_quote(msg.dest);
            s += ",\"dest_seq\":" + (msg.dest_seq ? std::to_string(*msg.dest_seq) : std::string("null"));
            s += ",\"originator\":" + json_quote(msg.originator);
            s += ",\"ttl\":" + std::to_string(msg.ttl);
            s += ",\"hop_count\":" + std::to_string(msg.hop_count);
            break;
        case MessageType::RREP:
            s += ",\"dest\":" + json_quote(msg.dest);
            s += ",\"dest_seq\":" + std::to_string(msg.dest_seq.value_or(0));
            s += ",\"originator\":" + json_quote(msg.originator);
            s += ",\"hop_count\":" + std::to_string(msg.hop_count);
            s += ",\"next_hop\":" + json_quote(msg.next_hop);
            break;
        case MessageType::RERR:
            s += ",\"rerr_id\":" + json_quote(msg.rerr_id);
            s += ",\"unreachable\":" + json_quote(msg.unreachable);
            s += ",\"dest_seq\":" + (msg.dest_seq ? std::to_string(*msg.dest_seq) : std::string("null"));
            s += ",\"precursors\":[";
            for (std::size_t i = 0; i < msg.precursors.size(); ++i) {
                if (i > 0) s.push_back(',');
                s += json_quote(msg.precursors[i]);
            }
            s.push_back(']');
            break;
        case MessageType::RERR_ACK:
            s += ",\"rerr_id\":" + json_quote(msg.rerr_id);
            break;
        case MessageType::DATA:
            s += ",\"packet_id\":" + json_quote(msg.packet_id);
            s += ",\"ttl\":" + std::to_string(msg.ttl);
            s += ",\"link_sequence\":" + std::to_string(msg.link_sequence);
            s += ",\"app_payload\":" + json_quote(msg.app_payload);
            if (msg.boot_epoch > 0) {
                s += ",\"boot_epoch\":" + std::to_string(msg.boot_epoch);
            }
            break;
        case MessageType::REJOIN_ANNOUNCE:
            s += ",\"boot_epoch\":" + std::to_string(msg.boot_epoch);
            s += ",\"ts\":" + std::to_string(msg.ts);
            break;
        case MessageType::CHALLENGE:
            s += ",\"challenge_nonce\":" + json_quote(msg.challenge_nonce);
            break;
        case MessageType::EPOCH_PROOF:
            s += ",\"challenge_nonce\":" + json_quote(msg.challenge_nonce);
            s += ",\"boot_epoch\":" + std::to_string(msg.boot_epoch);
            s += ",\"proof\":" + json_quote(msg.proof);
            break;
        case MessageType::REJOIN_ACK:
            s += ",\"boot_epoch\":" + std::to_string(msg.boot_epoch);
            s += ",\"accepted_epoch\":" + std::to_string(msg.accepted_epoch);
            break;
        case MessageType::REJOIN_CONFIRM:
            s += ",\"boot_epoch\":" + std::to_string(msg.boot_epoch);
            s += ",\"transaction_id\":" + json_quote(msg.transaction_id);
            break;
        case MessageType::REJOIN_READY:
            s += ",\"boot_epoch\":" + std::to_string(msg.boot_epoch);
            break;
        case MessageType::EPOCH_NACK:
            s += ",\"reason\":" + json_quote(msg.reason);
            s += ",\"current_epoch\":" + std::to_string(msg.current_epoch);
            break;
    }

    s.push_back('}');
    if (s.size() + 1 + HMAC_HEX_LENGTH > MAX_DATAGRAM_BYTES) {
        error = "encoded frame exceeds MAX_DATAGRAM_BYTES";
        return false;
    }

    out_prefix = std::move(s);
    return true;
}

bool MessageCodec::finalize_frame(const std::string& json_prefix,
                                  const std::string& hmac_hex,
                                  std::string& out_frame,
                                  std::string& error) {
    if (json_prefix.empty()) {
        error = "empty JSON prefix";
        return false;
    }
    if (!is_valid_hmac_hex(hmac_hex)) {
        error = "invalid 64-char lowercase HMAC hex";
        return false;
    }
    if (json_prefix.size() + 1 + hmac_hex.size() > MAX_DATAGRAM_BYTES) {
        error = "datagram exceeds MAX_DATAGRAM_BYTES";
        return false;
    }
    out_frame.clear();
    out_frame.reserve(json_prefix.size() + 1 + hmac_hex.size());
    out_frame += json_prefix;
    out_frame.push_back(FRAME_SEPARATOR);
    out_frame += hmac_hex;
    return true;
}

bool MessageCodec::split_datagram(const std::string& datagram, RawFrame& out_frame, std::string& error) {
    if (datagram.empty() || datagram.size() > MAX_DATAGRAM_BYTES) {
        error = "datagram empty or exceeds MAX_DATAGRAM_BYTES";
        return false;
    }
    const std::size_t sep = datagram.find(FRAME_SEPARATOR);
    if (sep == std::string::npos || sep == 0) {
        error = "missing 0x1F frame separator";
        return false;
    }
    // Must contain only a single 0x1F separator.
    if (datagram.find(FRAME_SEPARATOR, sep + 1) != std::string::npos) {
        error = "multiple 0x1F separators";
        return false;
    }
    const std::string hmac = datagram.substr(sep + 1);
    if (!is_valid_hmac_hex(hmac)) {
        error = "HMAC suffix is not 64 lowercase hex chars";
        return false;
    }

    out_frame.json_prefix = datagram.substr(0, sep);
    // PROJECT DECISION (section 5, 2026-12-15): the HMAC covers the JSON prefix
    // only, not the 0x1F separator. This is what the section 5 worked example
    // computes (8a01db65... for the example HELLO frame) and what its prose says.
    // This one line is where the covered bytes are defined for the receiver.
    out_frame.signed_bytes = out_frame.json_prefix;
    out_frame.hmac_hex = hmac;
    return true;
}

bool MessageCodec::decode_prefix(const std::string& json_prefix, Message& out_msg, std::string& error) {
    std::vector<OrderedField> fields;
    StrictJsonObjectParser parser(json_prefix);
    if (!parser.parse(fields, error)) {
        return false;
    }
    if (fields.size() < 4) {
        error = "missing envelope fields";
        return false;
    }

    Message msg;
    std::string type_str;
    if (!require_str(fields[0], "type", type_str, error)) return false;
    const auto maybe_type = message_type_from_string(type_str);
    if (!maybe_type) {
        error = "unknown message type '" + type_str + "'";
        return false;
    }
    msg.type = *maybe_type;

    if (!require_str(fields[1], "src", msg.src, error)) return false;
    if (!require_str(fields[2], "dst", msg.dst, error)) return false;
    if (!require_u64(fields[3], "tx", msg.tx, error)) return false;
    if (msg.src.empty() || msg.dst.empty()) {
        error = "empty src or dst";
        return false;
    }

    const std::size_t extra_count = fields.size() - 4;
    switch (msg.type) {
        case MessageType::HELLO:
            if (extra_count != 2) { error = "HELLO expects 2 payload fields"; return false; }
            if (!require_u64(fields[4], "boot_epoch", msg.boot_epoch, error)) return false;
            if (!require_i64(fields[5], "ts", msg.ts, error)) return false;
            break;

        case MessageType::RREQ:
            if (extra_count != 6) { error = "RREQ expects 6 payload fields"; return false; }
            if (!require_u64(fields[4], "rreq_id", msg.rreq_id, error)) return false;
            if (!require_str(fields[5], "dest", msg.dest, error)) return false;
            if (fields[6].key != "dest_seq") { error = "expected dest_seq"; return false; }
            if (fields[6].val.kind == JsonKind::Null) {
                msg.dest_seq.reset();
            } else if (fields[6].val.kind == JsonKind::Int && fields[6].val.i >= 0) {
                msg.dest_seq = static_cast<std::uint64_t>(fields[6].val.i);
            } else {
                error = "dest_seq must be null or uint";
                return false;
            }
            if (!require_str(fields[7], "originator", msg.originator, error)) return false;
            if (!require_u32(fields[8], "ttl", msg.ttl, error)) return false;
            if (!require_u32(fields[9], "hop_count", msg.hop_count, error)) return false;
            break;

        case MessageType::RREP: {
            if (extra_count != 5) { error = "RREP expects 5 payload fields"; return false; }
            if (!require_str(fields[4], "dest", msg.dest, error)) return false;
            std::uint64_t seq = 0;
            if (!require_u64(fields[5], "dest_seq", seq, error)) return false;
            msg.dest_seq = seq;
            if (!require_str(fields[6], "originator", msg.originator, error)) return false;
            if (!require_u32(fields[7], "hop_count", msg.hop_count, error)) return false;
            if (!require_str(fields[8], "next_hop", msg.next_hop, error)) return false;
            break;
        }

        case MessageType::RERR:
            if (extra_count != 4) { error = "RERR expects 4 payload fields"; return false; }
            if (!require_str(fields[4], "rerr_id", msg.rerr_id, error)) return false;
            if (!require_str(fields[5], "unreachable", msg.unreachable, error)) return false;
            if (fields[6].key != "dest_seq") { error = "expected dest_seq"; return false; }
            if (fields[6].val.kind == JsonKind::Null) {
                msg.dest_seq.reset();
            } else if (fields[6].val.kind == JsonKind::Int && fields[6].val.i >= 0) {
                msg.dest_seq = static_cast<std::uint64_t>(fields[6].val.i);
            } else {
                error = "RERR dest_seq must be null or uint";
                return false;
            }
            if (fields[7].key != "precursors" || fields[7].val.kind != JsonKind::Array) {
                error = "precursors must be string array";
                return false;
            }
            msg.precursors = fields[7].val.arr;
            break;

        case MessageType::RERR_ACK:
            if (extra_count != 1) { error = "RERR_ACK expects 1 payload field"; return false; }
            if (!require_str(fields[4], "rerr_id", msg.rerr_id, error)) return false;
            break;

        case MessageType::DATA:
            if (extra_count != 4 && extra_count != 5) {
                error = "DATA expects 4 or 5 payload fields";
                return false;
            }
            if (!require_str(fields[4], "packet_id", msg.packet_id, error)) return false;
            if (!require_u32(fields[5], "ttl", msg.ttl, error)) return false;
            if (!require_u64(fields[6], "link_sequence", msg.link_sequence, error)) return false;
            if (!require_str(fields[7], "app_payload", msg.app_payload, error)) return false;
            if (msg.app_payload.size() > MAX_APP_PAYLOAD_BYTES) {
                error = "app_payload exceeds 512 bytes";
                return false;
            }
            if (extra_count == 5) {
                if (!require_u64(fields[8], "boot_epoch", msg.boot_epoch, error)) return false;
            }
            break;

        case MessageType::REJOIN_ANNOUNCE:
            if (extra_count != 2) { error = "REJOIN_ANNOUNCE expects 2 payload fields"; return false; }
            if (!require_u64(fields[4], "boot_epoch", msg.boot_epoch, error)) return false;
            if (!require_i64(fields[5], "ts", msg.ts, error)) return false;
            break;

        case MessageType::CHALLENGE:
            if (extra_count != 1) { error = "CHALLENGE expects 1 payload field"; return false; }
            if (!require_str(fields[4], "challenge_nonce", msg.challenge_nonce, error)) return false;
            break;

        case MessageType::EPOCH_PROOF:
            if (extra_count != 3) { error = "EPOCH_PROOF expects 3 payload fields"; return false; }
            if (!require_str(fields[4], "challenge_nonce", msg.challenge_nonce, error)) return false;
            if (!require_u64(fields[5], "boot_epoch", msg.boot_epoch, error)) return false;
            if (!require_str(fields[6], "proof", msg.proof, error)) return false;
            break;

        case MessageType::REJOIN_ACK:
            if (extra_count != 2) { error = "REJOIN_ACK expects 2 payload fields"; return false; }
            if (!require_u64(fields[4], "boot_epoch", msg.boot_epoch, error)) return false;
            if (!require_u64(fields[5], "accepted_epoch", msg.accepted_epoch, error)) return false;
            break;

        case MessageType::REJOIN_CONFIRM:
            if (extra_count != 2) { error = "REJOIN_CONFIRM expects 2 payload fields"; return false; }
            if (!require_u64(fields[4], "boot_epoch", msg.boot_epoch, error)) return false;
            if (!require_str(fields[5], "transaction_id", msg.transaction_id, error)) return false;
            break;

        case MessageType::REJOIN_READY:
            if (extra_count != 1) { error = "REJOIN_READY expects 1 payload field"; return false; }
            if (!require_u64(fields[4], "boot_epoch", msg.boot_epoch, error)) return false;
            break;

        case MessageType::EPOCH_NACK:
            if (extra_count != 2) { error = "EPOCH_NACK expects 2 payload fields"; return false; }
            if (!require_str(fields[4], "reason", msg.reason, error)) return false;
            if (!require_u64(fields[5], "current_epoch", msg.current_epoch, error)) return false;
            break;
    }

    out_msg = std::move(msg);
    return true;
}

}  // namespace recap
