#ifndef RECAP_MESSAGE_CODEC_HPP
#define RECAP_MESSAGE_CODEC_HPP

#include "recap/types.hpp"

#include <string>

namespace recap {

// Canonical wire codec and validator (Contract Sections 5 and 6).
//
// Wire frame layout:
//   <canonical_utf8_compact_json><0x1F><64_lowercase_hex_hmac>
// Total datagram size must be <= MAX_DATAGRAM_BYTES (1400 bytes).
class MessageCodec {
public:
    // Serializes msg into canonical JSON prefix (no whitespace, no newline, fixed key order).
    // Returns false if msg has invalid values or exceeds frame size headroom.
    static bool encode_prefix(const Message& msg, std::string& out_prefix, std::string& error);

    // Combines json_prefix + 0x1F + 64-char lowercase hex HMAC, checking MAX_DATAGRAM_BYTES.
    static bool finalize_frame(const std::string& json_prefix,
                               const std::string& hmac_hex,
                               std::string& out_frame,
                               std::string& error);

    // Splits a received datagram on the single 0x1F separator before JSON parsing.
    // Validates total size <= 1400 and HMAC suffix == 64 lowercase hex characters.
    // Populates out_frame.signed_bytes = json_prefix verbatim (no re-serialization);
    // the 0x1F separator is not covered by the HMAC (project decision, section 5).
    static bool split_datagram(const std::string& datagram, RawFrame& out_frame, std::string& error);

    // Parses and strictly validates the canonical JSON prefix into Message.
    static bool decode_prefix(const std::string& json_prefix, Message& out_msg, std::string& error);

    // Utility: strict lowercase check on 64-char hex string.
    static bool is_valid_hmac_hex(const std::string& hex);
};

}  // namespace recap

#endif  // RECAP_MESSAGE_CODEC_HPP
