#include "recap/crypto.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

namespace recap::crypto {

namespace {

std::string to_hex(const unsigned char* data, std::size_t len) {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 0x0F]);
    }
    return out;
}

std::string hmac_core(const std::vector<std::uint8_t>& key,
                      const unsigned char* data,
                      std::size_t len) {
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int mac_len = 0;

    const unsigned char* res = HMAC(EVP_sha256(),
                                    key.data(), static_cast<int>(key.size()),
                                    data, len,
                                    mac, &mac_len);
    if (res == nullptr || mac_len != 32) {
        throw std::runtime_error("HMAC-SHA256 computation failed");
    }
    return to_hex(mac, mac_len);
}

bool constant_time_equal(const std::string& expected, const std::string& received) {
    if (received.size() != expected.size()) {
        return false;
    }
    return CRYPTO_memcmp(expected.data(), received.data(), expected.size()) == 0;
}

}  // namespace

std::string hmac_sha256_hex(const std::vector<std::uint8_t>& key,
                            const std::vector<std::uint8_t>& data) {
    return hmac_core(key, data.data(), data.size());
}

std::string hmac_sha256_hex(const std::vector<std::uint8_t>& key,
                            const std::string& data) {
    return hmac_core(key,
                     reinterpret_cast<const unsigned char*>(data.data()),
                     data.size());
}

bool verify_hmac_sha256_hex(const std::vector<std::uint8_t>& key,
                            const std::vector<std::uint8_t>& data,
                            const std::string& received_hex) {
    return constant_time_equal(hmac_sha256_hex(key, data), received_hex);
}

bool verify_hmac_sha256_hex(const std::vector<std::uint8_t>& key,
                            const std::string& data,
                            const std::string& received_hex) {
    return constant_time_equal(hmac_sha256_hex(key, data), received_hex);
}

std::vector<std::uint8_t> load_session_key(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        throw std::runtime_error("cannot open key file: " + path);
    }

    const std::string raw((std::istreambuf_iterator<char>(file)),
                          std::istreambuf_iterator<char>());

    // Same two forms node.cpp accepts: a raw 32-byte key file, or 64 hex
    // characters (with surrounding whitespace allowed). Anything longer than 32
    // raw bytes is cut to the first 32, exactly as node.cpp does, so the two
    // loaders can never disagree about the same file.
    if (raw.size() == HMAC_KEY_BYTES) {
        return std::vector<std::uint8_t>(raw.begin(), raw.end());
    }

    const std::size_t first = raw.find_first_not_of(" \t\r\n");
    const std::size_t last = raw.find_last_not_of(" \t\r\n");
    const std::string trimmed = (first == std::string::npos)
                                    ? std::string()
                                    : raw.substr(first, last - first + 1);
    if (trimmed.size() == HMAC_HEX_LENGTH) {
        std::vector<std::uint8_t> key;
        key.reserve(HMAC_KEY_BYTES);
        for (std::size_t i = 0; i + 1 < trimmed.size(); i += 2) {
            const auto hex_digit = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            const int hi = hex_digit(trimmed[i]);
            const int lo = hex_digit(trimmed[i + 1]);
            if (hi < 0 || lo < 0) {
                throw std::runtime_error("key file is 64 characters but not hex");
            }
            key.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
        }
        return key;
    }

    if (raw.size() > HMAC_KEY_BYTES) {
        return std::vector<std::uint8_t>(raw.begin(), raw.begin() + HMAC_KEY_BYTES);
    }

    throw std::runtime_error("key file must be 32 raw bytes or 64 hex characters, got " +
                             std::to_string(raw.size()));
}

std::vector<std::uint8_t> load_session_key_from_config(const NodeConfig& cfg) {
    if (cfg.hmac_key_file.empty()) {
        throw std::runtime_error("config has no hmac_key_file");
    }
    return load_session_key(cfg.hmac_key_file);
}

std::string generate_nonce_hex(std::size_t nbytes) {
    std::vector<unsigned char> buf(nbytes);
    if (RAND_bytes(buf.data(), static_cast<int>(nbytes)) != 1) {
        throw std::runtime_error("RAND_bytes failed");
    }
    return to_hex(buf.data(), buf.size());
}

std::string sign_prefix(const std::vector<std::uint8_t>& key,
                        const std::string& json_prefix) {
    if (key.size() != HMAC_KEY_BYTES) {
        throw std::runtime_error("HMAC key must be exactly 32 bytes");
    }
    // Project decision (contract section 5 worked example): the HMAC covers the
    // canonical JSON prefix only, not the 0x1F separator.
    return hmac_core(key,
                     reinterpret_cast<const unsigned char*>(json_prefix.data()),
                     json_prefix.size());
}

bool verify_frame(const std::vector<std::uint8_t>& key, const RawFrame& frame) {
    if (key.size() != HMAC_KEY_BYTES) {
        return false;
    }
    if (frame.hmac_hex.size() != HMAC_HEX_LENGTH) {
        return false;
    }
    // RawFrame::signed_bytes is the exact bytes the codec split off the wire, so
    // nothing is re-serialized here. A hand-built RawFrame that only fills
    // json_prefix still verifies.
    const std::string& covered = frame.signed_bytes.empty() ? frame.json_prefix : frame.signed_bytes;
    const std::string expected = hmac_core(
        key,
        reinterpret_cast<const unsigned char*>(covered.data()),
        covered.size());
    return constant_time_equal(expected, frame.hmac_hex);
}

std::string make_epoch_proof(const std::vector<std::uint8_t>& key,
                             const std::string& challenge_nonce,
                             std::uint64_t boot_epoch) {
    if (key.size() != HMAC_KEY_BYTES) {
        throw std::runtime_error("HMAC key must be exactly 32 bytes");
    }
    const std::string data = challenge_nonce + std::to_string(boot_epoch);
    return hmac_core(key,
                     reinterpret_cast<const unsigned char*>(data.data()),
                     data.size());
}

bool verify_epoch_proof(const std::vector<std::uint8_t>& key,
                        const std::string& challenge_nonce,
                        std::uint64_t boot_epoch,
                        const std::string& received_proof) {
    if (key.size() != HMAC_KEY_BYTES || received_proof.size() != HMAC_HEX_LENGTH) {
        return false;
    }
    const std::string expected = make_epoch_proof(key, challenge_nonce, boot_epoch);
    return constant_time_equal(expected, received_proof);
}

bool seal_message(const std::vector<std::uint8_t>& key,
                  const Message& msg,
                  std::string& out_datagram,
                  std::string& error) {
    if (key.size() != HMAC_KEY_BYTES) {
        error = "HMAC key must be exactly 32 bytes";
        return false;
    }
    std::string prefix;
    if (!MessageCodec::encode_prefix(msg, prefix, error)) {
        return false;
    }
    const std::string hmac = sign_prefix(key, prefix);
    return MessageCodec::finalize_frame(prefix, hmac, out_datagram, error);
}

bool open_message(const std::vector<std::uint8_t>& key,
                  const std::string& datagram,
                  Message& out_msg,
                  std::string& error) {
    if (key.size() != HMAC_KEY_BYTES) {
        error = "HMAC key must be exactly 32 bytes";
        return false;
    }
    RawFrame frame;
    if (!MessageCodec::split_datagram(datagram, frame, error)) {
        return false;
    }
    if (!verify_frame(key, frame)) {
        error = "HMAC_FAIL";
        return false;
    }
    return MessageCodec::decode_prefix(frame.json_prefix, out_msg, error);
}

}  // namespace recap::crypto