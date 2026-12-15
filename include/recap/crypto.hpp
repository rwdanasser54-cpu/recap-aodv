#ifndef RECAP_CRYPTO_HPP
#define RECAP_CRYPTO_HPP

#include "recap/message_codec.hpp"
#include "recap/types.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

// Crypto module (contract section 5 and 9): HMAC-SHA-256 over the canonical JSON
// prefix, constant-time verification, nonces, the epoch proof, and sealing and
// opening a whole datagram. Header only: declarations, no test program, no main.
namespace recap::crypto {

// Raw HMAC-SHA-256, lowercase hex. Throws std::runtime_error if OpenSSL fails.
std::string hmac_sha256_hex(const std::vector<std::uint8_t>& key,
                            const std::vector<std::uint8_t>& data);
std::string hmac_sha256_hex(const std::vector<std::uint8_t>& key, const std::string& data);

bool verify_hmac_sha256_hex(const std::vector<std::uint8_t>& key,
                            const std::vector<std::uint8_t>& data,
                            const std::string& received_hex);
bool verify_hmac_sha256_hex(const std::vector<std::uint8_t>& key,
                            const std::string& data,
                            const std::string& received_hex);

// Key files: a raw 32-byte file, or a 64-character hex file, the same two forms
// node.cpp accepts. Throws std::runtime_error if the file cannot be read.
std::vector<std::uint8_t> load_session_key(const std::string& path);
std::vector<std::uint8_t> load_session_key_from_config(const NodeConfig& cfg);

// challenge_nonce: nbytes of CSPRNG output as lowercase hex.
std::string generate_nonce_hex(std::size_t nbytes);

// The bytes the HMAC covers: the canonical JSON prefix, without the 0x1F
// separator (project decision, contract section 5 worked example).
std::string sign_prefix(const std::vector<std::uint8_t>& key,
                        const std::string& json_prefix);

// Verifies a split frame. Uses RawFrame::signed_bytes, the exact received bytes
// the codec recorded, so nothing is re-serialized on the receive path.
bool verify_frame(const std::vector<std::uint8_t>& key, const RawFrame& frame);

// proof = HMAC(key, challenge_nonce || boot_epoch), the recipe used by node.cpp.
std::string make_epoch_proof(const std::vector<std::uint8_t>& key,
                             const std::string& challenge_nonce,
                             std::uint64_t boot_epoch);
bool verify_epoch_proof(const std::vector<std::uint8_t>& key,
                        const std::string& challenge_nonce,
                        std::uint64_t boot_epoch,
                        const std::string& received_proof);

// Whole datagram: canonical prefix + 0x1F + 64 hex characters.
bool seal_message(const std::vector<std::uint8_t>& key,
                  const Message& msg,
                  std::string& out_datagram,
                  std::string& error);
bool open_message(const std::vector<std::uint8_t>& key,
                  const std::string& datagram,
                  Message& out_msg,
                  std::string& error);

}  // namespace recap::crypto

#endif  // RECAP_CRYPTO_HPP
