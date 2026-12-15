#include "recap/crypto.hpp"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace recap;
using namespace recap::crypto;

namespace {

const std::string kSec5Prefix =
    R"({"type":"HELLO","src":"A","dst":"B","tx":7,"boot_epoch":3,"ts":1765500000000})";
const std::string kSec5Hmac =
    "8a01db65a6776f24f917b3ddfa7050ae333c2afe42f003b2fedb78f6c9579492";

std::vector<std::uint8_t> sec5_key() {
    std::vector<std::uint8_t> k(32);
    for (std::size_t i = 0; i < k.size(); ++i) k[i] = static_cast<std::uint8_t>(i);
    return k;
}

RawFrame make_frame(const std::string& prefix, const std::string& hmac) {
    RawFrame f;
    f.json_prefix = prefix;
    f.hmac_hex = hmac;
    return f;
}

Message sec5_message() {
    Message m;
    m.type = MessageType::HELLO;
    m.src = "A";
    m.dst = "B";
    m.tx = 7;
    m.boot_epoch = 3;
    m.ts = 1765500000000;
    return m;
}

}  // namespace

int main() {
    bool ok = true;

    {
        const std::vector<std::uint8_t> key{'J', 'e', 'f', 'e'};
        const std::string data = "what do ya want for nothing?";
        const std::string expected =
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
        ok = ok && hmac_sha256_hex(key, data) == expected;
        ok = ok && verify_hmac_sha256_hex(key, data, expected);
        ok = ok && !verify_hmac_sha256_hex(key, data, "00" + expected.substr(2));
    }

    ok = ok && sign_prefix(sec5_key(), kSec5Prefix) == kSec5Hmac;
    ok = ok && verify_frame(sec5_key(), make_frame(kSec5Prefix, kSec5Hmac));

    {
        std::string bad = kSec5Prefix;
        bad[bad.find("\"tx\":7") + 5] = '8';
        ok = ok && !verify_frame(sec5_key(), make_frame(bad, kSec5Hmac));
    }

    {
        std::string wrong = kSec5Hmac;
        wrong[0] = (wrong[0] == '0') ? '1' : '0';
        ok = ok && !verify_frame(sec5_key(), make_frame(kSec5Prefix, wrong));
    }

    {
        std::vector<std::uint8_t> short_key(31, 0x11);
        bool threw = false;
        try {
            sign_prefix(short_key, kSec5Prefix);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        ok = ok && threw;
        ok = ok && !verify_frame(short_key, make_frame(kSec5Prefix, kSec5Hmac));
    }

    {
        const std::string n = generate_nonce_hex(16);
        ok = ok && n.size() == 32;
        for (char c : n) {
            ok = ok && ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
        }
    }

    {
        const std::string nonce = "abcdef0123456789abcdef0123456789";
        const std::string proof = make_epoch_proof(sec5_key(), nonce, 3);
        ok = ok && proof.size() == 64;
        ok = ok && proof == sign_prefix(sec5_key(), nonce + "3");
        ok = ok && verify_epoch_proof(sec5_key(), nonce, 3, proof);
        ok = ok && !verify_epoch_proof(sec5_key(), nonce, 4, proof);
        ok = ok && !verify_epoch_proof(sec5_key(), "00" + nonce.substr(2), 3, proof);
    }

    // seal_message must produce exactly the Section 5 frame on the wire.
    std::string datagram;
    std::string err;
    {
        const std::string expected_datagram =
            kSec5Prefix + std::string(1, FRAME_SEPARATOR) + kSec5Hmac;
        ok = ok && seal_message(sec5_key(), sec5_message(), datagram, err);
        ok = ok && datagram == expected_datagram;
    }

    // open_message accepts the good frame and decodes the fields.
    {
        Message out;
        std::string e;
        ok = ok && open_message(sec5_key(), datagram, out, e);
        ok = ok && out.type == MessageType::HELLO && out.src == "A" &&
             out.dst == "B" && out.tx == 7 && out.boot_epoch == 3;
    }

    // Tampered datagram is rejected with HMAC_FAIL.
    {
        std::string tampered = datagram;
        tampered[tampered.find("\"tx\":7") + 5] = '8';
        Message out;
        std::string e;
        ok = ok && !open_message(sec5_key(), tampered, out, e);
        ok = ok && e == "HMAC_FAIL";
    }

    // Wrong key is rejected with HMAC_FAIL.
    {
        std::vector<std::uint8_t> other_key(32, 0x42);
        Message out;
        std::string e;
        ok = ok && !open_message(other_key, datagram, out, e);
        ok = ok && e == "HMAC_FAIL";
    }

    // ---------------------------------------------------------------------
    // Interop with the project (the test that was missing): the node's own
    // path is MessageCodec::encode_prefix -> HMAC over the prefix ->
    // MessageCodec::finalize_frame, and on receive split_datagram ->
    // verify RawFrame::signed_bytes. These cases use exactly those calls.
    // ---------------------------------------------------------------------

    // (1) The project's canonical serializer produces the section 5 example prefix.
    {
        std::string prefix;
        std::string e;
        ok = ok && MessageCodec::encode_prefix(sec5_message(), prefix, e);
        ok = ok && prefix == kSec5Prefix;
        ok = ok && sign_prefix(sec5_key(), prefix) == kSec5Hmac;
    }

    // (2) Sealed the way node.cpp seals, opened by this module.
    {
        std::string prefix;
        std::string e;
        ok = ok && MessageCodec::encode_prefix(sec5_message(), prefix, e);
        std::string datagram;
        ok = ok && MessageCodec::finalize_frame(prefix, sign_prefix(sec5_key(), prefix), datagram, e);
        Message out;
        ok = ok && open_message(sec5_key(), datagram, out, e);
        ok = ok && out.type == MessageType::HELLO && out.src == "A" && out.dst == "B" &&
             out.tx == 7 && out.boot_epoch == 3 && out.ts == 1765500000000;
    }

    // (3) Sealed by this module, opened the way node.cpp opens: split, then verify
    //     the exact received signed_bytes with no re-serialization.
    {
        Message data;
        data.type = MessageType::DATA;
        data.src = "A";
        data.dst = "B";
        data.tx = 41;
        data.packet_id = "A-1-7";
        data.ttl = 8;
        data.link_sequence = 7;
        data.app_payload = "dest=E;ping";
        data.boot_epoch = 2;

        std::string datagram;
        std::string e;
        ok = ok && seal_message(sec5_key(), data, datagram, e);

        RawFrame frame;
        ok = ok && MessageCodec::split_datagram(datagram, frame, e);
        ok = ok && frame.signed_bytes == frame.json_prefix;  // prefix only, no 0x1F
        ok = ok && sign_prefix(sec5_key(), frame.json_prefix) == frame.hmac_hex;
        ok = ok && verify_frame(sec5_key(), frame);

        Message out;
        ok = ok && MessageCodec::decode_prefix(frame.json_prefix, out, e);
        ok = ok && out.type == MessageType::DATA && out.packet_id == "A-1-7" &&
             out.app_payload == "dest=E;ping" && out.link_sequence == 7 && out.boot_epoch == 2;
    }

    // (4) The two conventions are distinguishable: a MAC taken over prefix + 0x1F
    //     (what node.cpp did before the 2026-12-15 decision) must be rejected.
    {
        std::string prefix;
        std::string e;
        ok = ok && MessageCodec::encode_prefix(sec5_message(), prefix, e);
        const std::string with_separator = prefix + std::string(1, FRAME_SEPARATOR);
        const std::string wrong_mac = hmac_sha256_hex(sec5_key(), with_separator);
        ok = ok && wrong_mac != kSec5Hmac;
        ok = ok && !verify_frame(sec5_key(), make_frame(prefix, wrong_mac));
    }

    // (5) A reconciliation frame survives the same round trip.
    {
        Message proof;
        proof.type = MessageType::EPOCH_PROOF;
        proof.src = "B";
        proof.dst = "A";
        proof.tx = 9;
        proof.boot_epoch = 2;
        proof.challenge_nonce = "0123456789abcdef0123456789abcdef";
        proof.proof = make_epoch_proof(sec5_key(), proof.challenge_nonce, proof.boot_epoch);

        std::string datagram;
        std::string e;
        ok = ok && seal_message(sec5_key(), proof, datagram, e);
        Message out;
        ok = ok && open_message(sec5_key(), datagram, out, e);
        ok = ok && out.type == MessageType::EPOCH_PROOF;
        ok = ok && verify_epoch_proof(sec5_key(), out.challenge_nonce, out.boot_epoch, out.proof);
        ok = ok && !verify_epoch_proof(sec5_key(), out.challenge_nonce, out.boot_epoch + 1, out.proof);
    }

    std::cout << (ok ? "pass" : "fail") << "\n";
    return ok ? 0 : 1;
}