RECAP-AODV: ready tree
======================

This is main: the complete tree that builds, runs and passes the five scenarios of
contract section 12. Every teammate's work is merged into it (the list is under "What is
in it" below), so a plain clone of main is all anyone needs. Nothing here sits on a side
branch any more.

What is in it
- The build fix for the config parser in src/node.cpp.
- DATA actually travels from A to E instead of stopping at the first hop.
- Reconciliation after a restart: the six messages of section 9, the epoch saved in
  state/peer_epoch_*.json, EPOCH_NACK for a bad claim, and routes that move to the
  alternate path when a neighbour disappears.
- Mennah's crypto module (include/recap/crypto.hpp, src/crypto.cpp), rebuilt and wired
  into the node, so it is the only HMAC implementation in the project.
- Aya's route table and DATA forwarding (include/recap/route_table.hpp,
  src/route_table.cpp, src/data_forward.cpp), wired into the node.
- Doha's GBRC transaction and RERR outbox (include/recap/gbrc.hpp, src/gbrc.cpp,
  include/recap/rerr.hpp, src/rerr.cpp): persist before the ACK, invalidate the routes
  through a restarted neighbour, one RERR per destination to every neighbour, retried at
  500/1000/2000 ms until RERR_ACK, RETRY_PENDING after the third attempt.
- The live visualiser under ui/.
- All five scenarios of section 12 pass, and the project reproduces the section 5
  worked example exactly.

One command instead of the steps below
-------------------------------------
    ./scripts/setup.sh
It installs the packages, makes the key, builds, runs the five scenarios, and prints what to open and run next.

Build (three commands)
----------------------
    sudo apt update && sudo apt install -y build-essential cmake libssl-dev openssl
    cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
    cmake --build build -j

libssl-dev is the one that matters: without it CMake stops with "Could NOT find OpenSSL".

One time, before running anything (the scenarios and the nodes both need the shared key):

    mkdir -p secrets && openssl rand 32 > secrets/hmac.key && chmod 600 secrets/hmac.key

Running the five scenarios
--------------------------
    ./build/recap_test all

Each scenario writes results/sN.json (the checks), results/sN.txt (the same in plain
text), results/sN_<name>.log (all five node logs merged) and results/sN_metrics.json.

A good run ends with:

    الخلاصة: 5 من 5 نجحوا

and each line starts with PASS. "lost 46" or "lost 47" in s2, s3 and s4 is correct:
those are the packets A kept sending while B was dead, and section 12 asks for them to be
counted.

A note on the recovery time in s2 and s4: when A's live route to E ran through B, the
restart reports around 900 ms instead of a few milliseconds. The route through the
restarted neighbour is really invalidated when its new epoch is committed (section 10),
so A has to rediscover it, and when A's route was already via C the recovery stays
around 5 ms.

Running the nodes by hand
-------------------------
    ./scripts/run_all.sh

It starts A, B, C, D and E, and Ctrl+C stops them all. Each node writes logs/<node>.log.
Node A also sends the 50 test DATA packets from config/node_A.json.

The live visualiser (ui/)
-------------------------
From the project root, then open http://127.0.0.1:8765 in a browser:

    python3 ui/visualiser.py

It reads config/node_*.json for the topology and tails logs/*.log, so it can
start before or after ./scripts/run_all.sh. It needs the patched node code in
this tree: the delivered counter comes from extra.delivered and extra.final_dest
on the DATA lines. ui/README.md has the details, including the demo scenarios.

Other test binaries
-------------------
    ./build/test_aodv      the AODV engine unit tests
    ./build/test_crypto    Mennah's crypto tests plus the interop tests with the project

Three choices that were open in the contract, and where each one lives
---------------------------------------------------------------------
1. What the HMAC covers: the JSON prefix only, not the 0x1F separator. That is what the
   section 5 worked example computes. Marked in src/node.cpp (send_message) and in
   src/message_codec.cpp (split_datagram).
2. The epoch proof recipe: HMAC-SHA-256 over the nonce as hex text followed by the epoch
   as decimal text. One place: crypto::make_epoch_proof, called by node.cpp.
3. The transaction id: derived as HMAC(key, nonce || epoch || ":tx"), first 16 hex
   characters, because the message table in section 6 gives REJOIN_ACK only two fields.
   One place: NodeRuntime::transaction_id_for in src/node.cpp.

What is still missing (none of it blocks a scenario): the precursor list, so a RERR goes
to every READY neighbour instead of only the neighbours that were using the route; and a
MSG_DROP reason for DATA that finds no route.

The 64-entry replay window of contract section 7, zeroed when a new epoch is adopted
(section 8), is implemented: a DATA frame whose link_sequence was already seen inside the
window is logged as MSG_DROP with reason EPOCH_MISMATCH, because the contract names no
separate MSG_DROP reason for a duplicate. docs/DECISIONS.md records that choice.
