#ifndef RECAP_GBRC_HPP
#define RECAP_GBRC_HPP

#include "recap/rerr.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace recap {

// ---------------------------------------------------------------------------
// GBRC transaction (contract section 10; Doha's part, ported from her Python
// module). Atomic: verify, then persist accepted_epoch and transaction_id, then
// invalidate, then send. Any failure means nothing changed.
//
// The node owns the state files and the socket, so persist and invalidate are
// callbacks; this module owns the order and the rollback.
// ---------------------------------------------------------------------------

// destination, and its sequence number after the DEST_SEQ_STEP raise.
using InvalidatedRoute = std::pair<std::string, std::uint64_t>;

struct GbrcSteps {
    // Writes accepted_epoch (and the transaction id) to disk. false aborts the
    // whole transaction and nothing is invalidated.
    std::function<bool()> persist;
    // Deletes every route through `next_hop` and raises each destination
    // sequence number by DEST_SEQ_STEP (section 10).
    std::function<std::vector<InvalidatedRoute>(const std::string& next_hop)> invalidate;
};

struct GbrcOutcome {
    bool committed = false;
    std::vector<InvalidatedRoute> invalidated;
};

// `neighbours` are the peers a RERR about each invalidated destination is queued
// for. Section 10 says "one RERR per precursor"; this build keeps no precursor
// list, so the caller passes the neighbours that are READY at commit time.
GbrcOutcome gbrc_commit(const GbrcSteps& steps, RerrOutbox& outbox, const std::string& next_hop,
                        const std::vector<std::string>& neighbours, std::int64_t now_ms);

}  // namespace recap

#endif  // RECAP_GBRC_HPP
