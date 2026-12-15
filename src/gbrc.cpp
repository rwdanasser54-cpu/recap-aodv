#include "recap/gbrc.hpp"

namespace recap {

GbrcOutcome gbrc_commit(const GbrcSteps& steps, RerrOutbox& outbox, const std::string& next_hop,
                        const std::vector<std::string>& neighbours, std::int64_t now_ms) {
    GbrcOutcome outcome;

    // 1. Persist first: the accepted epoch is on disk before anything is
    //    invalidated, so a failed write leaves the routes exactly as they were.
    if (!steps.persist || !steps.persist()) return outcome;

    // 2. Invalidate every route that runs through this neighbour.
    if (steps.invalidate) outcome.invalidated = steps.invalidate(next_hop);

    // 3. Send: one RERR per affected destination, queued for every neighbour.
    for (const auto& route : outcome.invalidated) {
        outbox.enqueue(route.first, route.second, neighbours, now_ms);
    }

    outcome.committed = true;
    return outcome;
}

}  // namespace recap
