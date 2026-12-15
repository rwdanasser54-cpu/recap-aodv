#include "recap/route_table.hpp"

#include <algorithm>
#include <utility>

namespace recap {

namespace {
// Section 7: a route lives 30 s and every use refreshes it.
constexpr std::chrono::milliseconds kRouteLifetime{ROUTE_LIFETIME_MS};
}  // namespace

bool RouteTable::install(const RouteEntry& entry, TimePoint now) {
    if (entry.destination.empty()) return false;
    entries_.insert_or_assign(entry.destination, Stored{entry, now});
    auto hint = seq_hints_.find(entry.destination);
    if (hint == seq_hints_.end()) {
        seq_hints_.emplace(entry.destination, entry.dest_seq);
    } else {
        hint->second = std::max(hint->second, entry.dest_seq);
    }
    return true;
}

bool RouteTable::supersedes(const RouteEntry& candidate, const RouteEntry& existing) {
    if (candidate.dest_seq > existing.dest_seq) return true;
    return candidate.dest_seq == existing.dest_seq && candidate.hop_count < existing.hop_count;
}

RouteTable::Result RouteTable::probe(const std::string& destination, TimePoint now,
                                     const NextHopUsable& next_hop_usable) {
    Result result;
    const auto it = entries_.find(destination);
    if (it == entries_.end()) return result;  // Missing

    result.entry = it->second.entry;

    if (now - it->second.last_used >= kRouteLifetime) {
        result.status = Status::Expired;
        entries_.erase(it);
        return result;
    }

    // A route whose next hop is no longer a READY neighbour is dead: the link
    // went away, or that neighbour came back with a new epoch (section 10).
    if (next_hop_usable && !next_hop_usable(result.entry.next_hop)) {
        result.status = Status::NextHopUnusable;
        entries_.erase(it);
        return result;
    }

    result.status = Status::Found;
    return result;
}

RouteTable::Result RouteTable::lookup(const std::string& destination, TimePoint now,
                                      const NextHopUsable& next_hop_usable) {
    Result result = probe(destination, now, next_hop_usable);
    if (result.status == Status::Found) {
        const auto it = entries_.find(destination);
        if (it != entries_.end()) it->second.last_used = now;
    }
    return result;
}

bool RouteTable::erase(const std::string& destination) {
    return entries_.erase(destination) > 0;
}

std::vector<std::string> RouteTable::invalidate_by_next_hop(const std::string& next_hop) {
    std::vector<std::string> invalidated;
    for (auto it = entries_.begin(); it != entries_.end();) {
        if (it->second.entry.next_hop != next_hop) {
            ++it;
            continue;
        }
        const std::string destination = it->second.entry.destination;
        const std::uint64_t raised = it->second.entry.dest_seq + DEST_SEQ_STEP;
        auto hint = seq_hints_.find(destination);
        if (hint == seq_hints_.end()) {
            seq_hints_.emplace(destination, raised);
        } else {
            hint->second = std::max(hint->second, raised);
        }
        invalidated.push_back(destination);
        it = entries_.erase(it);
    }
    return invalidated;
}

std::optional<std::uint64_t> RouteTable::seq_hint(const std::string& destination) const {
    const auto it = seq_hints_.find(destination);
    if (it == seq_hints_.end()) return std::nullopt;
    return it->second;
}

void RouteTable::raise_seq_hint(const std::string& destination, std::uint64_t seq) {
    if (destination.empty()) return;
    auto& hint = seq_hints_[destination];
    hint = std::max(hint, seq);
}

std::size_t RouteTable::purge_expired(TimePoint now) {
    std::size_t removed = 0;
    for (auto it = entries_.begin(); it != entries_.end();) {
        if (now - it->second.last_used >= kRouteLifetime) {
            it = entries_.erase(it);
            ++removed;
        } else {
            ++it;
        }
    }
    return removed;
}

void RouteTable::clear() {
    entries_.clear();
    seq_hints_.clear();
}

}  // namespace recap
