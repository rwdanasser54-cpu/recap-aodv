#include "recap/rerr.hpp"

#include <algorithm>
#include <cstddef>
#include <string>
#include <utility>
#include <vector>

namespace recap {

namespace {

std::string next_rerr_id() {
    static std::uint64_t counter = 0;
    ++counter;
    return "rerr-" + std::to_string(counter);
}

// Section 7: RERR_RETRY_MS is 500, 1000, 2000 and then RETRY_PENDING. The last
// value is the delay after the third attempt, which is when the node gives up.
constexpr std::size_t kMaxAttempts = RERR_RETRY_MS.size();

std::int64_t retry_delay_ms(std::size_t attempts) {
    if (attempts == 0) return 0;
    const std::size_t index = std::min(attempts - 1, kMaxAttempts - 1);
    return RERR_RETRY_MS[index];
}

}  // namespace

void RerrOutbox::enqueue(const std::string& destination, std::uint64_t dest_seq,
                         const std::vector<std::string>& neighbours, std::int64_t now_ms) {
    if (destination.empty() || neighbours.empty()) return;
    const std::string id = next_rerr_id();
    for (const auto& neighbour : neighbours) {
        if (neighbour.empty()) continue;
        RerrEntry entry;
        entry.rerr_id = id;
        entry.neighbour = neighbour;
        entry.destination = destination;
        entry.dest_seq = dest_seq;
        entry.precursors = neighbours;
        entry.next_retry_ms = now_ms;
        entries_.push_back(std::move(entry));
    }
}

std::vector<RerrEntry> RerrOutbox::ready(std::int64_t now_ms) const {
    std::vector<RerrEntry> due;
    for (const auto& entry : entries_) {
        if (entry.acked || entry.failed) continue;
        if (entry.next_retry_ms > now_ms) continue;
        due.push_back(entry);
    }
    return due;
}

void RerrOutbox::mark_sent(const RerrEntry& entry, std::int64_t now_ms) {
    for (auto& stored : entries_) {
        if (stored.rerr_id != entry.rerr_id || stored.neighbour != entry.neighbour) continue;
        ++stored.attempts;
        stored.next_retry_ms = now_ms + retry_delay_ms(stored.attempts);
        return;
    }
}

std::vector<RerrEntry> RerrOutbox::reap(std::int64_t now_ms) {
    std::vector<RerrEntry> spent;
    for (auto& entry : entries_) {
        if (entry.acked || entry.failed) continue;
        if (entry.attempts < kMaxAttempts) continue;
        if (entry.next_retry_ms > now_ms) continue;
        entry.failed = true;
        spent.push_back(entry);
    }
    entries_.erase(std::remove_if(entries_.begin(), entries_.end(),
                                  [](const RerrEntry& entry) { return entry.failed; }),
                   entries_.end());
    return spent;
}

bool RerrOutbox::on_ack(const std::string& rerr_id, const std::string& neighbour) {
    bool stopped = false;
    for (auto& entry : entries_) {
        if (entry.rerr_id != rerr_id || entry.neighbour != neighbour) continue;
        entry.acked = true;
        stopped = true;
    }
    entries_.erase(std::remove_if(entries_.begin(), entries_.end(),
                                  [](const RerrEntry& entry) { return entry.acked; }),
                   entries_.end());
    return stopped;
}

std::size_t RerrOutbox::pending() const {
    std::size_t count = 0;
    for (const auto& entry : entries_) {
        if (!entry.acked && !entry.failed) ++count;
    }
    return count;
}

}  // namespace recap
