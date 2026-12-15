#ifndef RECAP_RERR_HPP
#define RECAP_RERR_HPP

#include "recap/types.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace recap {

// ---------------------------------------------------------------------------
// RERR outbox (contract section 10; Doha's part, ported from her Python module)
//
// When a GBRC commit invalidates routes, the node owes one RERR per affected
// destination to every neighbour that can act on it. Each queued entry is sent
// immediately, then retried on the contract's schedule RERR_RETRY_MS (section 7:
// 500, 1000, 2000 ms). A RERR_ACK stops the retries. When the schedule is spent
// without an ACK the entry is marked failed, the node logs RETRY_PENDING and the
// dead route stays out of the table.
//
// This module is state only: it never logs and never sends. The node asks what is
// due, sends it, and reports back, so the section 11 log keeps one writer.
// ---------------------------------------------------------------------------
struct RerrEntry {
    std::string rerr_id;                 // same id on every retry of this entry
    std::string neighbour;               // who the RERR goes to
    std::string destination;             // the unreachable destination
    std::uint64_t dest_seq = 0;          // its sequence number after the raise
    std::vector<std::string> precursors; // the neighbours this RERR was queued for
    std::size_t attempts = 0;            // sends so far
    std::int64_t next_retry_ms = 0;      // when the next send is due
    bool acked = false;
    bool failed = false;
};

class RerrOutbox {
public:
    // Queue one entry per neighbour for this destination, all sharing one id.
    void enqueue(const std::string& destination, std::uint64_t dest_seq,
                 const std::vector<std::string>& neighbours, std::int64_t now_ms);
    // Entries to send now: first send, or a retry whose delay has passed.
    std::vector<RerrEntry> ready(std::int64_t now_ms) const;
    // Counts one send and schedules the next retry from RERR_RETRY_MS. When the
    // schedule is spent the entry waits for reap().
    void mark_sent(const RerrEntry& entry, std::int64_t now_ms);
    // Entries whose retries are spent with no ACK. They are marked failed and
    // removed, so a caller that logs RETRY_PENDING does it once per entry.
    std::vector<RerrEntry> reap(std::int64_t now_ms);
    // RERR_ACK: stops the retries for that id towards that neighbour.
    bool on_ack(const std::string& rerr_id, const std::string& neighbour);
    std::size_t pending() const;
    std::size_t size() const { return entries_.size(); }
    void clear() { entries_.clear(); }

private:
    std::vector<RerrEntry> entries_;
};

}  // namespace recap

#endif  // RECAP_RERR_HPP
