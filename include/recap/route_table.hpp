#ifndef RECAP_ROUTE_TABLE_HPP
#define RECAP_ROUTE_TABLE_HPP

#include "recap/types.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace recap {

// ---------------------------------------------------------------------------
// Route table (contract section 6 route maintenance; owner: Aya)
//
// A forward route is the destination, the next hop, the hop count and the
// destination sequence number (section 6, RREP fields). Its lifetime is
// ROUTE_LIFETIME_MS (section 7, 30000 ms) and every use refreshes it. The table
// starts empty at every boot (section 10), and a route whose next hop is no
// longer a READY neighbour is not usable (section 7.1).
// ---------------------------------------------------------------------------
struct RouteEntry {
    std::string destination;
    std::string next_hop;
    std::uint64_t dest_seq = 0;
    std::uint32_t hop_count = 0;
};

class RouteTable {
public:
    using Clock = std::chrono::steady_clock;
    using TimePoint = Clock::time_point;
    // A next hop is usable only while it is a READY neighbour. The node owns that
    // state, so the table asks for it instead of guessing.
    using NextHopUsable = std::function<bool(const std::string&)>;

    enum class Status {
        Found,            // a live route
        Missing,          // no entry for this destination
        Expired,          // older than ROUTE_LIFETIME_MS, removed now
        NextHopUnusable,  // next hop is not a READY neighbour, removed now
    };

    struct Result {
        Status status = Status::Missing;
        // Filled for Found, and also for Expired / NextHopUnusable so the caller
        // can log the route it has just lost.
        RouteEntry entry;
    };

    // Insert or update one entry, stamped with `now` as its last use.
    bool install(const RouteEntry& entry, TimePoint now);

    // Contract route update rule: a newer destination sequence number wins, and
    // at the same sequence number the shorter path wins.
    static bool supersedes(const RouteEntry& candidate, const RouteEntry& existing);

    // Live lookup that counts as use: a hit refreshes the lifetime.
    Result lookup(const std::string& destination, TimePoint now,
                  const NextHopUsable& next_hop_usable);
    // The same checks without refreshing the lifetime (used while installing).
    Result probe(const std::string& destination, TimePoint now,
                 const NextHopUsable& next_hop_usable);

    bool erase(const std::string& destination);
    // Contract section 10 invalidation: every route through this neighbour dies
    // and the destination sequence number of each destination is raised by
    // DEST_SEQ_STEP, so a cached RREP cannot bring the old path back. Returns the
    // destinations that were invalidated.
    std::vector<std::string> invalidate_by_next_hop(const std::string& next_hop);
    // The sequence number a destination must be asked for at least, taken from the
    // routes seen so far and from invalidations.
    std::optional<std::uint64_t> seq_hint(const std::string& destination) const;
    // Raise the sequence number a destination must be asked for at least
    // (contract section 10: DEST_SEQ_STEP after a route dies).
    void raise_seq_hint(const std::string& destination, std::uint64_t seq);
    std::size_t purge_expired(TimePoint now);
    void clear();
    std::size_t size() const { return entries_.size(); }

private:
    struct Stored {
        RouteEntry entry;
        TimePoint last_used;
    };
    std::unordered_map<std::string, Stored> entries_;
    // Destination sequence numbers outlive the routes they came with, so an
    // invalidation can raise them (section 10) instead of forgetting them.
    std::unordered_map<std::string, std::uint64_t> seq_hints_;
};

// ---------------------------------------------------------------------------
// DATA forwarding (contract section 6: packet_id, ttl, link_sequence,
// app_payload; the frame is re-wrapped for every hop, so link_sequence is per
// hop and the TTL drops by one at every forward; owner: Aya)
//
// The forwarder only decides. It never logs and never sends: the node keeps the
// one place that writes the wire log and the transport, so the section 11 log
// lines stay exactly what they were before this module existed.
// ---------------------------------------------------------------------------
struct DataForwardDecision {
    enum class Action {
        Deliver,         // this node is the final destination
        Forward,         // send outbound to next_hop
        DropTtlExpired,  // the TTL reached zero on a packet that had to be forwarded
        NoRoute,         // no live route to the final destination
        Unaddressed,     // the payload is not in the DATA layout of this build
    };

    Action action = Action::Unaddressed;
    std::string final_dest;  // empty when the payload could not be decoded
    std::string next_hop;    // Forward only
    Message outbound;        // Forward only: the frame re-wrapped for the next hop
    std::size_t payload_bytes = 0;  // Deliver only
};

class DataForwarder {
public:
    using RouteLookup = std::function<std::optional<RouteEntry>(const std::string& destination)>;
    // Called when DATA needs a route this node does not have. The node owns the
    // AODV engine and the pacing of discovery, so it does the asking.
    using RouteRequest = std::function<void(const std::string& destination, std::int64_t now_ms)>;

    DataForwarder() = default;
    void configure(std::string local_id, RouteLookup lookup, RouteRequest request_route);

    // `msg` is the frame as received, `final_dest` the decoded destination (empty
    // when the payload is not in the DATA layout) and `payload_bytes` the decoded
    // application bytes, so the payload layout itself stays in one place.
    DataForwardDecision on_receive_data(const Message& msg, const std::string& final_dest,
                                        std::size_t payload_bytes, std::int64_t now_ms);

private:
    std::string local_id_;
    RouteLookup lookup_;
    RouteRequest request_route_;
};

}  // namespace recap

#endif  // RECAP_ROUTE_TABLE_HPP
