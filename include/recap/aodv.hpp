#ifndef RECAP_AODV_HPP
#define RECAP_AODV_HPP

#include "recap/route_table.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace recap {

inline constexpr std::chrono::milliseconds kHelloInterval{1000};
inline constexpr std::chrono::milliseconds kNeighborTimeout{3000};
inline constexpr std::chrono::milliseconds kRouteLifetime{30000};
inline constexpr std::uint32_t kRreqInitialTtl{8};
inline constexpr std::chrono::milliseconds kRequestCacheLifetime{10000};
inline constexpr std::size_t kMaxDatagramBytes{1400};

struct Neighbor {
    std::string id;
    bool ready{false};
};

struct Rreq {
    std::string originator_id;
    std::uint64_t originator_epoch{0};
    std::uint64_t rreq_id{0};
    std::string destination_id;
    std::uint64_t destination_sequence{0};
    std::uint32_t hop_count{0};
    std::uint32_t ttl{0};
};

struct Rrep {
    std::string originator_id;
    std::string destination_id;
    std::uint64_t destination_sequence{0};
    std::uint32_t hop_count{0};
};

struct Route {
    std::string destination_id;
    std::string next_hop;
    std::uint64_t destination_sequence{0};
    std::uint32_t hop_count{0};
    bool valid{true};
};

// Transport/authentication remain owned by the integration layer.
// The callback sends a logical AODV message to one READY direct neighbor.
using SendRreq = std::function<void(const std::string&, const Rreq&)>;
using SendRrep = std::function<void(const std::string&, const Rrep&)>;

// Initialize the shared logger once in the node process before using this engine.
class AodvEngine {
public:
    using Clock = std::chrono::steady_clock;
    using Now = std::function<Clock::time_point()>;

    explicit AodvEngine(std::string self_id, Now now = Clock::now);

    void set_neighbors(const std::vector<Neighbor>& neighbors);
    void set_send_callbacks(SendRreq send_rreq, SendRrep send_rrep);

    // Starts route discovery at TTL 8 and fans out to READY neighbors only.
    bool start_route_discovery(const std::string& destination,
                               std::uint64_t destination_sequence,
                               std::uint64_t own_epoch,
                               std::uint64_t rreq_id);

    // Handles an incoming logical RREQ. incoming_neighbor is the authenticated
    // direct peer supplied by the UDP/authentication layer, never trusted from payload.
    bool receive_rreq(const Rreq& request,
                      const std::string& incoming_neighbor,
                      std::uint64_t own_epoch);

    // Handles an incoming RREP and installs/updates the forward route.
    bool receive_rrep(const Rrep& reply,
                      const std::string& incoming_neighbor);

    // A successful lookup counts as using the route and refreshes its lifetime.
    std::optional<Route> find_route(const std::string& destination);
    // Prunes expired entries before returning the live deduplication count.
    std::size_t seen_rreq_count();
    // Contract section 10: every route through this neighbour dies and each
    // destination sequence number is raised by DEST_SEQ_STEP. Returns the
    // destinations that were invalidated.
    std::vector<std::string> invalidate_routes_via(const std::string& next_hop);
    // The sequence number a destination has to be asked for at least.
    std::optional<std::uint64_t> route_seq_hint(const std::string& destination) const;
    // A RERR from `next_hop` says that destination is unreachable through it: only
    // the routes that actually run through `next_hop` die, and the destination
    // sequence number is raised so the next discovery asks for a fresher one.
    bool drop_route_via(const std::string& next_hop, const std::string& destination);

private:
    struct ReverseRoute {
        std::string next_hop;
        std::uint64_t originator_epoch{0};
        std::uint32_t hop_count{0};
        Clock::time_point last_used;
    };

    static std::string duplicate_key(const Rreq& request);
    bool is_ready_neighbor(const std::string& id) const;
    void fanout_rreq(const Rreq& request, const std::string& except_neighbor,
                     std::uint64_t own_epoch);
    void prune_seen_rreq(Clock::time_point now);
    ReverseRoute* find_reverse_route(const std::string& originator, Clock::time_point now);
    bool install_route(Route route, Clock::time_point now);
    // A next hop is usable while it is this node itself or a READY neighbour.
    RouteTable::NextHopUsable next_hop_usable() const;


    std::string self_id_;
    Now now_;
    std::unordered_map<std::string, bool> neighbors_;
    std::unordered_map<std::string, Clock::time_point> seen_rreq_;
    std::unordered_map<std::string, ReverseRoute> reverse_routes_;
    // Forward routes (contract section 6 route maintenance, Aya's module).
    RouteTable routes_;
    SendRreq send_rreq_;
    SendRrep send_rrep_;
};

} // namespace recap
#endif
