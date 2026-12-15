#include "recap/aodv.hpp"
#include "recap/logger.hpp"

#include <utility>

namespace recap {

bool AodvEngine::receive_rrep(const Rrep& reply,
                              const std::string& incoming_neighbor) {
    if (reply.originator_id.empty() || reply.destination_id.empty() ||
        incoming_neighbor.empty() || !is_ready_neighbor(incoming_neighbor))
        return false;

    const auto now = now_();
    auto* reverse = self_id_ == reply.originator_id
        ? nullptr : find_reverse_route(reply.originator_id, now);
    if (self_id_ != reply.originator_id && !reverse) return false;

    Rrep updated = reply;
    updated.hop_count += 1;

    const bool installed = install_route(Route{reply.destination_id, incoming_neighbor,
                                               reply.destination_sequence, updated.hop_count,
                                               true}, now);
    recap::log("MSG_RECV", incoming_neighbor, "RREP", "-", 0, 0, 0, 0, 0, true, "",
               installed ? R"({"layer":"aodv","route_installed":true})"
                         : R"({"layer":"aodv","route_installed":false})");

    if (!reverse || !send_rrep_ || !is_ready_neighbor(reverse->next_hop) ||
        reverse->next_hop == incoming_neighbor)
        return true;

    // Continue the reply toward the originator using the stored reverse route.
    reverse->last_used = now;
    const auto next_hop = reverse->next_hop;
    // The transport writes the MSG_SEND line, with extra.bytes.
    send_rrep_(next_hop, updated);
    return true;
}

std::optional<Route> AodvEngine::find_route(const std::string& destination) {
    const auto now = now_();
    // A successful lookup counts as using the route and refreshes its lifetime
    // (contract section 6, route maintenance).
    const auto result = routes_.lookup(destination, now, next_hop_usable());
    switch (result.status) {
        case RouteTable::Status::Found:
            return Route{result.entry.destination, result.entry.next_hop, result.entry.dest_seq,
                         result.entry.hop_count, true};
        case RouteTable::Status::Expired:
            recap::log("MSG_DROP", result.entry.next_hop, "RREP", "-", 0, 0, 0, 0, 0,
                       false, "ROUTE_EXPIRED", R"({"layer":"aodv","route":"forward"})");
            return std::nullopt;
        case RouteTable::Status::NextHopUnusable:
        case RouteTable::Status::Missing:
            return std::nullopt;
    }
    return std::nullopt;
}

RouteTable::NextHopUsable AodvEngine::next_hop_usable() const {
    return [this](const std::string& next_hop) {
        return next_hop == self_id_ || is_ready_neighbor(next_hop);
    };
}

AodvEngine::ReverseRoute* AodvEngine::find_reverse_route(const std::string& originator,
                                                       Clock::time_point now) {
    const auto it = reverse_routes_.find(originator);
    if (it == reverse_routes_.end()) return nullptr;
    if (now - it->second.last_used >= kRouteLifetime) {
        recap::log("MSG_DROP", it->second.next_hop, "RREQ", "-", 0, 0, 0, 0, 0, false,
                   "ROUTE_EXPIRED", R"({"layer":"aodv","route":"reverse"})");
        reverse_routes_.erase(it);
        return nullptr;
    }
    return &it->second;
}

bool AodvEngine::install_route(Route route, Clock::time_point now) {
    // The existing entry is probed first, exactly as before: a route that has
    // expired, or whose next hop is no longer a READY neighbour, is dropped (and
    // an expiry is logged once) before the new route is compared against it.
    const auto existing = routes_.probe(route.destination_id, now, next_hop_usable());
    if (existing.status == RouteTable::Status::Expired) {
        recap::log("MSG_DROP", existing.entry.next_hop, "RREP", "-", 0, 0, 0, 0, 0,
                   false, "ROUTE_EXPIRED", R"({"layer":"aodv","route":"forward"})");
    }
    const RouteEntry candidate{route.destination_id, route.next_hop,
                               route.destination_sequence, route.hop_count};
    if (existing.status == RouteTable::Status::Found &&
        !RouteTable::supersedes(candidate, existing.entry)) {
        return false;
    }
    return routes_.install(candidate, now);
}

std::vector<std::string> AodvEngine::invalidate_routes_via(const std::string& next_hop) {
    return routes_.invalidate_by_next_hop(next_hop);
}

std::optional<std::uint64_t> AodvEngine::route_seq_hint(const std::string& destination) const {
    return routes_.seq_hint(destination);
}

bool AodvEngine::drop_route_via(const std::string& next_hop, const std::string& destination) {
    if (next_hop.empty() || destination.empty()) return false;
    // Only a route that runs through the neighbour that sent the RERR is affected;
    // dropping any other route to that destination would throw away a working path
    // the neighbour knows nothing about.
    const auto entry = routes_.probe(destination, now_(), next_hop_usable());
    if (entry.status != RouteTable::Status::Found || entry.entry.next_hop != next_hop) {
        return false;
    }
    routes_.raise_seq_hint(destination, entry.entry.dest_seq + DEST_SEQ_STEP);
    return routes_.erase(destination);
}

} // namespace recap
