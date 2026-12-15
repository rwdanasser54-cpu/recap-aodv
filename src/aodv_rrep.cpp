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
    auto* entry = find_live_route(destination, now);
    if (!entry || !entry->route.valid) return std::nullopt;
    entry->last_used = now;
    return entry->route;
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

AodvEngine::TimedRoute* AodvEngine::find_live_route(const std::string& destination,
                                                  Clock::time_point now) {
    const auto it = routes_.find(destination);
    if (it == routes_.end()) return nullptr;
    if (now - it->second.last_used >= kRouteLifetime) {
        recap::log("MSG_DROP", it->second.route.next_hop, "RREP", "-", 0, 0, 0, 0, 0,
                   false, "ROUTE_EXPIRED", R"({"layer":"aodv","route":"forward"})");
        routes_.erase(it);
        return nullptr;
    }
    // A route whose next hop is no longer a READY neighbour is dead (the link
    // went away, or that neighbour came back with a new epoch). Drop it here so
    // the next lookup starts a fresh discovery instead of sending into a hole.
    if (it->second.route.next_hop != self_id_ &&
        !is_ready_neighbor(it->second.route.next_hop)) {
        routes_.erase(it);
        return nullptr;
    }
    return &it->second;
}

bool AodvEngine::install_route(Route route, Clock::time_point now) {
    const auto* existing = find_live_route(route.destination_id, now);
    if (!existing || route.destination_sequence > existing->route.destination_sequence ||
        (route.destination_sequence == existing->route.destination_sequence &&
         route.hop_count < existing->route.hop_count)) {
        const auto destination = route.destination_id;
        routes_.insert_or_assign(destination, TimedRoute{std::move(route), now});
        return true;
    }
    return false;
}

} // namespace recap
