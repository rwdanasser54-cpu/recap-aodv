#include "recap/route_table.hpp"

#include <utility>

namespace recap {

void DataForwarder::configure(std::string local_id, RouteLookup lookup, RouteRequest request_route) {
    local_id_ = std::move(local_id);
    lookup_ = std::move(lookup);
    request_route_ = std::move(request_route);
}

DataForwardDecision DataForwarder::on_receive_data(const Message& msg, const std::string& final_dest,
                                                   std::size_t payload_bytes, std::int64_t now_ms) {
    DataForwardDecision decision;
    decision.final_dest = final_dest;

    // 1. The payload did not decode into the DATA layout of this build.
    if (final_dest.empty()) {
        decision.action = DataForwardDecision::Action::Unaddressed;
        return decision;
    }

    // 2. Delivery: this node is the final destination named in the payload.
    if (final_dest == local_id_) {
        decision.action = DataForwardDecision::Action::Deliver;
        decision.payload_bytes = payload_bytes;
        return decision;
    }

    // 3. The TTL is the forwarding budget and drops by one at every hop.
    if (msg.ttl == 0) {
        decision.action = DataForwardDecision::Action::DropTtlExpired;
        return decision;
    }

    // 4. Forwarding: re-encapsulate for the next hop of the live route.
    const std::optional<RouteEntry> route = lookup_ ? lookup_(final_dest) : std::nullopt;
    if (!route) {
        // No route yet. The node owns the AODV engine and the pacing of discovery
        // (one timer shared with the traffic generator), so it does the asking.
        if (request_route_) request_route_(final_dest, now_ms);
        decision.action = DataForwardDecision::Action::NoRoute;
        return decision;
    }

    decision.action = DataForwardDecision::Action::Forward;
    decision.next_hop = route->next_hop;
    decision.outbound.type = MessageType::DATA;
    decision.outbound.packet_id = msg.packet_id;
    decision.outbound.ttl = msg.ttl - 1;
    decision.outbound.app_payload = msg.app_payload;
    // boot_epoch and link_sequence are stamped by the node's send path: the epoch
    // is this node's, and link_sequence counts per hop (section 6, "one frame per
    // hop"), so neither travels with the packet.
    return decision;
}

}  // namespace recap
