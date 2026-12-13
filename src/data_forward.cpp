#include "recap/route_table.hpp"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace recap {

namespace {
constexpr size_t kMaxAppPayloadBytes = 512;
constexpr int64_t kDefaultRouteLifetimeMs = 30000;
} // namespace

struct DataPayload {
    std::string source_id;
    std::string destination_id;
    std::string app_payload;
};

struct LinkPacket {
    int version = 1;
    std::string message_type;
    std::string sender_id;
    std::string receiver_id;
    int64_t sender_epoch = 0;
    int64_t expected_receiver_epoch = 0;
    uint64_t link_sequence = 0;
    std::string packet_id;
    int ttl = 8;
    DataPayload data;
    std::string hmac;
};

struct IncomingRerr {
    std::string rerr_id;
    std::string sender_id;
    std::vector<std::string> unreachable_destinations;
};

class DataForwarder {
public:
    DataForwarder(std::string local_node_id, RouteTable& route_table)
        : local_node_id_(std::move(local_node_id)), route_table_(route_table) {}

    bool onReceiveData(LinkPacket pkt, int64_t now_ms) {
        if (pkt.data.app_payload.size() > kMaxAppPayloadBytes) {
            return false;
        }

        pkt.ttl -= 1;
        if (pkt.ttl <= 0) {
            return false;
        }

        if (pkt.data.destination_id == local_node_id_) {
            deliverAppData(pkt.packet_id, pkt.data);
            return true;
        }

        auto route = route_table_.getValidRoute(pkt.data.destination_id, now_ms);
        if (!route.has_value()) {
            return false;
        }

        route_table_.refreshLifetime(pkt.data.destination_id, now_ms, kDefaultRouteLifetimeMs);

        pkt.sender_id = local_node_id_;
        pkt.receiver_id = route->next_hop;
        pkt.expected_receiver_epoch = getCurrentEpochForPeer(route->next_hop);
        pkt.link_sequence = nextLinkSequenceForPeer(route->next_hop);
        pkt.hmac = signEnvelopeForPeer(route->next_hop, pkt);

        return sendLinkPacket(route->next_hop, pkt);
    }

    bool onReceiveRerr(const IncomingRerr& rerr) {
        if (!alreadySeenRerr(rerr.rerr_id)) {
            for (const auto& dest : rerr.unreachable_destinations) {
                route_table_.invalidateDestination(dest);
            }
            markRerrSeen(rerr.rerr_id);
        }

        sendRerrAck(rerr.sender_id, rerr.rerr_id);
        return true;
    }

private:
    std::string local_node_id_;
    RouteTable& route_table_;
    std::vector<std::string> seen_rerr_ids_;

    bool alreadySeenRerr(const std::string& rerr_id) const {
        return std::find(seen_rerr_ids_.begin(), seen_rerr_ids_.end(), rerr_id) != seen_rerr_ids_.end();
    }

    void markRerrSeen(const std::string& rerr_id) {
        seen_rerr_ids_.push_back(rerr_id);
    }

    void deliverAppData(const std::string& packet_id, const DataPayload& data) {
        std::cout << "Delivered packet " << packet_id << " from " << data.source_id
                  << ": " << data.app_payload << "\n";
    }

    int64_t getCurrentEpochForPeer(const std::string&) {
        return 1;
    }

    uint64_t nextLinkSequenceForPeer(const std::string&) {
        return 1;
    }

    std::string signEnvelopeForPeer(const std::string&, const LinkPacket&) {
        return "hmac_stub";
    }

    bool sendLinkPacket(const std::string& next_hop, const LinkPacket&) {
        std::cout << "Forwarded packet to " << next_hop << "\n";
        return true;
    }

    void sendRerrAck(const std::string& to_node, const std::string& rerr_id) {
        std::cout << "Sent RERR_ACK to " << to_node << " for " << rerr_id << "\n";
    }
};

} // namespace recap
