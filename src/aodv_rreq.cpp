#include "recap/aodv.hpp"
#include "recap/logger.hpp"

#include <algorithm>
#include <utility>

namespace recap {

AodvEngine::AodvEngine(std::string self_id, Now now)
    : self_id_(std::move(self_id)), now_(std::move(now)) {}

void AodvEngine::set_neighbors(const std::vector<Neighbor>& neighbors) {
    neighbors_.clear();
    for (const auto& neighbor : neighbors) neighbors_[neighbor.id] = neighbor.ready;
}

void AodvEngine::set_send_callbacks(SendRreq send_rreq, SendRrep send_rrep) {
    send_rreq_ = std::move(send_rreq);
    send_rrep_ = std::move(send_rrep);
}

bool AodvEngine::start_route_discovery(const std::string& destination,
                                       std::uint64_t destination_sequence,
                                       std::uint64_t own_epoch,
                                       std::uint64_t rreq_id) {
    const auto now = now_();
    prune_seen_rreq(now);
    if (destination.empty() || destination == self_id_ || !send_rreq_) return false;

    Rreq request{self_id_, own_epoch, rreq_id, destination,
                 destination_sequence, 0, kRreqInitialTtl};
    const auto key = duplicate_key(request);
    if (!seen_rreq_.emplace(key, now).second) {
        // Duplicate RREQ: ignored silently, it is not a MSG_DROP (section 11
        // reasons are HMAC_FAIL / EPOCH_MISMATCH).
        return false;
    }
    fanout_rreq(request, "", own_epoch);
    return true;
}

bool AodvEngine::receive_rreq(const Rreq& request,
                              const std::string& incoming_neighbor,
                              std::uint64_t own_epoch) {
    const auto now = now_();
    prune_seen_rreq(now);
    if (request.originator_id.empty() || request.destination_id.empty() ||
        request.originator_id == self_id_ || incoming_neighbor.empty() ||
        !is_ready_neighbor(incoming_neighbor))
        return false;

    const auto key = duplicate_key(request);
    const auto local_epoch = static_cast<std::int64_t>(own_epoch);
    // The receiver has consumed one hop. Do not underflow or forward a zero TTL.
    Rreq updated = request;
    updated.hop_count += 1;
    if (updated.ttl > 0) updated.ttl -= 1;

    if (!seen_rreq_.emplace(key, now).second) {
        // Duplicate RREQ: ignored silently, it is not a MSG_DROP. One exception:
        // a destination answers a copy that arrived over a shorter path, so the
        // originator can install the shortest route when several copies reach the
        // destination within the same millisecond.
        if (request.destination_id == self_id_ && is_ready_neighbor(incoming_neighbor)) {
            auto* shorter = find_reverse_route(request.originator_id, now);
            if (shorter != nullptr && updated.hop_count < shorter->hop_count) {
                shorter->next_hop = incoming_neighbor;
                shorter->hop_count = updated.hop_count;
                shorter->last_used = now;
                const auto better_sequence = std::max<std::uint64_t>(1, request.destination_sequence);
                Rrep better_reply{request.originator_id, self_id_, better_sequence, 0};
                if (send_rrep_) send_rrep_(incoming_neighbor, better_reply);
                return true;
            }
        }
        return false;
    }

    auto* reverse = find_reverse_route(request.originator_id, now);
    const bool install_reverse = !reverse || request.originator_epoch > reverse->originator_epoch ||
        (request.originator_epoch == reverse->originator_epoch &&
         (updated.hop_count < reverse->hop_count || !is_ready_neighbor(reverse->next_hop)));
    if (install_reverse) {
        reverse = &reverse_routes_.insert_or_assign(request.originator_id,
            ReverseRoute{incoming_neighbor, request.originator_epoch, updated.hop_count, now})
            .first->second;
    }

    const bool is_destination = request.destination_id == self_id_;
    const auto reply_sequence = std::max<std::uint64_t>(1, request.destination_sequence);
    const bool install_self = is_destination &&
        install_route(Route{self_id_, self_id_, reply_sequence, 0, true}, now);
    const std::string extra = std::string(R"({"layer":"aodv","reverse_route_installed":)") +
        (install_reverse ? "true" : "false") + R"(,"route_installed":)" +
        (install_self ? "true}" : "false}");
    recap::log("MSG_RECV", incoming_neighbor, "RREQ", key, 0, 0, 0, local_epoch,
               0, true, "", extra);

    // The destination replies along the reverse route even if the RREQ arrived at zero.
    if (is_destination) {
        Rrep reply{request.originator_id, self_id_, reply_sequence, 0};
        if (send_rrep_ && is_ready_neighbor(reverse->next_hop)) {
            reverse->last_used = now;
            const auto next_hop = reverse->next_hop;
            // The transport writes the MSG_SEND line, with extra.bytes.
            send_rrep_(next_hop, reply);
        }
        return true;
    }

    if (updated.ttl == 0) return true; // Seen and recorded, but not forwarded.
    fanout_rreq(updated, incoming_neighbor, own_epoch);
    return true;
}

std::size_t AodvEngine::seen_rreq_count() {
    prune_seen_rreq(now_());
    return seen_rreq_.size();
}

void AodvEngine::prune_seen_rreq(Clock::time_point now) {
    for (auto it = seen_rreq_.begin(); it != seen_rreq_.end();) {
        if (now - it->second >= kRequestCacheLifetime) it = seen_rreq_.erase(it);
        else ++it;
    }
}

std::string AodvEngine::duplicate_key(const Rreq& request) {
    return request.originator_id + "|" + std::to_string(request.originator_epoch) +
           "|" + std::to_string(request.rreq_id);
}

bool AodvEngine::is_ready_neighbor(const std::string& id) const {
    const auto it = neighbors_.find(id);
    return it != neighbors_.end() && it->second;
}

void AodvEngine::fanout_rreq(const Rreq& request, const std::string& except_neighbor,
                             std::uint64_t own_epoch) {
    (void)own_epoch;  // the transport writes the MSG_SEND line, with extra.bytes
    if (!send_rreq_) return;
    for (const auto& [neighbor_id, ready] : neighbors_) {
        if (ready && neighbor_id != except_neighbor) {
            // The transport owns the wire log, including the serialized byte count.
            send_rreq_(neighbor_id, request);
        }
    }
}

} // namespace recap
