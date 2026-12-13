#include "recap/route_table.hpp"

namespace recap {

void RouteTable::upsertRoute(const RouteEntry& entry) {
    for (auto& existing : entries_) {
        if (existing.destination == entry.destination) {
            existing = entry;
            return;
        }
    }
    entries_.push_back(entry);
}

std::optional<RouteEntry> RouteTable::getValidRoute(const std::string& destination, int64_t now_ms) {
    for (auto& entry : entries_) {
        if (entry.destination == destination && entry.active) {
            if (entry.expires_at_ms <= now_ms) {
                entry.active = false;
                continue;
            }
            return entry;
        }
    }
    return std::nullopt;
}

bool RouteTable::refreshLifetime(const std::string& destination, int64_t now_ms, int64_t ttl_ms) {
    for (auto& entry : entries_) {
        if (entry.destination == destination && entry.active && entry.expires_at_ms > now_ms) {
            entry.expires_at_ms = now_ms + ttl_ms;
            return true;
        }
    }
    return false;
}

void RouteTable::invalidateDestination(const std::string& destination) {
    for (auto& entry : entries_) {
        if (entry.destination == destination && entry.active) {
            entry.active = false;
            if (entry.dest_seq.has_value()) {
                *entry.dest_seq += 1;
            }
        }
    }
}

void RouteTable::invalidateByNextHop(const std::string& next_hop) {
    for (auto& entry : entries_) {
        if (entry.next_hop == next_hop && entry.active) {
            entry.active = false;
            if (entry.dest_seq.has_value()) {
                *entry.dest_seq += 1;
            }
        }
    }
}

void RouteTable::purgeExpired(int64_t now_ms) {
    for (auto& entry : entries_) {
        if (entry.active && entry.expires_at_ms <= now_ms) {
            entry.active = false;
        }
    }
}

} // namespace recap
