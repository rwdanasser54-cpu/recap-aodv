#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace recap {

struct RouteEntry {
    std::string destination;
    std::string next_hop;
    std::optional<int64_t> dest_seq;
    int hop_count = 0;
    int64_t expires_at_ms = 0;
    int64_t next_hop_epoch = 0;
    bool active = false;
};

class RouteTable {
public:
    RouteTable() = default;
    void upsertRoute(const RouteEntry& entry);
    std::optional<RouteEntry> getValidRoute(const std::string& destination, int64_t now_ms);
    bool refreshLifetime(const std::string& destination, int64_t now_ms, int64_t ttl_ms = 30000);
    void invalidateDestination(const std::string& destination);
    void invalidateByNextHop(const std::string& next_hop);
    void purgeExpired(int64_t now_ms);

private:
    std::vector<RouteEntry> entries_;
};

} // namespace recap
