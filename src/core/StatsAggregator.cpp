#include "core/StatsAggregator.h"
#include "core/Parser.h"
#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cstring>
#include <stdexcept>

namespace {

    struct ParsedIp {
        int family = AF_UNSPEC;                 // AF_INET / AF_INET6 / AF_UNSPEC
        std::array<unsigned char, 16> bytes{};  // big enough for IPv6
        size_t len = 0;
    };

    static ParsedIp parse_ip(const std::string& s) {
        ParsedIp out{};

        in_addr v4{};
        if (::inet_pton(AF_INET, s.c_str(), &v4) == 1) {
            out.family = AF_INET;
            out.len = 4;
            std::memcpy(out.bytes.data(), &v4, 4);
            return out;
        }

        in6_addr v6{};
        if (::inet_pton(AF_INET6, s.c_str(), &v6) == 1) {
            out.family = AF_INET6;
            out.len = 16;
            std::memcpy(out.bytes.data(), &v6, 16);
            return out;
        }

        return out; // AF_UNSPEC
    }

    // True if (ip_a, port_a) is "less than or equal to" (ip_b, port_b) in a stable, numeric-aware way.
    static bool endpoint_leq(const std::string& ip_a, uint16_t port_a,
                            const std::string& ip_b, uint16_t port_b) {
        const auto a = parse_ip(ip_a);
        const auto b = parse_ip(ip_b);

        // Numeric compare when both parse and share same family/size.
        if (a.family != AF_UNSPEC && b.family != AF_UNSPEC && a.family == b.family && a.len == b.len) {
            const int cmp = std::memcmp(a.bytes.data(), b.bytes.data(), a.len);
            if (cmp != 0) return cmp < 0;
            return port_a <= port_b;
        }

        // Prefer parsed IPs over unparsed for stability.
        if (a.family != AF_UNSPEC && b.family == AF_UNSPEC) return true;
        if (a.family == AF_UNSPEC && b.family != AF_UNSPEC) return false;

        // Fallback: string compare (should be rare if inputs are real IPs).
        if (ip_a != ip_b) return ip_a < ip_b;
        return port_a <= port_b;
    }

} // namespace

StatsAggregator::StatsAggregator(
    std::chrono::seconds window_size,
    size_t history_depth,
    std::chrono::system_clock::time_point window_start,
    std::chrono::steady_clock::time_point steady_start)
    : impl_(std::make_unique<Impl>()) {
    if (window_size <= std::chrono::seconds::zero()) {
        throw std::invalid_argument("StatsAggregator window size must be positive");
    }
    if (history_depth == 0) {
        throw std::invalid_argument("StatsAggregator history depth must be positive");
    }

    impl_->window_size = window_size;
    impl_->history_depth = history_depth;
    impl_->stats_history.resize(history_depth);
    impl_->current.window_start = window_start;
    impl_->current.window_size = window_size;
    impl_->steady_window_start = steady_start;
}

std::optional<AggregatedStats> StatsAggregator::advanceWindow(
    std::chrono::steady_clock::time_point now) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto window_end = impl_->steady_window_start + impl_->window_size;
    if (now < window_end) {
        return std::nullopt;
    }

    return rotateWindowLocked();
}

void StatsAggregator::advanceWindow() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (impl_->last_packet_ts.time_since_epoch().count() != 0) {
        impl_->current.window_start = impl_->last_packet_ts;
    }
    rotateWindowLocked();
    impl_->last_packet_ts = {};
}

std::optional<AggregatedStats> StatsAggregator::rotateWindowLocked() {
    impl_->current.window_size = impl_->window_size;
    AggregatedStats completed = impl_->current;
    impl_->stats_history[impl_->head] = completed;
    impl_->head = (impl_->head + 1) % impl_->history_depth;
    impl_->count = std::min(impl_->count + 1, impl_->history_depth);

    impl_->current = AggregatedStats();
    impl_->current.window_start = completed.window_start + impl_->window_size;
    impl_->current.window_size = impl_->window_size;
    impl_->steady_window_start += impl_->window_size;
    return completed;
}

// Circular Buffer: get ordered history
std::vector<AggregatedStats> StatsAggregator::history() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<AggregatedStats> ordered;

    const size_t num_windows = impl_->count;
    for (size_t i = 0; i < num_windows; ++i) {
        size_t idx = (impl_->head + impl_->history_depth - num_windows + i) % impl_->history_depth;
        ordered.push_back(impl_->stats_history[idx]);
    }
    return ordered;
}

AggregatedStats StatsAggregator::currentStats() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return impl_->current;
}

void StatsAggregator::ingest(const ParsedPacket& packet) {
    // Build FlowKey from packet
    FlowKey key;
    key.iface = packet.meta.iface;
    key.protocol = packet.transport.protocol;
    key.src_ip = packet.network.src_ip;
    key.src_port = packet.transport.src_port;
    key.dst_ip = packet.network.dst_ip;
    key.dst_port = packet.transport.dst_port;

    std::lock_guard<std::mutex> lock(mutex_);
    auto& stats = impl_->current.flows[key];
    auto now = packet.meta.timestamp;
    impl_->last_packet_ts = now;

    if (stats.pkts_c2s == 0 && stats.pkts_s2c == 0) {
        stats.first_seen = now;
        stats.state = FlowStats::NEW;
    }
    stats.last_seen = now;

    // Direction: c2s or s2c (numeric IP compare; stable fallback)
    const bool is_c2s = endpoint_leq(
        key.src_ip, key.src_port,
        key.dst_ip, key.dst_port
    );

    if (is_c2s) {
        stats.bytes_c2s += packet.meta.cap_len;
        stats.pkts_c2s++;
    } else {
        stats.bytes_s2c += packet.meta.cap_len;
        stats.pkts_s2c++;
    }

    // State transitions for TCP
    if (packet.transport.protocol == 6) {
        if (packet.transport.tcp_flags & 0x02) { // SYN
            stats.state = FlowStats::NEW;
        } else if (packet.transport.tcp_flags & 0x10) { // ACK
            if (stats.state == FlowStats::NEW) {
                stats.state = FlowStats::ESTABLISHED;
            }
        } else if (packet.transport.tcp_flags & 0x01) { // FIN
            stats.state = FlowStats::CLOSING;
        }
    } else {
        if (stats.state == FlowStats::NEW) {
            stats.state = FlowStats::ESTABLISHED;
        }
    }

    // Protocol breakdown (by protocol number)
    uint8_t proto = packet.transport.protocol;

    impl_->current.protocol_bytes[proto] += packet.meta.cap_len;
    impl_->current.protocol_packets[proto] += 1;

    // Update totals
    impl_->current.total_bytes += packet.meta.cap_len;
    impl_->current.total_packets +=1; 
    
}

void StatsAggregator::recordPacketSize(size_t size) {
    std::lock_guard<std::mutex> lock(size_mutex_);
    if (size <= 64) {
        packet_sizes_.tiny++;
    } else if (size <= 128) {
        packet_sizes_.small++;
    } else if (size <= 512) {
        packet_sizes_.medium++;
    } else if (size <= 1024) {
        packet_sizes_.large++;
    } else {
        packet_sizes_.jumbo++;
    }
}

PacketSizeDistribution StatsAggregator::getPacketSizeDistribution() const {
    std::lock_guard<std::mutex> lock(size_mutex_);
    return packet_sizes_;
}
