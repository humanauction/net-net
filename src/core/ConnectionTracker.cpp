#include "core/ConnectionTracker.h"
#include "core/Parser.h"
#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cstring>
#include <limits>
#include <mutex>
#include <shared_mutex>
#include <stdexcept>

namespace {

struct ParsedIp {
    int family = AF_UNSPEC;
    std::array<unsigned char, 16> bytes{};
    size_t size = 0;
};

ParsedIp parseIp(const std::string& value) {
    ParsedIp parsed;
    in_addr ipv4{};
    if (::inet_pton(AF_INET, value.c_str(), &ipv4) == 1) {
        parsed.family = AF_INET;
        parsed.size = sizeof(ipv4);
        std::memcpy(parsed.bytes.data(), &ipv4, parsed.size);
        return parsed;
    }

    in6_addr ipv6{};
    if (::inet_pton(AF_INET6, value.c_str(), &ipv6) == 1) {
        parsed.family = AF_INET6;
        parsed.size = sizeof(ipv6);
        std::memcpy(parsed.bytes.data(), &ipv6, parsed.size);
    }
    return parsed;
}

bool endpointLess(
    const std::string& left_ip,
    uint16_t left_port,
    const std::string& right_ip,
    uint16_t right_port) {
    const auto left = parseIp(left_ip);
    const auto right = parseIp(right_ip);
    if (left.family != AF_UNSPEC && right.family != AF_UNSPEC) {
        if (left.family != right.family) {
            return left.family == AF_INET;
        }
        const int address_order = std::memcmp(left.bytes.data(), right.bytes.data(), left.size);
        if (address_order != 0) {
            return address_order < 0;
        }
    } else if (left.family != right.family) {
        return left.family != AF_UNSPEC;
    } else if (left_ip != right_ip) {
        return left_ip < right_ip;
    }
    return left_port < right_port;
}

constexpr uint8_t TCP_FIN = 0x01;
constexpr uint8_t TCP_SYN = 0x02;
constexpr uint8_t TCP_RST = 0x04;
constexpr uint8_t TCP_ACK = 0x10;

void startTcpHandshake(FlowStats& stats, bool source_is_c2s, bool syn_ack) {
    stats.tcp_fin_c2s_seen = false;
    stats.tcp_fin_s2c_seen = false;
    stats.tcp_initiator_known = true;
    stats.tcp_initiator_is_c2s = syn_ack ? !source_is_c2s : source_is_c2s;
    stats.state = syn_ack ? FlowStats::SYN_ACK_RECEIVED : FlowStats::SYN_SENT;
}

void updateTcpState(FlowStats& stats, bool first_packet, bool source_is_c2s, uint8_t flags) {
    if ((flags & TCP_RST) != 0) {
        stats.state = FlowStats::RESET;
        return;
    }

    if (stats.state == FlowStats::CLOSED || stats.state == FlowStats::RESET) {
        if ((flags & TCP_SYN) != 0 && (flags & TCP_ACK) == 0) {
            startTcpHandshake(stats, source_is_c2s, false);
        }
        return;
    }

    if ((flags & TCP_FIN) != 0) {
        if (source_is_c2s) {
            stats.tcp_fin_c2s_seen = true;
        } else {
            stats.tcp_fin_s2c_seen = true;
        }
        stats.state = stats.tcp_fin_c2s_seen && stats.tcp_fin_s2c_seen
            ? FlowStats::CLOSED
            : FlowStats::CLOSING;
        return;
    }

    if ((flags & TCP_SYN) != 0) {
        if (first_packet) {
            startTcpHandshake(stats, source_is_c2s, (flags & TCP_ACK) != 0);
        } else if ((flags & TCP_ACK) != 0 &&
                   stats.state == FlowStats::SYN_SENT &&
                   stats.tcp_initiator_known &&
                   source_is_c2s != stats.tcp_initiator_is_c2s) {
            stats.state = FlowStats::SYN_ACK_RECEIVED;
        }
        return;
    }

    if ((flags & TCP_ACK) != 0) {
        if (stats.state == FlowStats::SYN_ACK_RECEIVED &&
            stats.tcp_initiator_known &&
            source_is_c2s == stats.tcp_initiator_is_c2s) {
            stats.state = FlowStats::ESTABLISHED;
        } else if (first_packet) {
            stats.state = FlowStats::MIDSTREAM;
        }
        return;
    }

    if (first_packet) {
        stats.state = FlowStats::MIDSTREAM;
    }
}

} // namespace

bool FlowKey::operator==(const FlowKey& other) const {
    return iface == other.iface &&
           protocol == other.protocol &&
           src_ip == other.src_ip &&
           src_port == other.src_port &&
           dst_ip == other.dst_ip &&
           dst_port == other.dst_port;
}

size_t std::hash<FlowKey>::operator()(const FlowKey& k) const {
    size_t h1 = std::hash<std::string>()(k.iface); 
    size_t h2 = std::hash<uint8_t>()(k.protocol);
    size_t h3 = std::hash<std::string>()(k.src_ip);
    size_t h4 = std::hash<uint16_t>()(k.src_port);
    size_t h5 = std::hash<std::string>()(k.dst_ip);
    size_t h6 = std::hash<uint16_t>()(k.dst_port);
    return h1 ^ (h2 << 1) ^ (h3 << 2) ^ (h4 << 3) ^ (h5 << 4) ^ (h6 << 5);
}

const char* flowStateName(FlowStats::State state) noexcept {
    switch (state) {
        case FlowStats::NEW: return "new";
        case FlowStats::ESTABLISHED: return "established";
        case FlowStats::CLOSING: return "closing";
        case FlowStats::CLOSED: return "closed";
        case FlowStats::SYN_SENT: return "syn_sent";
        case FlowStats::SYN_ACK_RECEIVED: return "syn_ack_received";
        case FlowStats::RESET: return "reset";
        case FlowStats::MIDSTREAM: return "midstream";
    }
    return "unknown";
}

struct ConnectionTracker::Impl {
    std::unordered_map<FlowKey, FlowStats> flows;
    uint64_t timed_out_tcp_handshakes = 0;
    mutable std::shared_mutex mutex;
};

ConnectionTracker::ConnectionTracker() : impl_(std::make_unique<Impl>()) {}

ConnectionTracker::~ConnectionTracker() = default;

FlowUpdate ConnectionTracker::ingest(const ParsedPacket& packet) {
    const bool source_is_c2s = !endpointLess(
        packet.network.dst_ip,
        packet.transport.dst_port,
        packet.network.src_ip,
        packet.transport.src_port);

    FlowKey key;
    key.iface = packet.meta.iface;
    key.protocol = packet.network.protocol;
    if (source_is_c2s) {
        key.src_ip = packet.network.src_ip;
        key.src_port = packet.transport.src_port;
        key.dst_ip = packet.network.dst_ip;
        key.dst_port = packet.transport.dst_port;
    } else {
        key.src_ip = packet.network.dst_ip;
        key.src_port = packet.transport.dst_port;
        key.dst_ip = packet.network.src_ip;
        key.dst_port = packet.transport.src_port;
    }

    std::unique_lock<std::shared_mutex> lock(impl_->mutex);
    auto& stats = impl_->flows[key];
    const auto now = packet.meta.timestamp;
    const bool first_packet = stats.pkts_c2s == 0 && stats.pkts_s2c == 0;

    if (first_packet) {
        stats.first_seen = now;
        stats.last_seen = now;
    } else {
        stats.last_seen = std::max(stats.last_seen, now);
    }

    if (source_is_c2s) {
        stats.bytes_c2s += packet.meta.cap_len;
        stats.pkts_c2s++;
    } else {
        stats.bytes_s2c += packet.meta.cap_len;
        stats.pkts_s2c++;        
    }

    // Update state based on TCP flags if available
    if (packet.transport.protocol == 6) { // TCP
        updateTcpState(stats, first_packet, source_is_c2s, packet.transport.tcp_flags);
    } else {
        // UDP/ICMP: assume established after first packet
        if (stats.state == FlowStats::NEW) {
            stats.state = FlowStats::ESTABLISHED;
        }
    }

    return FlowUpdate{key, stats, source_is_c2s};
}

std::unordered_map<FlowKey, FlowStats> ConnectionTracker::getActiveConnections() const {
    std::shared_lock<std::shared_mutex> lock(impl_->mutex);
    return impl_->flows;
}

uint64_t ConnectionTracker::getTimedOutTcpHandshakes() const {
    std::shared_lock<std::shared_mutex> lock(impl_->mutex);
    return impl_->timed_out_tcp_handshakes;
}

void ConnectionTracker::cleanupIdle(std::chrono::seconds timeout) {
    cleanupIdle(std::chrono::system_clock::now(), timeout);
}

void ConnectionTracker::cleanupIdle(
    std::chrono::system_clock::time_point now,
    std::chrono::seconds timeout) {
    if (timeout < std::chrono::seconds::zero()) {
        throw std::invalid_argument("idle timeout must not be negative");
    }
    std::unique_lock<std::shared_mutex> lock(impl_->mutex);

    for (auto it = impl_->flows.begin(); it != impl_->flows.end();) {
        if (now - it->second.last_seen > timeout) {
            const auto state = it->second.state;
            if (it->first.protocol == 6 &&
                (state == FlowStats::SYN_SENT || state == FlowStats::SYN_ACK_RECEIVED) &&
                impl_->timed_out_tcp_handshakes < std::numeric_limits<uint64_t>::max()) {
                ++impl_->timed_out_tcp_handshakes;
            }
            it = impl_->flows.erase(it);
        } else {
            ++it;
        }
    }
}