#include "core/StatsAggregator.h"

#include <algorithm>
#include <stdexcept>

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

std::vector<AggregatedStats> StatsAggregator::history() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<AggregatedStats> ordered;
    const size_t num_windows = impl_->count;
    for (size_t i = 0; i < num_windows; ++i) {
        const size_t idx = (impl_->head + impl_->history_depth - num_windows + i) % impl_->history_depth;
        ordered.push_back(impl_->stats_history[idx]);
    }
    return ordered;
}

AggregatedStats StatsAggregator::currentStats() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return impl_->current;
}

void StatsAggregator::ingest(const ParsedPacket& packet, const FlowUpdate& flow_update) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto& stats = impl_->current.flows[flow_update.key];
    const auto now = packet.meta.timestamp;

    if (stats.pkts_c2s == 0 && stats.pkts_s2c == 0) {
        stats.first_seen = now;
    }
    stats.last_seen = std::max(stats.last_seen, now);
    stats.state = flow_update.stats.state;

    if (flow_update.source_is_c2s) {
        stats.bytes_c2s += packet.meta.cap_len;
        stats.pkts_c2s++;
    } else {
        stats.bytes_s2c += packet.meta.cap_len;
        stats.pkts_s2c++;
    }

    const uint8_t proto = flow_update.key.protocol;
    impl_->current.protocol_bytes[proto] += packet.meta.cap_len;
    impl_->current.protocol_packets[proto] += 1;
    impl_->current.total_bytes += packet.meta.cap_len;
    impl_->current.total_packets += 1;
    impl_->last_packet_ts = now;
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
