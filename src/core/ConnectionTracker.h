#pragma once
#include <string>
#include <cstdint>
#include <chrono>
#include <unordered_map>
#include <memory>

// FlowKey: iface, protocol, src_ip, src_port, dst_ip, dst_port
struct FlowKey {
    std::string iface;
    uint8_t protocol;  // 6=TCP, 17=UDP, 1=ICMP
    std::string src_ip;
    uint16_t src_port;
    std::string dst_ip;
    uint16_t dst_port;

    bool operator==(const FlowKey& other) const;
};

namespace std {
    template<>
    struct hash<FlowKey> {
        size_t operator()(const FlowKey& k) const;
    };
}

// FlowStats: first/last seen, directional counters, TCP lifecycle state.
struct FlowStats {
    std::chrono::system_clock::time_point first_seen;
    std::chrono::system_clock::time_point last_seen;
    
    uint64_t bytes_c2s = 0;
    uint64_t pkts_c2s = 0;
    uint64_t bytes_s2c = 0;
    uint64_t pkts_s2c = 0;
    
    enum State {
        NEW,
        ESTABLISHED,
        CLOSING,
        CLOSED,
        SYN_SENT,
        SYN_ACK_RECEIVED,
        RESET,
        MIDSTREAM
    } state = NEW;
    bool tcp_initiator_known = false;
    bool tcp_initiator_is_c2s = false;
    bool tcp_fin_c2s_seen = false;
    bool tcp_fin_s2c_seen = false;
};

const char* flowStateName(FlowStats::State state) noexcept;

struct FlowUpdate {
    FlowKey key;
    FlowStats stats;
    bool source_is_c2s = true;
};

// Forward declare ParsedPacket (defined in Parser.h)
struct ParsedPacket;

class ConnectionTracker {
public:
    ConnectionTracker();
    ~ConnectionTracker();

    // Stage 2: ingest ParsedPacket from Parser
    FlowUpdate ingest(const ParsedPacket& packet);
    
    // Stage 2: getActiveConnections
    std::unordered_map<FlowKey, FlowStats> getActiveConnections() const;

    // Number of incomplete TCP handshakes removed by idle cleanup.
    uint64_t getTimedOutTcpHandshakes() const;
    
    // Cleanup idle flows
    void cleanupIdle(std::chrono::seconds timeout = std::chrono::seconds(300));
    void cleanupIdle(
        std::chrono::system_clock::time_point now,
        std::chrono::seconds timeout);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};