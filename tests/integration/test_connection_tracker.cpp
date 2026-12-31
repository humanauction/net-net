#include <gtest/gtest.h>
#include "core/Parser.h"
#include "core/ConnectionTracker.h"
#include <netinet/in.h>
#include <arpa/inet.h>
#include <cstring>
#include <stdexcept>


// Helper: build a synthetic TCP packet and parse it
static ParsedPacket make_tcp_packet(const std::string& iface, const std::string& src_ip, uint16_t src_port,
                                   const std::string& dst_ip, uint16_t dst_port, uint8_t flags, uint64_t ts_offset = 0) {
    constexpr int64_t base_timestamp = 1700000000;
    uint8_t pkt[54] = {0};
    pkt[12] = 0x08; pkt[13] = 0x00; // Ethertype IPv4
    pkt[14] = 0x45; // IPv4 header, IHL=5
    pkt[16] = 0x00; pkt[17] = 0x28; // Total IPv4 length
    pkt[23] = 6;    // Protocol TCP
    // src_ip
    in_addr src_addr; inet_pton(AF_INET, src_ip.c_str(), &src_addr);
    memcpy(pkt + 26, &src_addr, 4);
    // dst_ip
    in_addr dst_addr; inet_pton(AF_INET, dst_ip.c_str(), &dst_addr);
    memcpy(pkt + 30, &dst_addr, 4);
    // TCP header
    pkt[34] = src_port >> 8; pkt[35] = src_port & 0xFF;
    pkt[36] = dst_port >> 8; pkt[37] = dst_port & 0xFF;
    pkt[46] = 0x50; // Data offset
    pkt[47] = flags; // TCP flags

    PacketMeta meta;
    meta.iface = iface;
    meta.cap_len = 54;
    meta.orig_len = 54;
    meta.timestamp = std::chrono::system_clock::time_point{
        std::chrono::seconds(base_timestamp + static_cast<int64_t>(ts_offset))};

    ParsedPacket out;
    EXPECT_TRUE(parsePacket(pkt, 54, meta, out));
    return out;
}

TEST(ConnectionTrackerIntegration, FlowAssemblyAndCounters) {
    ConnectionTracker tracker;

    // Simulate packets on two interfaces
    auto pkt1 = make_tcp_packet("eth0", "10.0.0.1", 12345, "10.0.0.2", 80, 0x02); // SYN
    auto pkt2 = make_tcp_packet("eth0", "10.0.0.1", 12345, "10.0.0.2", 80, 0x10, 1); // ACK
    auto pkt3 = make_tcp_packet("eth1", "192.168.1.10", 5555, "192.168.1.20", 443, 0x02); // SYN

    tracker.ingest(pkt1);
    tracker.ingest(pkt2);
    tracker.ingest(pkt3);

    auto flows = tracker.getActiveConnections();
    ASSERT_EQ(flows.size(), 2);

    // Check per-flow counters
    for (const auto& kv : flows) {
        const auto& key = kv.first;
        const auto& stats = kv.second;
        if (key.iface == "eth0") {
            EXPECT_EQ(stats.pkts_c2s + stats.pkts_s2c, 2);
            EXPECT_EQ(stats.bytes_c2s + stats.bytes_s2c, 108); // 2 packets * 54 bytes
        } else if (key.iface == "eth1") {
            EXPECT_EQ(stats.pkts_c2s + stats.pkts_s2c, 1);
            EXPECT_EQ(stats.bytes_c2s + stats.bytes_s2c, 54);
        }
    }
}

TEST(ConnectionTrackerIntegration, ReversePacketsShareCanonicalFlowAndExpireDeterministically) {
    ConnectionTracker tracker;
    const auto forward = make_tcp_packet(
        "eth0", "10.0.0.1", 12345, "10.0.0.2", 80, 0x02, 0);
    const auto reverse = make_tcp_packet(
        "eth0", "10.0.0.2", 80, "10.0.0.1", 12345, 0x12, 1);

    const FlowUpdate first = tracker.ingest(forward);
    const FlowUpdate second = tracker.ingest(reverse);

    EXPECT_EQ(first.key, second.key);
    EXPECT_TRUE(first.source_is_c2s);
    EXPECT_FALSE(second.source_is_c2s);
    EXPECT_EQ(second.stats.state, FlowStats::SYN_ACK_RECEIVED);

    const auto active_flows = tracker.getActiveConnections();
    ASSERT_EQ(active_flows.size(), 1u);
    const auto& stats = active_flows.at(first.key);
    EXPECT_EQ(stats.pkts_c2s, 1u);
    EXPECT_EQ(stats.pkts_s2c, 1u);
    EXPECT_EQ(stats.bytes_c2s, 54u);
    EXPECT_EQ(stats.bytes_s2c, 54u);

    tracker.cleanupIdle(
        reverse.meta.timestamp + std::chrono::seconds(301),
        std::chrono::seconds(300));
    EXPECT_TRUE(tracker.getActiveConnections().empty());
}

TEST(ConnectionTrackerIntegration, TcpThreeWayHandshakeTracksInitiatorDirection) {
    ConnectionTracker tracker;
    const auto syn = make_tcp_packet("eth0", "10.0.0.2", 80, "10.0.0.1", 12345, 0x02);
    const auto syn_ack = make_tcp_packet("eth0", "10.0.0.1", 12345, "10.0.0.2", 80, 0x12, 1);
    const auto ack = make_tcp_packet("eth0", "10.0.0.2", 80, "10.0.0.1", 12345, 0x10, 2);

    const auto syn_update = tracker.ingest(syn);
    EXPECT_EQ(syn_update.stats.state, FlowStats::SYN_SENT);
    EXPECT_FALSE(syn_update.source_is_c2s);
    EXPECT_TRUE(syn_update.stats.tcp_initiator_known);
    EXPECT_FALSE(syn_update.stats.tcp_initiator_is_c2s);

    const auto syn_ack_update = tracker.ingest(syn_ack);
    EXPECT_EQ(syn_update.key, syn_ack_update.key);
    EXPECT_TRUE(syn_ack_update.source_is_c2s);
    EXPECT_EQ(syn_ack_update.stats.state, FlowStats::SYN_ACK_RECEIVED);

    const auto ack_update = tracker.ingest(ack);
    EXPECT_EQ(syn_update.key, ack_update.key);
    EXPECT_EQ(ack_update.stats.state, FlowStats::ESTABLISHED);
    EXPECT_EQ(std::string(flowStateName(ack_update.stats.state)), "established");
}

TEST(ConnectionTrackerIntegration, CountsOnlyExpiredIncompleteTcpHandshakes) {
    ConnectionTracker tracker;

    const auto completed_syn = make_tcp_packet(
        "eth0", "10.0.0.1", 10001, "10.0.0.2", 80, 0x02, 0);
    const auto completed_syn_ack = make_tcp_packet(
        "eth0", "10.0.0.2", 80, "10.0.0.1", 10001, 0x12, 1);
    const auto completed_ack = make_tcp_packet(
        "eth0", "10.0.0.1", 10001, "10.0.0.2", 80, 0x10, 2);
    const auto incomplete_syn = make_tcp_packet(
        "eth0", "10.0.0.1", 10002, "10.0.0.2", 80, 0x02, 5);
    const auto expired_syn = make_tcp_packet(
        "eth0", "10.0.0.1", 10003, "10.0.0.2", 80, 0x02, 0);
    const auto expired_syn_ack = make_tcp_packet(
        "eth0", "10.0.0.2", 80, "10.0.0.1", 10004, 0x12, 0);

    const auto completed = tracker.ingest(completed_syn);
    tracker.ingest(completed_syn_ack);
    EXPECT_EQ(tracker.ingest(completed_ack).stats.state, FlowStats::ESTABLISHED);
    const auto incomplete = tracker.ingest(incomplete_syn);
    EXPECT_EQ(incomplete.stats.state, FlowStats::SYN_SENT);
    EXPECT_EQ(tracker.ingest(expired_syn).stats.state, FlowStats::SYN_SENT);
    EXPECT_EQ(tracker.ingest(expired_syn_ack).stats.state, FlowStats::SYN_ACK_RECEIVED);

    const auto cleanup_time =
        completed_syn.meta.timestamp + std::chrono::seconds(10);
    tracker.cleanupIdle(cleanup_time, std::chrono::seconds(5));

    EXPECT_EQ(tracker.getTimedOutTcpHandshakes(), 2u);
    const auto remaining = tracker.getActiveConnections();
    ASSERT_EQ(remaining.size(), 1u);
    EXPECT_EQ(remaining.at(incomplete.key).state, FlowStats::SYN_SENT);

    tracker.cleanupIdle(cleanup_time, std::chrono::seconds(5));
    EXPECT_EQ(tracker.getTimedOutTcpHandshakes(), 2u);

    tracker.cleanupIdle(cleanup_time + std::chrono::seconds(1), std::chrono::seconds(5));
    EXPECT_EQ(tracker.getTimedOutTcpHandshakes(), 3u);
    EXPECT_TRUE(tracker.getActiveConnections().empty());
}

TEST(ConnectionTrackerIntegration, FirstSeenSynAckInfersInitiatorForMidCapture) {
    ConnectionTracker tracker;
    const auto syn_ack = make_tcp_packet(
        "eth0", "10.0.0.1", 12345, "10.0.0.2", 80, 0x12);
    const auto final_ack = make_tcp_packet(
        "eth0", "10.0.0.2", 80, "10.0.0.1", 12345, 0x10, 1);

    const auto syn_ack_update = tracker.ingest(syn_ack);
    EXPECT_EQ(syn_ack_update.stats.state, FlowStats::SYN_ACK_RECEIVED);
    EXPECT_TRUE(syn_ack_update.stats.tcp_initiator_known);
    EXPECT_FALSE(syn_ack_update.stats.tcp_initiator_is_c2s);

    const auto ack_update = tracker.ingest(final_ack);
    EXPECT_EQ(syn_ack_update.key, ack_update.key);
    EXPECT_EQ(ack_update.stats.state, FlowStats::ESTABLISHED);
}

TEST(ConnectionTrackerIntegration, TcpFinAckClosesBothDirectionsAndResetIsTerminal) {
    ConnectionTracker tracker;
    const auto syn = make_tcp_packet("eth0", "10.0.0.1", 12345, "10.0.0.2", 80, 0x02);
    const auto syn_ack = make_tcp_packet("eth0", "10.0.0.2", 80, "10.0.0.1", 12345, 0x12, 1);
    const auto ack = make_tcp_packet("eth0", "10.0.0.1", 12345, "10.0.0.2", 80, 0x10, 2);
    tracker.ingest(syn);
    tracker.ingest(syn_ack);
    tracker.ingest(ack);

    const auto fin_c2s = tracker.ingest(
        make_tcp_packet("eth0", "10.0.0.1", 12345, "10.0.0.2", 80, 0x11, 3));
    EXPECT_EQ(fin_c2s.stats.state, FlowStats::CLOSING);
    EXPECT_TRUE(fin_c2s.stats.tcp_fin_c2s_seen);
    EXPECT_FALSE(fin_c2s.stats.tcp_fin_s2c_seen);

    const auto fin_s2c = tracker.ingest(
        make_tcp_packet("eth0", "10.0.0.2", 80, "10.0.0.1", 12345, 0x11, 4));
    EXPECT_EQ(fin_s2c.stats.state, FlowStats::CLOSED);
    EXPECT_TRUE(fin_s2c.stats.tcp_fin_c2s_seen);
    EXPECT_TRUE(fin_s2c.stats.tcp_fin_s2c_seen);

    const auto reset = tracker.ingest(
        make_tcp_packet("eth0", "10.0.0.2", 80, "10.0.0.1", 12345, 0x14, 5));
    EXPECT_EQ(reset.stats.state, FlowStats::RESET);

    const auto after_reset = tracker.ingest(
        make_tcp_packet("eth0", "10.0.0.1", 12345, "10.0.0.2", 80, 0x10, 6));
    EXPECT_EQ(after_reset.stats.state, FlowStats::RESET);
}

TEST(ConnectionTrackerIntegration, BareAckIsReportedAsMidstream) {
    ConnectionTracker tracker;
    const auto ack = make_tcp_packet("eth0", "10.0.0.1", 12345, "10.0.0.2", 80, 0x10);
    tracker.ingest(ack);
    const auto update = tracker.ingest(
        make_tcp_packet("eth0", "10.0.0.1", 12345, "10.0.0.2", 80, 0x10, 1));

    EXPECT_EQ(update.stats.state, FlowStats::MIDSTREAM);
    EXPECT_FALSE(update.stats.tcp_initiator_known);
}

TEST(ConnectionTrackerIntegration, RejectsNegativeIdleTimeout) {
    ConnectionTracker tracker;
    EXPECT_THROW(
        tracker.cleanupIdle(std::chrono::system_clock::now(), std::chrono::seconds(-1)),
        std::invalid_argument);
}
