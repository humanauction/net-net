#include <gtest/gtest.h>

#include "core/DnsTracker.h"

#include <arpa/inet.h>

#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

namespace {

using Clock = std::chrono::system_clock;

void appendBe16(std::vector<uint8_t>& data, uint16_t value) {
    data.push_back(static_cast<uint8_t>(value >> 8));
    data.push_back(static_cast<uint8_t>(value & 0xff));
}

void appendBe32(std::vector<uint8_t>& data, uint32_t value) {
    data.push_back(static_cast<uint8_t>(value >> 24));
    data.push_back(static_cast<uint8_t>((value >> 16) & 0xff));
    data.push_back(static_cast<uint8_t>((value >> 8) & 0xff));
    data.push_back(static_cast<uint8_t>(value & 0xff));
}

void appendName(std::vector<uint8_t>& data, const std::string& name) {
    size_t start = 0;
    while (start < name.size()) {
        const size_t end = name.find('.', start);
        const size_t length = (end == std::string::npos ? name.size() : end) - start;
        data.push_back(static_cast<uint8_t>(length));
        data.insert(data.end(), name.begin() + static_cast<std::ptrdiff_t>(start),
                    name.begin() + static_cast<std::ptrdiff_t>(start + length));
        if (end == std::string::npos) break;
        start = end + 1;
    }
    data.push_back(0);
}

std::vector<uint8_t> makeDnsMessage(
    uint16_t transaction_id,
    const std::string& name,
    uint16_t query_type,
    bool response,
    uint8_t response_code = 0,
    const std::vector<std::string>& ipv4_answers = {},
    const std::vector<std::string>& ipv6_answers = {}) {
    std::vector<uint8_t> data;
    appendBe16(data, transaction_id);
    appendBe16(data, response
        ? static_cast<uint16_t>(0x8180 | (response_code & 0x0f))
        : 0x0100);
    appendBe16(data, 1);
    appendBe16(data, static_cast<uint16_t>(ipv4_answers.size() + ipv6_answers.size()));
    appendBe16(data, 0);
    appendBe16(data, 0);
    appendName(data, name);
    appendBe16(data, query_type);
    appendBe16(data, 1);

    for (const auto& address : ipv4_answers) {
        data.push_back(0xc0);
        data.push_back(0x0c);
        appendBe16(data, 1);
        appendBe16(data, 1);
        appendBe32(data, 60);
        appendBe16(data, 4);
        in_addr ipv4{};
        EXPECT_EQ(::inet_pton(AF_INET, address.c_str(), &ipv4), 1);
        const auto* bytes = reinterpret_cast<const uint8_t*>(&ipv4);
        data.insert(data.end(), bytes, bytes + sizeof(ipv4));
    }
    for (const auto& address : ipv6_answers) {
        data.push_back(0xc0);
        data.push_back(0x0c);
        appendBe16(data, 28);
        appendBe16(data, 1);
        appendBe32(data, 120);
        appendBe16(data, 16);
        in6_addr ipv6{};
        EXPECT_EQ(::inet_pton(AF_INET6, address.c_str(), &ipv6), 1);
        const auto* bytes = reinterpret_cast<const uint8_t*>(&ipv6);
        data.insert(data.end(), bytes, bytes + sizeof(ipv6));
    }
    return data;
}

ParsedPacket makePacket(
    const std::vector<uint8_t>& message,
    bool response,
    Clock::time_point timestamp,
    uint16_t client_port = 53000) {
    ParsedPacket packet;
    packet.meta.iface = "test0";
    packet.meta.timestamp = timestamp;
    packet.meta.cap_len = static_cast<uint32_t>(message.size());
    packet.meta.orig_len = packet.meta.cap_len;
    packet.network.protocol = 17;
    packet.network.src_ip = response ? "192.0.2.53" : "192.0.2.10";
    packet.network.dst_ip = response ? "192.0.2.10" : "192.0.2.53";
    packet.transport.protocol = 17;
    packet.transport.src_port = response ? 53 : client_port;
    packet.transport.dst_port = response ? client_port : 53;
    packet.payload = message.data();
    packet.payload_len = message.size();
    return packet;
}

Clock::time_point testTime(int64_t seconds, int64_t milliseconds = 0) {
    return Clock::time_point{
        std::chrono::seconds(seconds) + std::chrono::milliseconds(milliseconds)};
}

void ingestQuery(
    DnsTracker& tracker,
    uint16_t transaction_id,
    const std::string& name,
    uint16_t query_type,
    Clock::time_point timestamp,
    uint16_t client_port = 53000) {
    const auto message = makeDnsMessage(transaction_id, name, query_type, false);
    tracker.ingest(makePacket(
        message, false, timestamp, client_port));
}

} // namespace

TEST(DnsTrackerTest, CorrelatesQueryAndResponseWithAnswersAndLatency) {
    DnsTracker tracker;
    const auto query_time = testTime(1700000000);
    const auto response_time = testTime(1700000000, 37);
    const auto query = makeDnsMessage(0x1234, "WWW.Example.COM", 1, false);
    const auto response = makeDnsMessage(
        0x1234, "www.example.com", 1, true, 0,
        {"192.0.2.25"}, {"2001:db8::25"});

    EXPECT_FALSE(tracker.ingest(makePacket(
        query, false, query_time)));
    const auto result = tracker.ingest(makePacket(
        response, true, response_time));

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->query_name, "www.example.com");
    EXPECT_EQ(result->query_type, 1);
    EXPECT_EQ(result->query_class, 1);
    EXPECT_EQ(result->response_code, 0);
    EXPECT_EQ(result->response_latency, std::chrono::milliseconds(37));
    ASSERT_EQ(result->answers.size(), 2u);
    EXPECT_EQ(result->answers[0].address, "192.0.2.25");
    EXPECT_EQ(result->answers[0].ttl, 60u);
    EXPECT_EQ(result->answers[1].address, "2001:db8::25");
    EXPECT_EQ(result->answers[1].ttl, 120u);
    EXPECT_STREQ(dnsQueryTypeName(28), "AAAA");
    EXPECT_EQ(dnsResponseCodeName(0), "NOERROR");
}

TEST(DnsTrackerTest, CountsMatchedNxdomainResponses) {
    DnsTracker tracker;
    const auto query_time = testTime(1700000000);
    const auto query = makeDnsMessage(7, "missing.example", 1, false);
    const auto response = makeDnsMessage(7, "missing.example", 1, true, 3);

    tracker.ingest(makePacket(query, false, query_time));
    const auto result = tracker.ingest(makePacket(
        response, true, query_time + std::chrono::milliseconds(9)));

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->response_code, 3);
    EXPECT_EQ(dnsResponseCodeName(result->response_code), "NXDOMAIN");
    EXPECT_EQ(tracker.stats().nxdomain_responses, 1u);
}

TEST(DnsTrackerTest, RequiresMatchingTransactionAndEndpointTuple) {
    DnsTracker tracker;
    const auto timestamp = testTime(1700000000);
    const auto query = makeDnsMessage(21, "example.net", 28, false);
    const auto wrong_id = makeDnsMessage(22, "example.net", 28, true);
    const auto wrong_question = makeDnsMessage(21, "other.example", 28, true);
    const auto response = makeDnsMessage(21, "example.net", 28, true);

    tracker.ingest(makePacket(query, false, timestamp));
    EXPECT_FALSE(tracker.ingest(makePacket(
        wrong_id, true, timestamp + std::chrono::milliseconds(1))));
    EXPECT_FALSE(tracker.ingest(makePacket(
        wrong_question, true, timestamp + std::chrono::milliseconds(2))));

    auto other_client = makePacket(
        response, true, timestamp + std::chrono::milliseconds(3), 53001);
    EXPECT_FALSE(tracker.ingest(other_client));

    const auto matched = tracker.ingest(makePacket(
        response, true, timestamp + std::chrono::milliseconds(4)));
    EXPECT_TRUE(matched.has_value());
    EXPECT_EQ(tracker.stats().pending_queries, 0u);
}

TEST(DnsTrackerTest, MatchesResponseAtExactPendingExpiryDeadline) {
    DnsTracker tracker;
    const auto start = testTime(1700000000);
    const auto query = makeDnsMessage(31, "deadline.example", 1, false);
    const auto response = makeDnsMessage(31, "deadline.example", 1, true);

    tracker.ingest(makePacket(query, false, start));
    const auto matched = tracker.ingest(makePacket(
        response, true, start + DnsTracker::kPendingTimeout));

    ASSERT_TRUE(matched.has_value());
    EXPECT_EQ(tracker.stats().queries_expired, 0u);
    EXPECT_EQ(tracker.stats().pending_queries, 0u);
}

TEST(DnsTrackerTest, ExpiresPendingQueriesFromPacketTimestamps) {
    DnsTracker tracker;
    const auto start = testTime(1700000000);
    ingestQuery(tracker, 1, "old.example", 1, start);
    ingestQuery(tracker, 2, "new.example", 1, start + DnsTracker::kPendingTimeout +
                 std::chrono::milliseconds(1), 53001);

    const auto stats = tracker.stats();
    EXPECT_EQ(stats.queries_expired, 1u);
    EXPECT_EQ(stats.pending_queries, 1u);
}

TEST(DnsTrackerTest, RejectsMalformedCompressionAndTruncatedDatagrams) {
    DnsTracker tracker;
    std::vector<uint8_t> compression_loop(12, 0);
    compression_loop[5] = 1;
    compression_loop[12 - 1] = 0;
    compression_loop.push_back(0xc0);
    compression_loop.push_back(0x0c);
    appendBe16(compression_loop, 1);
    appendBe16(compression_loop, 1);

    const auto timestamp = testTime(1700000000);
    EXPECT_FALSE(tracker.ingest(makePacket(
        compression_loop, false, timestamp)));

    auto trailing_data = makeDnsMessage(3, "trailing.example", 1, false);
    trailing_data.push_back(0);
    EXPECT_FALSE(tracker.ingest(makePacket(
        trailing_data, false, timestamp)));

    const auto valid = makeDnsMessage(2, "short.example", 1, false);
    auto truncated = makePacket(valid, false, timestamp);
    truncated.meta.orig_len = truncated.meta.cap_len + 10;
    EXPECT_FALSE(tracker.ingest(truncated));
    EXPECT_EQ(tracker.stats().pending_queries, 0u);
}

TEST(DnsTrackerTest, IgnoresFragmentedPacketsAndCapsAnswerLists) {
    DnsTracker tracker;
    const auto timestamp = testTime(1700000000);
    const auto query = makeDnsMessage(9, "many.example", 1, false);
    auto fragmented_query = makePacket(query, false, timestamp);
    fragmented_query.network.fragmented = true;
    EXPECT_FALSE(tracker.ingest(fragmented_query));
    EXPECT_EQ(tracker.stats().pending_queries, 0u);

    auto unfragmented_query = makePacket(query, false, timestamp);
    tracker.ingest(unfragmented_query);
    std::vector<std::string> addresses(
        DnsTracker::kMaxAnswersPerTransaction + 1, "192.0.2.1");
    const auto response = makeDnsMessage(
        9, "many.example", 1, true, 0, addresses);
    const auto result = tracker.ingest(makePacket(
        response, true, timestamp + std::chrono::milliseconds(1)));

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->answers.size(), DnsTracker::kMaxAnswersPerTransaction);
    EXPECT_TRUE(result->answers_truncated);
}

TEST(DnsTrackerTest, BoundsPendingQueriesAndReportsDroppedQueries) {
    DnsTracker tracker;
    const auto start = testTime(1700000000);
    for (size_t i = 0; i <= DnsTracker::kMaxPendingQueries; ++i) {
        const auto id = static_cast<uint16_t>(i);
        const auto port = static_cast<uint16_t>(10000 + i);
        ingestQuery(
            tracker, id, "host" + std::to_string(i) + ".example", 1,
            start, port);
    }

    const auto stats = tracker.stats();
    EXPECT_EQ(stats.pending_queries, DnsTracker::kMaxPendingQueries);
    EXPECT_EQ(stats.queries_dropped, 1u);
}

TEST(DnsTrackerTest, BoundsRecentTransactionsAndEvictsOldest) {
    DnsTracker tracker;
    const auto start = testTime(1700000000);
    for (size_t i = 0; i <= DnsTracker::kMaxRecentTransactions; ++i) {
        const auto id = static_cast<uint16_t>(i);
        const auto port = static_cast<uint16_t>(10000 + i);
        const auto name = "host" + std::to_string(i) + ".example";
        const auto timestamp = start + std::chrono::milliseconds(i * 2);
        const auto query = makeDnsMessage(id, name, 1, false);
        const auto response = makeDnsMessage(id, name, 1, true, 3);
        tracker.ingest(makePacket(query, false, timestamp, port));
        EXPECT_TRUE(tracker.ingest(makePacket(
            response, true, timestamp + std::chrono::milliseconds(1), port)));
    }

    const auto stats = tracker.stats();
    EXPECT_EQ(stats.events_evicted, 1u);
    EXPECT_EQ(stats.nxdomain_responses, DnsTracker::kMaxRecentTransactions + 1);
    const auto recent = tracker.recentTransactions(1);
    ASSERT_EQ(recent.size(), 1u);
    EXPECT_EQ(recent.front().query_name,
              "host" + std::to_string(DnsTracker::kMaxRecentTransactions) + ".example");
}
