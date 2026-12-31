#pragma once

#include "core/Parser.h"

#include <chrono>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

struct DnsAnswer {
    std::string name;
    uint16_t type = 0;
    uint32_t ttl = 0;
    std::string address;
};

struct DnsTransaction {
    std::chrono::system_clock::time_point query_time;
    std::chrono::system_clock::time_point response_time;
    std::chrono::milliseconds response_latency{0};
    std::string client_ip;
    std::string resolver_ip;
    uint16_t client_port = 0;
    uint16_t resolver_port = 0;
    std::string query_name;
    uint16_t query_type = 0;
    uint16_t query_class = 0;
    uint8_t response_code = 0;
    bool truncated = false;
    bool answers_truncated = false;
    std::vector<DnsAnswer> answers;
};

struct DnsTrackerStats {
    size_t pending_queries = 0;
    uint64_t queries_expired = 0;
    uint64_t queries_dropped = 0;
    uint64_t events_evicted = 0;
    uint64_t nxdomain_responses = 0;
};

class DnsTracker {
public:
    static constexpr size_t kMaxPendingQueries = 4096;
    static constexpr size_t kMaxRecentTransactions = 256;
    static constexpr size_t kMaxAnswersPerTransaction = 32;
    static constexpr std::chrono::seconds kPendingTimeout{10};

    std::optional<DnsTransaction> ingest(const ParsedPacket& packet);
    std::vector<DnsTransaction> recentTransactions(size_t limit) const;
    DnsTrackerStats stats() const;

private:
    struct PendingKey {
        std::string iface;
        std::string client_ip;
        std::string resolver_ip;
        std::string query_name;
        uint16_t client_port = 0;
        uint16_t resolver_port = 0;
        uint16_t transaction_id = 0;
        uint16_t query_type = 0;
        uint16_t query_class = 0;

        bool operator==(const PendingKey&) const = default;
    };

    struct PendingKeyHash {
        size_t operator()(const PendingKey& key) const noexcept;
    };

    using ExpiryIndex = std::multimap<
        std::chrono::system_clock::time_point,
        PendingKey>;

    struct PendingQuery {
        std::chrono::system_clock::time_point query_time;
        ExpiryIndex::iterator expiry;
    };

    mutable std::mutex mutex_;
    std::unordered_map<PendingKey, PendingQuery, PendingKeyHash> pending_;
    ExpiryIndex expiry_index_;
    std::deque<DnsTransaction> recent_;
    uint64_t queries_expired_ = 0;
    uint64_t queries_dropped_ = 0;
    uint64_t events_evicted_ = 0;
    uint64_t nxdomain_responses_ = 0;
};

const char* dnsQueryTypeName(uint16_t type) noexcept;
std::string dnsResponseCodeName(uint8_t response_code);
