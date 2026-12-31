#include "core/DnsTracker.h"

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <limits>

namespace {

constexpr uint16_t kDnsPort = 53;
constexpr uint16_t kDnsClassInternet = 1;
constexpr uint16_t kDnsTypeA = 1;
constexpr uint16_t kDnsTypeAaaa = 28;
constexpr size_t kDnsHeaderSize = 12;
constexpr size_t kMaxDnsRecords = 256;
constexpr size_t kMaxCompressionPointers = 16;

uint16_t readBe16(const uint8_t* data) {
    return static_cast<uint16_t>(
        (static_cast<uint16_t>(data[0]) << 8) | data[1]);
}

uint32_t readBe32(const uint8_t* data) {
    return (static_cast<uint32_t>(data[0]) << 24) |
           (static_cast<uint32_t>(data[1]) << 16) |
           (static_cast<uint32_t>(data[2]) << 8) |
           static_cast<uint32_t>(data[3]);
}

void incrementSaturating(uint64_t& value) {
    if (value != std::numeric_limits<uint64_t>::max()) {
        ++value;
    }
}

size_t combineHash(size_t seed, size_t value) noexcept {
    return seed ^ (value + static_cast<size_t>(0x9e3779b9) + (seed << 6) + (seed >> 2));
}

struct DnsMessage {
    uint16_t transaction_id = 0;
    bool response = false;
    bool truncated = false;
    uint8_t response_code = 0;
    std::string query_name;
    uint16_t query_type = 0;
    uint16_t query_class = 0;
    std::vector<DnsAnswer> answers;
    bool answers_truncated = false;
};

bool appendLabel(
    const uint8_t* label,
    size_t label_size,
    size_t& expanded_size,
    std::string& output) {
    expanded_size += label_size + 1;
    if (expanded_size > 255) {
        return false;
    }

    if (!output.empty()) {
        output.push_back('.');
    }
    for (size_t i = 0; i < label_size; ++i) {
        const uint8_t byte = label[i];
        if (byte >= 'A' && byte <= 'Z') {
            output.push_back(static_cast<char>(byte + ('a' - 'A')));
        } else if (byte >= 0x21 && byte <= 0x7e && byte != '.' && byte != '\\') {
            output.push_back(static_cast<char>(byte));
        } else {
            output.push_back('\\');
            output.push_back(static_cast<char>('0' + byte / 100));
            output.push_back(static_cast<char>('0' + (byte / 10) % 10));
            output.push_back(static_cast<char>('0' + byte % 10));
        }
    }
    return true;
}

bool decodeName(
    const uint8_t* data,
    size_t length,
    size_t start,
    size_t& next_offset,
    std::string& name) {
    size_t cursor = start;
    size_t expanded_size = 1;
    size_t pointer_count = 0;
    bool jumped = false;
    name.clear();

    while (cursor < length) {
        const uint8_t label_size = data[cursor++];
        if ((label_size & 0xc0) == 0xc0) {
            if (cursor >= length) {
                return false;
            }
            const size_t target =
                (static_cast<size_t>(label_size & 0x3f) << 8) | data[cursor++];
            if (target >= length || target >= cursor - 2 ||
                ++pointer_count > kMaxCompressionPointers) {
                return false;
            }
            if (!jumped) {
                next_offset = cursor;
            }
            jumped = true;
            cursor = target;
            continue;
        }
        if ((label_size & 0xc0) != 0 || label_size > 63) {
            return false;
        }
        if (label_size == 0) {
            if (!jumped) {
                next_offset = cursor;
            }
            if (name.empty()) {
                name = ".";
            }
            return true;
        }
        if (cursor > length || length - cursor < label_size ||
            !appendLabel(data + cursor, label_size, expanded_size, name)) {
            return false;
        }
        cursor += label_size;
        if (!jumped) {
            next_offset = cursor;
        }
    }
    return false;
}

bool parseResourceRecord(
    const uint8_t* data,
    size_t length,
    size_t& offset,
    bool collect_answer,
    DnsMessage& message) {
    std::string owner_name;
    size_t name_end = offset;
    if (!decodeName(data, length, offset, name_end, owner_name) ||
        name_end > length || length - name_end < 10) {
        return false;
    }
    offset = name_end;

    const uint16_t type = readBe16(data + offset);
    const uint16_t record_class = readBe16(data + offset + 2);
    const uint32_t ttl = readBe32(data + offset + 4);
    const uint16_t data_length = readBe16(data + offset + 8);
    offset += 10;
    if (offset > length || length - offset < data_length) {
        return false;
    }

    if (record_class == kDnsClassInternet &&
        ((type == kDnsTypeA && data_length != 4) ||
         (type == kDnsTypeAaaa && data_length != 16))) {
        return false;
    }

    if (collect_answer && record_class == kDnsClassInternet &&
        (type == kDnsTypeA || type == kDnsTypeAaaa)) {
        const size_t required_length = type == kDnsTypeA ? 4 : 16;
        if (data_length == required_length) {
            if (message.answers.size() < DnsTracker::kMaxAnswersPerTransaction) {
                std::array<char, INET6_ADDRSTRLEN> address{};
                const int family = type == kDnsTypeA ? AF_INET : AF_INET6;
                if (::inet_ntop(family, data + offset, address.data(), address.size()) == nullptr) {
                    return false;
                }
                message.answers.push_back(
                    DnsAnswer{owner_name, type, ttl, address.data()});
            } else {
                message.answers_truncated = true;
            }
        }
    }

    offset += data_length;
    return true;
}

bool parseDnsMessage(const ParsedPacket& packet, DnsMessage& message) {
    if (packet.payload == nullptr || packet.payload_len < kDnsHeaderSize ||
        packet.payload_len > 65535) {
        return false;
    }
    const uint8_t* data = packet.payload;
    const size_t length = packet.payload_len;
    const uint16_t flags = readBe16(data + 2);
    const uint16_t question_count = readBe16(data + 4);
    const uint16_t answer_count = readBe16(data + 6);
    const uint16_t authority_count = readBe16(data + 8);
    const uint16_t additional_count = readBe16(data + 10);
    const size_t record_count =
        static_cast<size_t>(answer_count) + authority_count + additional_count;

    if (((flags >> 11) & 0x0f) != 0 || question_count != 1 ||
        record_count > kMaxDnsRecords) {
        return false;
    }

    message.transaction_id = readBe16(data);
    message.response = (flags & 0x8000) != 0;
    message.truncated = (flags & 0x0200) != 0;
    message.response_code = static_cast<uint8_t>(flags & 0x000f);

    size_t offset = kDnsHeaderSize;
    size_t question_end = offset;
    if (!decodeName(data, length, offset, question_end, message.query_name) ||
        question_end > length || length - question_end < 4) {
        return false;
    }
    offset = question_end;
    message.query_type = readBe16(data + offset);
    message.query_class = readBe16(data + offset + 2);
    offset += 4;

    for (size_t i = 0; i < record_count; ++i) {
        const bool is_answer = i < answer_count;
        if (!parseResourceRecord(data, length, offset, message.response && is_answer, message)) {
            return false;
        }
    }
    return offset == length;
}

} // namespace

size_t DnsTracker::PendingKeyHash::operator()(const PendingKey& key) const noexcept {
    size_t hash = std::hash<std::string>{}(key.iface);
    hash = combineHash(hash, std::hash<std::string>{}(key.client_ip));
    hash = combineHash(hash, std::hash<std::string>{}(key.resolver_ip));
    hash = combineHash(hash, std::hash<std::string>{}(key.query_name));
    hash = combineHash(hash, std::hash<uint16_t>{}(key.client_port));
    hash = combineHash(hash, std::hash<uint16_t>{}(key.resolver_port));
    hash = combineHash(hash, std::hash<uint16_t>{}(key.transaction_id));
    hash = combineHash(hash, std::hash<uint16_t>{}(key.query_type));
    return combineHash(hash, std::hash<uint16_t>{}(key.query_class));
}

std::optional<DnsTransaction> DnsTracker::ingest(const ParsedPacket& packet) {
    if (packet.transport.protocol != 17 || packet.network.fragmented ||
        packet.meta.cap_len < packet.meta.orig_len ||
        (packet.transport.src_port != kDnsPort && packet.transport.dst_port != kDnsPort)) {
        return std::nullopt;
    }

    DnsMessage message;
    if (!parseDnsMessage(packet, message)) {
        return std::nullopt;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    while (!expiry_index_.empty() && expiry_index_.begin()->first < packet.meta.timestamp) {
        const auto expiry = expiry_index_.begin();
        pending_.erase(expiry->second);
        expiry_index_.erase(expiry);
        incrementSaturating(queries_expired_);
    }

    if (!message.response) {
        if (packet.transport.dst_port != kDnsPort) {
            return std::nullopt;
        }

        PendingKey key{
            packet.meta.iface,
            packet.network.src_ip,
            packet.network.dst_ip,
            message.query_name,
            packet.transport.src_port,
            packet.transport.dst_port,
            message.transaction_id,
            message.query_type,
            message.query_class};
        if (pending_.find(key) != pending_.end()) {
            return std::nullopt;
        }
        if (pending_.size() >= kMaxPendingQueries) {
            incrementSaturating(queries_dropped_);
            return std::nullopt;
        }

        const auto expiry = expiry_index_.emplace(
            packet.meta.timestamp + kPendingTimeout, key);
        try {
            pending_.emplace(std::move(key), PendingQuery{packet.meta.timestamp, expiry});
        } catch (...) {
            expiry_index_.erase(expiry);
            throw;
        }
        return std::nullopt;
    }

    if (packet.transport.src_port != kDnsPort) {
        return std::nullopt;
    }

    PendingKey key{
        packet.meta.iface,
        packet.network.dst_ip,
        packet.network.src_ip,
        message.query_name,
        packet.transport.dst_port,
        packet.transport.src_port,
        message.transaction_id,
        message.query_type,
        message.query_class};
    const auto pending = pending_.find(key);
    if (pending == pending_.end() || packet.meta.timestamp < pending->second.query_time) {
        return std::nullopt;
    }

    DnsTransaction transaction;
    transaction.query_time = pending->second.query_time;
    transaction.response_time = packet.meta.timestamp;
    transaction.response_latency = std::chrono::duration_cast<std::chrono::milliseconds>(
        transaction.response_time - transaction.query_time);
    transaction.client_ip = key.client_ip;
    transaction.resolver_ip = key.resolver_ip;
    transaction.client_port = key.client_port;
    transaction.resolver_port = key.resolver_port;
    transaction.query_name = std::move(message.query_name);
    transaction.query_type = message.query_type;
    transaction.query_class = message.query_class;
    transaction.response_code = message.response_code;
    transaction.truncated = message.truncated;
    transaction.answers_truncated = message.answers_truncated;
    transaction.answers = std::move(message.answers);

    expiry_index_.erase(pending->second.expiry);
    pending_.erase(pending);
    if (transaction.response_code == 3) {
        incrementSaturating(nxdomain_responses_);
    }
    if (recent_.size() == kMaxRecentTransactions) {
        recent_.pop_front();
        incrementSaturating(events_evicted_);
    }
    recent_.push_back(transaction);
    return transaction;
}

std::vector<DnsTransaction> DnsTracker::recentTransactions(size_t limit) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const size_t count = std::min(limit, recent_.size());
    std::vector<DnsTransaction> result;
    result.reserve(count);
    auto it = recent_.rbegin();
    for (size_t i = 0; i < count; ++i, ++it) {
        result.push_back(*it);
    }
    return result;
}

DnsTrackerStats DnsTracker::stats() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return DnsTrackerStats{
        pending_.size(),
        queries_expired_,
        queries_dropped_,
        events_evicted_,
        nxdomain_responses_};
}

const char* dnsQueryTypeName(uint16_t type) noexcept {
    switch (type) {
    case 1: return "A";
    case 2: return "NS";
    case 5: return "CNAME";
    case 6: return "SOA";
    case 12: return "PTR";
    case 15: return "MX";
    case 16: return "TXT";
    case 28: return "AAAA";
    case 33: return "SRV";
    case 64: return "SVCB";
    case 65: return "HTTPS";
    default: return nullptr;
    }
}

std::string dnsResponseCodeName(uint8_t response_code) {
    switch (response_code) {
    case 0: return "NOERROR";
    case 1: return "FORMERR";
    case 2: return "SERVFAIL";
    case 3: return "NXDOMAIN";
    case 4: return "NOTIMP";
    case 5: return "REFUSED";
    default: return "RCODE" + std::to_string(response_code);
    }
}
