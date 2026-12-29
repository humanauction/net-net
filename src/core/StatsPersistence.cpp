#include "core/StatsPersistence.h"

#include <sqlite3.h>

#include <chrono>
#include <functional>
#include <limits>
#include <map>
#include <stdexcept>
#include <string>
#include <utility>

namespace {

void throwSqliteError(sqlite3* db, const std::string& operation, int result) {
    throw std::runtime_error(
        operation + ": " + (db ? sqlite3_errmsg(db) : sqlite3_errstr(result)));
}

void executeSql(sqlite3* db, const char* sql, const std::string& operation) {
    char* error = nullptr;
    const int result = sqlite3_exec(db, sql, nullptr, nullptr, &error);
    if (result != SQLITE_OK) {
        std::string message = error ? error : sqlite3_errmsg(db);
        sqlite3_free(error);
        throw std::runtime_error(operation + ": " + message);
    }
}

class Statement {
public:
    Statement(sqlite3* db, const char* sql, const std::string& operation) : db_(db) {
        const int result = sqlite3_prepare_v2(db_, sql, -1, &stmt_, nullptr);
        if (result != SQLITE_OK) {
            throwSqliteError(db_, operation, result);
        }
    }

    ~Statement() {
        if (stmt_) {
            sqlite3_finalize(stmt_);
        }
    }

    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;

    sqlite3_stmt* get() const noexcept {
        return stmt_;
    }

    void reset(const std::string& operation) {
        int result = sqlite3_reset(stmt_);
        if (result != SQLITE_OK) {
            throwSqliteError(db_, operation, result);
        }
        result = sqlite3_clear_bindings(stmt_);
        if (result != SQLITE_OK) {
            throwSqliteError(db_, operation, result);
        }
    }

private:
    sqlite3* db_;
    sqlite3_stmt* stmt_ = nullptr;
};

class Transaction {
public:
    explicit Transaction(sqlite3* db) : db_(db) {
        executeSql(db_, "BEGIN IMMEDIATE;", "begin database transaction");
    }

    ~Transaction() {
        if (active_) {
            sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
        }
    }

    void commit() {
        executeSql(db_, "COMMIT;", "commit database transaction");
        active_ = false;
    }

private:
    sqlite3* db_;
    bool active_ = true;
};

void bindInt64(sqlite3* db, sqlite3_stmt* stmt, int index, int64_t value) {
    const int result = sqlite3_bind_int64(stmt, index, value);
    if (result != SQLITE_OK) {
        throwSqliteError(db, "bind integer value", result);
    }
}

void bindUnsigned(sqlite3* db, sqlite3_stmt* stmt, int index, uint64_t value) {
    if (value > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
        throw std::overflow_error("statistics value exceeds SQLite integer range");
    }
    bindInt64(db, stmt, index, static_cast<int64_t>(value));
}

void bindText(sqlite3* db, sqlite3_stmt* stmt, int index, const std::string& value) {
    const int result = sqlite3_bind_text(stmt, index, value.c_str(), -1, SQLITE_TRANSIENT);
    if (result != SQLITE_OK) {
        throwSqliteError(db, "bind text value", result);
    }
}

void stepDone(sqlite3* db, sqlite3_stmt* stmt, const std::string& operation) {
    const int result = sqlite3_step(stmt);
    if (result != SQLITE_DONE) {
        throwSqliteError(db, operation, result);
    }
}

uint64_t readCounter(sqlite3* db, sqlite3_stmt* stmt, int column) {
    const int64_t value = sqlite3_column_int64(stmt, column);
    if (value < 0) {
        throw std::runtime_error("database contains a negative statistics counter");
    }
    return static_cast<uint64_t>(value);
}

uint64_t checkedAdd(uint64_t left, uint64_t right) {
    if (right > std::numeric_limits<uint64_t>::max() - left) {
        throw std::overflow_error("statistics total exceeds supported range");
    }
    return left + right;
}

std::string readText(sqlite3_stmt* stmt, int column) {
    const auto* value = sqlite3_column_text(stmt, column);
    return value ? reinterpret_cast<const char*>(value) : std::string{};
}

int64_t toLimit(size_t limit) {
    if (limit > static_cast<size_t>(std::numeric_limits<int64_t>::max())) {
        return std::numeric_limits<int64_t>::max();
    }
    return static_cast<int64_t>(limit);
}

std::vector<AggregatedStats> readWindows(sqlite3* db, sqlite3_stmt* stmt) {
    std::map<int64_t, AggregatedStats, std::greater<int64_t>> windows;
    int result = SQLITE_OK;
    while ((result = sqlite3_step(stmt)) == SQLITE_ROW) {
        const int64_t start = sqlite3_column_int64(stmt, 0);
        auto& stats = windows[start];
        stats.window_start = std::chrono::system_clock::time_point(std::chrono::seconds(start));
        stats.window_size = std::chrono::seconds(sqlite3_column_int64(stmt, 1));

        if (sqlite3_column_type(stmt, 2) == SQLITE_NULL) {
            continue;
        }

        FlowKey key{
            readText(stmt, 2),
            static_cast<uint8_t>(sqlite3_column_int(stmt, 3)),
            readText(stmt, 4),
            static_cast<uint16_t>(sqlite3_column_int(stmt, 5)),
            readText(stmt, 6),
            static_cast<uint16_t>(sqlite3_column_int(stmt, 7))
        };
        FlowStats flow;
        flow.pkts_c2s = readCounter(db, stmt, 8);
        flow.pkts_s2c = readCounter(db, stmt, 9);
        flow.bytes_c2s = readCounter(db, stmt, 10);
        flow.bytes_s2c = readCounter(db, stmt, 11);
        stats.flows.insert_or_assign(std::move(key), flow);
    }

    if (result != SQLITE_DONE) {
        throwSqliteError(db, "read persisted windows", result);
    }

    std::vector<AggregatedStats> history;
    history.reserve(windows.size());
    for (auto& [start, stats] : windows) {
        for (const auto& [key, flow] : stats.flows) {
            const uint64_t bytes = checkedAdd(flow.bytes_c2s, flow.bytes_s2c);
            const uint64_t packets = checkedAdd(flow.pkts_c2s, flow.pkts_s2c);
            stats.total_bytes = checkedAdd(stats.total_bytes, bytes);
            stats.total_packets = checkedAdd(stats.total_packets, packets);
            stats.protocol_bytes[key.protocol] =
                checkedAdd(stats.protocol_bytes[key.protocol], bytes);
            stats.protocol_packets[key.protocol] =
                checkedAdd(stats.protocol_packets[key.protocol], packets);
        }
        history.push_back(std::move(stats));
    }
    return history;
}

} // namespace

StatsPersistence::StatsPersistence(const std::string& db_path) : db_path_(db_path) {
    const int result = sqlite3_open(db_path_.c_str(), &db_);
    if (result != SQLITE_OK) {
        const std::string error = db_ ? sqlite3_errmsg(db_) : sqlite3_errstr(result);
        if (db_) {
            sqlite3_close_v2(db_);
            db_ = nullptr;
        }
        throw std::runtime_error("Failed to open database: " + error);
    }

    try {
        executeSql(db_, "PRAGMA journal_mode=WAL;", "enable database WAL mode");
        executeSql(db_, "PRAGMA busy_timeout=5000;", "set database busy timeout");
        createSchema();
    } catch (...) {
        sqlite3_close_v2(db_);
        db_ = nullptr;
        throw;
    }
}

StatsPersistence::~StatsPersistence() {
    if (db_) {
        sqlite3_close_v2(db_);
    }
}

void StatsPersistence::createSchema() {
    executeSql(db_, "BEGIN IMMEDIATE;", "begin schema transaction");
    try {
        executeSql(db_, R"(
            CREATE TABLE IF NOT EXISTS agg_stats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                window_start INTEGER NOT NULL,
                iface TEXT NOT NULL,
                protocol INTEGER NOT NULL,
                src_ip TEXT NOT NULL,
                src_port INTEGER NOT NULL,
                dst_ip TEXT NOT NULL,
                dst_port INTEGER NOT NULL,
                pkts_c2s INTEGER DEFAULT 0,
                pkts_s2c INTEGER DEFAULT 0,
                bytes_c2s INTEGER DEFAULT 0,
                bytes_s2c INTEGER DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_window_start ON agg_stats(window_start);
            CREATE TABLE IF NOT EXISTS agg_windows (
                window_start INTEGER PRIMARY KEY,
                window_size INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO agg_windows(window_start, window_size)
                SELECT DISTINCT window_start, 0 FROM agg_stats;
        )", "create statistics schema");
        executeSql(db_, "COMMIT;", "commit schema transaction");
    } catch (...) {
        sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
        throw;
    }
}

void StatsPersistence::saveWindow(const AggregatedStats& stats) {
    if (stats.window_size < std::chrono::seconds::zero()) {
        throw std::invalid_argument("window size must not be negative");
    }

    const int64_t window_start = std::chrono::duration_cast<std::chrono::seconds>(
        stats.window_start.time_since_epoch()).count();
    const int64_t window_size = stats.window_size.count();

    std::lock_guard<std::mutex> lock(mutex_);
    Transaction transaction(db_);

    Statement save_window(
        db_,
        "INSERT INTO agg_windows(window_start, window_size) VALUES (?, ?) "
        "ON CONFLICT(window_start) DO UPDATE SET window_size = excluded.window_size;",
        "prepare window metadata insert");
    bindInt64(db_, save_window.get(), 1, window_start);
    bindInt64(db_, save_window.get(), 2, window_size);
    stepDone(db_, save_window.get(), "save window metadata");

    Statement delete_flows(
        db_, "DELETE FROM agg_stats WHERE window_start = ?;", "prepare flow replacement");
    bindInt64(db_, delete_flows.get(), 1, window_start);
    stepDone(db_, delete_flows.get(), "replace saved window flows");

    Statement insert_flow(
        db_,
        "INSERT INTO agg_stats(window_start, iface, protocol, src_ip, src_port, dst_ip, dst_port, "
        "pkts_c2s, pkts_s2c, bytes_c2s, bytes_s2c) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
        "prepare flow insert");

    for (const auto& [key, flow] : stats.flows) {
        bindInt64(db_, insert_flow.get(), 1, window_start);
        bindText(db_, insert_flow.get(), 2, key.iface);
        bindInt64(db_, insert_flow.get(), 3, key.protocol);
        bindText(db_, insert_flow.get(), 4, key.src_ip);
        bindInt64(db_, insert_flow.get(), 5, key.src_port);
        bindText(db_, insert_flow.get(), 6, key.dst_ip);
        bindInt64(db_, insert_flow.get(), 7, key.dst_port);
        bindUnsigned(db_, insert_flow.get(), 8, flow.pkts_c2s);
        bindUnsigned(db_, insert_flow.get(), 9, flow.pkts_s2c);
        bindUnsigned(db_, insert_flow.get(), 10, flow.bytes_c2s);
        bindUnsigned(db_, insert_flow.get(), 11, flow.bytes_s2c);
        stepDone(db_, insert_flow.get(), "save window flow");
        insert_flow.reset("reset flow insert");
    }

    transaction.commit();
}

std::vector<AggregatedStats> StatsPersistence::loadHistory(size_t max_windows) {
    std::lock_guard<std::mutex> lock(mutex_);
    Statement statement(
        db_,
        "WITH recent AS ("
        "SELECT window_start, window_size FROM agg_windows "
        "ORDER BY window_start DESC LIMIT ?"
        ") "
        "SELECT r.window_start, r.window_size, a.iface, a.protocol, a.src_ip, a.src_port, "
        "a.dst_ip, a.dst_port, a.pkts_c2s, a.pkts_s2c, a.bytes_c2s, a.bytes_s2c "
        "FROM recent r LEFT JOIN agg_stats a ON a.window_start = r.window_start "
        "ORDER BY r.window_start DESC, a.id ASC;",
        "prepare history query");
    bindInt64(db_, statement.get(), 1, toLimit(max_windows));
    return readWindows(db_, statement.get());
}

std::vector<AggregatedStats> StatsPersistence::loadHistoryRange(
    int64_t start_timestamp,
    int64_t end_timestamp,
    size_t limit) {
    if (start_timestamp > end_timestamp) {
        throw std::invalid_argument("start timestamp must not be after end timestamp");
    }

    std::lock_guard<std::mutex> lock(mutex_);
    Statement statement(
        db_,
        "WITH selected AS ("
        "SELECT window_start, window_size FROM agg_windows "
        "WHERE window_start BETWEEN ? AND ? "
        "ORDER BY window_start DESC LIMIT ?"
        ") "
        "SELECT s.window_start, s.window_size, a.iface, a.protocol, a.src_ip, a.src_port, "
        "a.dst_ip, a.dst_port, a.pkts_c2s, a.pkts_s2c, a.bytes_c2s, a.bytes_s2c "
        "FROM selected s LEFT JOIN agg_stats a ON a.window_start = s.window_start "
        "ORDER BY s.window_start DESC, a.id ASC;",
        "prepare history range query");
    bindInt64(db_, statement.get(), 1, start_timestamp);
    bindInt64(db_, statement.get(), 2, end_timestamp);
    bindInt64(db_, statement.get(), 3, toLimit(limit));
    return readWindows(db_, statement.get());
}

void StatsPersistence::cleanupOldRecords(int retention_days) {
    if (retention_days < 0) {
        throw std::invalid_argument("retention days must not be negative");
    }

    const auto retention = std::chrono::hours(24LL * retention_days);
    const int64_t cutoff_timestamp = std::chrono::duration_cast<std::chrono::seconds>(
        (std::chrono::system_clock::now() - retention).time_since_epoch()).count();

    std::lock_guard<std::mutex> lock(mutex_);
    Transaction transaction(db_);

    Statement delete_flows(
        db_, "DELETE FROM agg_stats WHERE window_start < ?;", "prepare flow cleanup");
    bindInt64(db_, delete_flows.get(), 1, cutoff_timestamp);
    stepDone(db_, delete_flows.get(), "delete expired window flows");

    Statement delete_windows(
        db_, "DELETE FROM agg_windows WHERE window_start < ?;", "prepare window cleanup");
    bindInt64(db_, delete_windows.get(), 1, cutoff_timestamp);
    stepDone(db_, delete_windows.get(), "delete expired windows");

    transaction.commit();
}
