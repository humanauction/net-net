# net-net REST API Documentation

Base URL: `http://localhost:8082`

## Authentication

Two authentication methods supported:

1. **API Token** (for scripts/automation):
   - Header: `Authorization: Bearer <token>`
   - Query param: `?token=<token>`

2. **Session Token** (for web UI):
   - Header: `X-Session-Token: <token>`
   - Obtained via `/login` endpoint

---

## Endpoints

### `POST /login`

Authenticate user and create session.

**Request:**

```json
{
  "username": "admin",
  "password": "adminpass"
}
```

**Response (200 OK):**

```json
{
  "token": "a1b2c3d4-e5f6-g7h8-i9j0-k1l2m3n4o5p6",
  "username": "admin",
  "expires_in": 3600
}
```

**Response (401 Unauthorized):**

```json
{
  "error": "invalid credentials"
}
```

---

### `POST /logout`

Invalidate session token.

**Headers:**

```http
X-Session-Token: <token>
```

**Response (200 OK):**

```json
{
  "status": "logged out"
}
```

**Response (401 Unauthorized):**

```json
{
  "error": "invalid session"
}
```

---

### `GET /metrics`

Get current network statistics (updated every aggregation window).

**Headers:**

```http
X-Session-Token: <token>
```

OR

```http
Authorization: Bearer <api_token>
```

**Response (200 OK):**

```json
{
  "timestamp": 1732192200000,
  "window_start": 1732192200,
  "total_bytes": 1234567,
  "total_packets": 8901,
  "bytes_per_second": 123456,
  "protocol_breakdown": {
    "TCP": 5000,
    "UDP": 3000,
    "OTHER": 901
  },
  "active_flows": [
    {
      "iface": "en0",
      "src_ip": "192.168.1.100",
      "dst_ip": "8.8.8.8",
      "src_port": 54321,
      "dst_port": 443,
      "protocol": "TCP",
      "bytes": 45000,
      "packets": 120,
      "state": "established"
    }
  ]
}
```

For TCP flows, `state` reflects observed flags: `syn_sent`, `syn_ack_received`, `established`, `midstream`, `closing`, `closed`, or `reset`. A bare ACK seen first is `midstream`; a SYN+ACK seen first infers the initiator from its direction. `closed` requires FINs observed from both directions, while an RST sets `reset`. Non-TCP flows are reported as `established`. Entries remain in `active_flows` until idle cleanup, so `state` describes the observed protocol lifecycle rather than whether the tracker currently retains the entry. Idle cleanup counts a flow as an incomplete handshake timeout when its last observed packet is older than `tracking.idle_timeout` and its state is `syn_sent` or `syn_ack_received`; this aggregate count is exposed by the health endpoints below. It does not measure elapsed time from the original SYN independently of later packets, detect retransmissions by sequence number, or disambiguate tuple reuse. The state is in-memory and is not included in persisted aggregation windows.

**Response (401 Unauthorized):**

```json
{
  "error": "unauthorized"
}
```

---

### `GET /metrics/history`

Return saved aggregation windows in the requested epoch-second range. Live capture persists completed windows on the configured `stats.window_size` cadence; offline PCAP replay persists its final forced window. `start` and `end` are inclusive Unix timestamps; `limit` bounds the number of windows returned. Windows with no flow records are included with zero totals and an empty protocol breakdown.

**Headers:** Same authentication as `GET /metrics`.

**Query parameters:**

```text
start=1732185000&end=1732188600&limit=100
```

**Response (200 OK):**

```json
{
  "start": 1732185000,
  "end": 1732188600,
  "count": 1,
  "windows": [
    {
      "timestamp": 1732185060,
      "window_start": 1732185060,
      "total_bytes": 0,
      "total_packets": 0,
      "bytes_per_second": 0,
      "protocol_breakdown": {},
      "active_flows": []
    }
  ]
}
```

### `GET /api/dns-transactions`

Return the newest completed, correlated DNS/UDP transactions retained in memory. The endpoint requires the same API-token or session-token authentication as `GET /metrics`.

**Query parameters:**

```text
limit=50
```

`limit` is optional (default `50`) and must be an integer from `1` to `100`. Events are returned newest-first from a bounded buffer of at most 256 transactions.

**Response (200 OK):**

```json
{
  "count": 1,
  "limit": 50,
  "events": [
    {
      "query_time": 1732192200000,
      "response_time": 1732192200012,
      "response_time_ms": 12,
      "client_ip": "192.0.2.10",
      "client_port": 53000,
      "resolver_ip": "192.0.2.53",
      "resolver_port": 53,
      "query_name": "example.com",
      "query_type": 1,
      "query_type_name": "A",
      "query_class": 1,
      "response_code": 0,
      "response_code_name": "NOERROR",
      "truncated": false,
      "answers_truncated": false,
      "answers": [
        {
          "name": "example.com",
          "type": 1,
          "type_name": "A",
          "ttl": 300,
          "address": "192.0.2.80"
        }
      ]
    }
  ],
  "stats": {
    "pending_queries": 0,
    "queries_expired_total": 0,
    "queries_dropped_total": 0,
    "events_evicted_total": 0,
    "nxdomain_responses_total": 0
  }
}
```

The tracker handles complete, unfragmented UDP/53 messages with one question and correlates by interface, client/resolver tuple, transaction ID, name, type, and class. It reports A/AAAA answers and their TTLs; answer lists are capped at 32. Pending queries are capped at 4096 and expire after 10 seconds according to packet timestamps. Expiry is processed when a later valid DNS packet arrives. New queries are dropped when the pending bound is full; oldest completed events are evicted when the 256-event buffer is full. The endpoint exposes only aggregate overflow/expiry counters, not packet-derived metric labels.

This feature does not reassemble IP fragments or DNS over TCP, persist events to SQLite, or export them remotely. NXDOMAIN responses are represented per transaction and counted cumulatively; a configurable burst threshold/alert is not implemented. DNS names and client/resolver addresses are sensitive network-monitoring metadata. Access is authenticated and follows the configured API bind address. There is no built-in TLS: keep the API loopback-bound or protect remote access with a TLS-terminating front end. The retained buffer is deleted on process restart; prior events are also removed as the oldest entries are evicted. No separate delete endpoint exists.

**Response (400 Bad Request):**

```json
{
  "error": "limit must be an integer from 1 to 100"
}
```

### `GET /metrics/openmetrics`

Expose capture quality, packet pipeline, and daemon health counters in OpenMetrics 1.0 text format. This endpoint uses the same API-token or session-token authentication as `GET /metrics`; it does not change the existing JSON response from `GET /metrics`.

**Response content type:** `application/openmetrics-text; version=1.0.0; charset=utf-8`

The response contains fixed-name counter and gauge families and ends with `# EOF`. It exports `netnet_capture_packets_received_total`, `netnet_capture_packets_dropped_total`, `netnet_capture_stats_available`, `netnet_capture_drop_rate_percent`, the `netnet_packets_*_total` pipeline counters described for [`GET /api/system-health`](#get-apisystem-health), `netnet_tcp_handshakes_timed_out_total`, `netnet_dns_queries_expired_total`, `netnet_dns_queries_dropped_total`, `netnet_dns_events_evicted_total`, `netnet_dns_nxdomain_responses_total`, and the `netnet_uptime_seconds`, `netnet_active_flows`, and `netnet_capture_running` gauges. The handshake counter increments once for each TCP flow idle cleanup removes while its state is `syn_sent` or `syn_ack_received`. DNS counters report expired/dropped pending queries, evicted completed events, and matched NXDOMAIN responses. No interface or packet-derived labels are emitted. Counter values remain in memory since daemon startup and reset on process restart; they are not persisted.

The endpoint is authenticated and follows the configured API bind address. It has no built-in TLS; keep it loopback-bound or protect non-loopback access with a TLS-terminating front end.

**Response (401 Unauthorized):**

```json
{
  "error": "unauthorized"
}
```

---

### `GET /api/system-health`

Return capture and packet-pipeline counters. The endpoint requires the same API-token or session-token authentication as `GET /metrics`.

**Response (200 OK):**

```json
{
  "uptime_seconds": 120,
  "packets_received": 1000,
  "packets_dropped": 2,
  "capture_stats_available": true,
  "drop_rate": 0.2,
  "packets_delivered": 1000,
  "packets_parsed": 998,
  "packets_parse_rejected": 2,
  "packets_parse_failed": 0,
  "packets_ingested": 998,
  "packets_ingest_failed": 0,
  "tcp_handshakes_timed_out": 0,
  "dns_pending_queries": 0,
  "dns_queries_expired": 0,
  "dns_queries_dropped": 0,
  "dns_events_evicted": 0,
  "dns_nxdomain_responses": 0,
  "active_flows": 12,
  "capture_running": true,
  "interface": "en0",
  "buffer_usage_percent": 0.0
}
```

- `packets_received` and `packets_dropped` come from libpcap's capture statistics; platform support and meanings vary. `capture_stats_available` is false when libpcap cannot provide them. In that case the numeric fields and `drop_rate` are zero placeholders, not evidence that no capture loss occurred.
- `drop_rate` is `packets_dropped / packets_received * 100` when statistics are available and the received count is nonzero; otherwise it is zero.
- `packets_delivered` counts packets passed to the daemon callback. `packets_parsed` counts parser-accepted packets; `packets_parse_rejected` includes malformed, truncated, unsupported, or intentionally skipped packet formats, while parser exceptions are counted separately. `packets_ingested` counts packets successfully applied to both the tracker and aggregator; tracker or aggregator exceptions are counted separately. Processing exceptions are logged without packet content.
- Pipeline counters, `tcp_handshakes_timed_out`, and the DNS counter fields are in-memory counts since daemon startup. The handshake timeout counter counts TCP flows removed by idle cleanup in `syn_sent` or `syn_ack_received`; it is not a sequence-aware handshake failure detector. DNS expiry/drop/eviction and NXDOMAIN counters are described for [`GET /api/dns-transactions`](#get-apidns-transactions). These values are not written to SQLite and reset on process restart. They contain counts only, not addresses or packet content.
- The endpoint is authenticated and follows the configured API bind address. The default loopback bind limits network exposure. The API does not provide TLS itself; use a protected local deployment or a TLS-terminating front end before exposing it beyond loopback.

---

### `POST /control/start`

Start packet capture (if stopped).

**Headers:**

```http
Authorization: Bearer <api_token>
```

OR

```http
X-Session-Token: <token>
```

**Response (200 OK):**

```json
{
  "status": "started",
  "interface": "en0"
}
```

**Response (429 Too Many Requests):**

```json
{
  "error": "rate limit exceeded"
}
```

**Note:** Rate limited to 1 request per 2 seconds per client.

---

### `POST /control/stop`

Stop packet capture.

**Headers:**

```http
Authorization: Bearer <api_token>
```

OR

```http
X-Session-Token: <token>
```

**Response (200 OK):**

```json
{
  "status": "stopped"
}
```

**Response (429 Too Many Requests):**

```json
{
  "error": "rate limit exceeded"
}
```

**Note:** Rate limited to 1 request per 2 seconds per client.

---

### `POST /control/reload`

Reload configuration from YAML file (hot-reload without restarting daemon).

**Headers:**

```http
Authorization: Bearer <api_token>
```

OR

```http
X-Session-Token: <token>
```

**Response (200 OK):**

```json
{
  "status": "reloaded",
  "config_path": "/etc/net-net/config.yaml"
}
```

**Response (500 Internal Server Error):**

```json
{
  "error": "failed to reload config",
  "details": "YAML parse error at line 42"
}
```

**Response (429 Too Many Requests):**

```json
{
  "error": "rate limit exceeded"
}
```

**Note:** Rate limited to 1 request per 2 seconds per client.

---

## Rate Limiting

Control endpoints (`/control/*`) are rate-limited to **1 request per 2 seconds per client IP**.

Exceeding this limit returns `429 Too Many Requests`.

---

## Session Expiry

Sessions expire after **1 hour of inactivity** (configurable via `api.session_expiry` in config).

Each authenticated request refreshes the session's `last_activity` timestamp.

Expired sessions return `401 Unauthorized` and require re-login.

---

## Error Responses

All error responses follow this format:

```json
{
  "error": "error message here"
}
```

Common status codes:

- `400` - Bad request (malformed JSON, missing fields)
- `401` - Unauthorized (invalid/expired token)
- `429` - Rate limit exceeded
- `500` - Internal server error
