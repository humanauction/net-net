# Project name

## Real‑Time Network Monitor

## Purpose

Capture packets, parse layers, track connections, and aggregate per‑interface bandwidth and protocol breakdowns. Provide both headless daemon and optional Qt dashboard.

## Goals

Accurate packet capture with timestamps.

Robust parsing for Ethernet, IPv4, IPv6, TCP, UDP, ICMP.

Connection tracking by 5‑tuple with simple lifecycle.

Rolling window metrics (1s, 10s, 60s).

Safe privilege model for capture on Linux and Windows.

Testable adapters and deterministic test harness using pcap files.

## Non‑Goals

Full TCP reassembly for application payloads.

Stateful protocol analyzers beyond connection state and counters.

Deep DPI or protocol fingerprinting.

## Architecture overview

Adapter layer: abstracts capture backend (PcapAdapter, RawSocketAdapter) and reports the normalized capture link type. The parser supports Ethernet II with bounded VLAN tags, raw IP, BSD null/loopback, and Linux cooked v1/v2 frames; unsupported PCAP link types fail capture setup explicitly.

Parser: bounds-checks link, IPv4/IPv6, extension, fragment, and transport headers before producing ParsedPacket metadata. Non-initial IP fragments are rejected rather than being misattributed to a zero-port flow; packet payload is not retained by aggregation.

ConnectionTracker: maintains active flows and states.

DnsTracker: decodes complete, unfragmented UDP/53 messages, correlates a single question with a matching response using the interface, endpoint tuple, transaction ID, name, type, and class. It emits query name/type, response code, A/AAAA answer addresses and TTLs, and response latency. Pending requests are capped at 4096 and expire after 10 packet-timestamp seconds; the next valid DNS packet advances expiry. New queries are dropped when the pending bound is full and counted. Recent completed transactions are capped at 256, with oldest-first eviction counted. DNS over TCP, IP fragment reassembly, multi-question messages, persistence, and remote export are not implemented.

StatsAggregator: computes rolling metrics per interface/protocol and keeps a bounded in-memory window history.

Persistence: SQLite stores completed-window metadata and per-flow counters for historical queries, including windows with no flows.

API / Daemon: exposes authenticated JSON and OpenMetrics endpoints for health/flow metrics and control.

UI: Qt dashboard subscribes to metrics via local socket/REST/WebSocket.

## Data model (core structs)

- Data model
    PacketMeta: timestamp, iface, cap_len, orig_len.

- ParsedPacket: meta, eth_type, src_mac, dst_mac, network, src_ip, dst_ip, transport, src_port, dst_port, payload_len.

- FlowKey: iface, protocol, src_ip, src_port, dst_ip, dst_port.

- FlowStats: first_seen, last_seen, bytes/pkts c2s and s2c, observed TCP lifecycle state.

## Capture flow

1. Adapter opens handle and starts capture thread.

2. Adapter invokes callback with raw packet and PacketMeta.

3. Parser runs on packet, produces ParsedPacket or error.

4. DnsTracker inspects complete UDP/53 payloads, correlates responses, and retains bounded metadata-only transaction events.

5. ConnectionTracker ingests ParsedPacket and returns the canonical bidirectional flow key, direction, and updated state.

6. StatsAggregator consumes the packet and tracker update, keeping window-scoped counters without duplicating flow identity or state logic.

7. Expose authenticated metrics and DNS transaction metadata via API.

## Concurrency model

- Adapter runs capture thread per interface or multiplexes via pcap_loop.

- Parsing and tracking run on worker thread pool (std::thread + thread pool, or task queue).

- StatsAggregator serializes ingestion, window rotation, and history reads with a mutex. Read APIs return snapshots by value rather than references into mutable state.

- The caller schedules rotation using a monotonic timer and supplies its `steady_clock` time point. Window timestamps remain wall-clock values anchored at construction and advance by the configured duration, independent of wall-clock adjustments. Each timed rotation closes at most one elapsed window; repeated calls catch up missed intervals one window at a time. The no-argument rotation is available for deterministic replay and explicit flushes.
- In live daemon mode, a stoppable `steady_clock` scheduler catches up and persists every elapsed window, including empty windows. Persistence errors are logged and stop the daemon rather than silently discarding the failed window.
- The live daemon owns one ConnectionTracker on the ingest path. Its synchronized canonical flow state supplies direction and TCP state to the window aggregator; idle flows expire according to `tracking.idle_timeout` and are checked at `tracking.cleanup_interval`.
- TCP lifecycle state follows observed SYN, SYN/ACK, ACK, FIN, and RST flags. A bare ACK at capture start is marked midstream, a first-seen SYN/ACK infers the initiator direction, and state is not persisted with window counters. Idle cleanup counts each removed TCP flow still in `SYN_SENT` or `SYN_ACK_RECEIVED` as an incomplete handshake timeout when `now - last_seen > tracking.idle_timeout`. The cumulative count is fixed-size, saturating, in-memory state exposed through authenticated health endpoints; it resets on process restart and is not persisted. This is an idle-expiry inference, not elapsed time from the original SYN: sequence-based retransmission detection and tuple-reuse disambiguation remain unsupported.
- DNS names and answer IPs are sensitive monitoring metadata. The authenticated `/api/dns-transactions` endpoint returns at most 100 of the newest 256 in-memory transactions; the buffer is cleared at process restart and does not use SQLite or remote export. Pending queries are bounded and expire on packet timestamps. The endpoint follows the API bind address and has no built-in TLS; use the default loopback bind or a TLS-terminating front end for remote access. No explicit deletion API is provided; restart clears the buffer and oldest events are evicted as new transactions arrive.
- Offline PCAP replay does not start the live scheduler; it retains the existing forced final-window persistence after replay completes.

## Window persistence

- Each completed window is recorded transactionally with its start time and duration, even when it contains no flows.
- Per-flow rows are replaced atomically when saving an existing window start, making retries idempotent.
- Existing databases are migrated by registering their distinct flow-row window starts; their duration is unknown and is stored as zero.

## Configuration schema (YAML)

- interfaces: [ "eth0" ]

- capture.backend: "pcap"

- capture.bpf: "not port 22"

- capture.promiscuous: true

- aggregation.windows: [1,10,60]

- api.bind: "127.0.0.1:8080"

- alerts: list of named thresholds

## Security and privilege model

- Use libpcap.

- Open handle with elevated privilege or setcap CAP_NET_RAW on binary.

- Immediately drop privileges (setgid/initgroups/setuid) after handle open.

- Provide non‑privileged pcap replay mode for CI and dev.

### Recommended Linux sequence

- binary owned by root; setcap CAP_NET_RAW+eip (or open as root then drop).

- open pcap handle while privileged.

- drop to dedicated unprivileged user (e.g., netmon) using setuid/setgid.

- verify handle stays usable after drop.

- validate config and sanitize inputs before applying filters.

## Testing strategy

Unit: parser, FlowKey hashing, aggregator math.

Integration: pcap fixtures in tests/fixtures; PcapAdapter offline mode.

Fuzz: malformed headers to ensure parser defenses.

CI: Linux and macOS matrix; Windows noted for Npcap.

## Observability

Expose metrics via REST (OPTIONAL: Prometheus?).

Structured logs using spdlog.

Health and readiness endpoints.

## Deliverables for Stage 0

- design.md (this file)
- sample-config.yaml (examples/)
- minimal pcap test fixtures
- buildable adapter and tests
