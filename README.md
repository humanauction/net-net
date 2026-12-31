# net-net

[![CI/CD Pipeline](https://github.com/humanauction/net-net/actions/workflows/ci.yml/badge.svg)](https://github.com/humanauction/net-net/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/humanauction/net-net/graph/badge.svg)](https://codecov.io/gh/humanauction/net-net)

Real-Time Network Monitor with Web Dashboard

## Overview

A modular, Linux-first network monitoring daemon written in C++20, with macOS development support. It parses captured frames into network metadata, tracks bidirectional flows, aggregates time windows, and exposes a REST API and web dashboard. Historical windows are stored locally in SQLite; centralized PostgreSQL export is planned, not implemented.

**Key Features:**

- Live capture and deterministic offline PCAP replay through libpcap
- Bidirectional flow tracking and TCP state metadata
- Bounded DNS/UDP transaction parsing with query/response metadata
- Monotonic, clock-driven statistics windows with local SQLite persistence
- Authenticated REST API and web dashboard
- Protocol and active-flow metrics
- Ethernet/VLAN, raw IP, BSD loopback, and Linux cooked link-type parsing
- Bounded IPv4/IPv6 header parsing; non-initial fragments are skipped, not reassembled

---

## Quick Start

### Prerequisites

- **macOS/Linux** with libpcap installed
- **C++20** compiler (clang++ or g++)
- **CMake 3.24+**
- OpenSSL 3.0+, yaml-cpp 0.8+, nlohmann/json 3.12+, and GoogleTest 1.17+
- Python 3.x with pip only for the optional Python API tests
- `envsubst` only when using the Makefile's `config-ci` target

### Build & Run

```bash
# Configure, build, and run the deterministic test suite
cmake --preset dev
cmake --build --preset dev --parallel
ctest --preset dev

# After creating and reviewing a private config (see Configuration):
./build/dev/netnet-daemon --config /path/to/netnet.yaml
```

Open the dashboard at `http://127.0.0.1:8082` when using the loopback configuration below. Live capture requires the appropriate OS/device permissions; offline PCAP replay does not require privileged capture. Avoid running the entire daemon as root.

### Makefile targets

The CMake presets above are the recommended build and test workflow. Available Makefile targets include:

| Command              | Description                                 |
| -------------------- | ------------------------------------------- |
| `make`               | Build all binaries                          |
| `make build`         | Build the project                           |
| `make rebuild`       | Clean and rebuild                           |
| `make demon`         | Generate CI config, build, run with sudo    |
| `make demon-stop`    | Stop running daemon                         |
| `make demon-offl`    | Legacy recipe; see offline-mode note below  |
| `make test`          | Run ALL tests (C++ + Python)                |
| `make test-cpp`      | Run C++ tests only                          |
| `make test-python`   | Run Python integration tests only           |
| `make coverage`      | Generate coverage report                    |
| `make coverage-html` | Generate HTML coverage report               |
| `make clean`         | Clean all build artifacts                   |
| `make venv`          | Set up Python virtual environment           |
| `make config-ci`     | Generate a local CI config using `envsubst` |

`make config-ci` and the checked-in sample configuration are for development/testing; review and replace their credentials and listen address before use. `make demon` runs the full daemon with `sudo`, so prefer configuring only the capture permissions needed by the platform.

Offline replay is configured with `offline.file` in YAML and uses the same daemon command shown above. The legacy `make demon-offl` recipe passes an `--offline` command-line option that the current CLI does not consume.

### Environment Variables

The Makefile's `config-ci` target substitutes these capture values into its generated test config:

```bash
NETNET_IFACE=en0 NETNET_BPF_FILTER="" make config-ci
```

There are no built-in safe default user credentials. Configure users explicitly; if no users are configured, session authentication is disabled. See the password-storage note under [Configuration](#configuration).

---

## Screenshots

### Dashboard Overview

![Dashboard](docs/screenshots/dashboard.png)
![Dashboard](docs/screenshots/dashboard2.png)
![Dashboard](docs/screenshots/dashboard-responsive.png)
_Real-time bandwidth monitoring with protocol breakdown and active connections_

### Login Screen

![Login](docs/screenshots/login-PH.png)
_Secure session-based authentication_

---

## Architecture

```flow
┌─────────────────────────────────────────────────┐
│                  Web Dashboard                  │
│         (HTML/CSS/JavaScript + D3.js)           │
└──────────────────────┬──────────────────────────┘
                       │ REST API (HTTP; keep on loopback or behind TLS)
┌──────────────────────▼──────────────────────────┐
│                NetMonDaemon (C++)               │
│   ┌─────────────────────────────────────────┐   │
│   │  SessionManager (sessions + SQLite)     │   │
│   └─────────────────────────────────────────┘   │
│   ┌─────────────────────────────────────────┐   │
│   │  REST API (cpp-httplib)                 │   │
│   │  • /login, /logout, /metrics            │   │
│   │  • /control/{start,stop,reload}         │   │
│   └─────────────────────────────────────────┘   │
│   ┌─────────────────────────────────────────┐   │
│   │  StatsAggregator (Metrics)              │   │
│   └─────────────────────────────────────────┘   │
│   ┌─────────────────────────────────────────┐   │
│   │  ConnectionTracker (Flow State)         │   │
│   └─────────────────────────────────────────┘   │
│   ┌─────────────────────────────────────────┐   │
│   │  Parser (link-aware IPv4/IPv6 metadata) │   │
│   └─────────────────────────────────────────┘   │
│   ┌─────────────────────────────────────────┐   │
│   │  PcapAdapter (libpcap wrapper)          │   │
│   └─────────────────────────────────────────┘   │
└─────────────────────┬───────────────────────────┘
                      │
              ┌───────▼─────────┐
              │     Network     │
              │     Interface   │
              │   (en0, eth0)   │
              └─────────────────┘
```

See [docs/design.md](docs/design.md) for detailed architecture documentation.

---

## Project Structure

```text
net-net/
├── src/                                # C++ source code
│   ├── core/                           # Core monitoring logic
│   │   ├── Parser.{cpp,h}              # Link-aware IPv4/IPv6 parsing
│   │   ├── ConnectionTracker.{cpp,h}   # Flow tracking
│   │   ├── StatsAggregator.{cpp,h}     # Metrics aggregation
│   │   ├── StatsPersistence.{cpp,h}    # SQLite storage
│   │   ├── SessionManager.{cpp,h}      # Authentication
│   │   └── PacketMeta.h                # Packet metadata structures
│   ├── net/                            # Network adapters
│   │   └── PcapAdapter.{cpp,h}         # libpcap wrapper
│   └── daemon/                         # Daemon implementation
│       ├── Main.cpp                    # Entry point
│       └── NetMonDaemon.{cpp,h}        # Main daemon class
├── www/                                # Web dashboard
│   ├── index.html                      # Dashboard UI
│   ├── style.css                       # Styling
│   └── app.js                          # JavaScript (D3.js + Chart.js)
├── include/net-net/vendor/             # Third-party code
│   ├── bcrypt.{cpp,h}                  # Legacy password compatibility code
│   ├── uuid_gen.{cpp,h}                # Session token generation
│   └── httplib.h                       # Unused historical copy; CMake pins upstream
├── tests/                              # Test suites
│   ├── unit/                           # C++ unit tests (GoogleTest)
│   ├── integration/                    # C++ integration and Python API tests
│   └── fixtures/                       # Test PCAP files
├── docs/                               # Documentation
│   ├── design.md                       # Architecture overview
│   ├── api.md                          # REST API reference
│   ├── EntityRelationshipDataModel.md  # Database schema
│   ├── packetFlowDiagram.md            # Packet processing flow
│   └── securityChecklistReview.md      # Security audit
├── examples/                           # Configuration templates
│   ├── sample-config.yaml              # Development template with env vars
│   └── sample-config.ci.yaml           # Generated development/test config
├── CMakeLists.txt                      # Build configuration
├── Makefile                            # Build wrapper
└── README.md                           # This file
```

---

## Configuration

Configuration is loaded from YAML. The daemon does not expand environment variables; only the Makefile's `config-ci` target runs `envsubst` when generating a development/test config. Do not use the checked-in sample or generated CI config unchanged: replace credentials and secrets, and keep the API on loopback unless protected by a trusted TLS reverse proxy and network controls.

### Interface Settings

```yaml
interface:
    name: "en0" # Set to an interface available on this host
    promiscuous: false
    snaplen: 256 # Limit capture length; increase only for a documented need
    timeout_ms: 1000
    bpf_filter: "" # Empty means no BPF filter
```

### Offline Mode (PCAP Replay)

```yaml
offline:
    file: "/path/to/capture.pcap" # Uncomment to replay PCAP file
```

### API Settings

```yaml
api:
    host: "127.0.0.1" # Keep local unless remote access is protected
    port: 8082
    token: "<unique secret; generate with openssl rand -hex 32>"
    session_expiry: 3600
```

`api.token` is required. The API uses HTTP; TLS must be provided by a trusted reverse proxy before remote access.

### User Credentials and Password Storage

```yaml
users:
    - username: "<configured-user>"
      password: "<stored password hash>"
```

There are no built-in default credentials. If `users` is omitted, session authentication is disabled. The in-tree component named `bcrypt` is legacy compatibility code: plaintext configuration entries are hashed with PBKDF2-HMAC-SHA256, not bcrypt. This is not a new password-storage recommendation; authentication changes require a migration plan.

Never commit plaintext passwords, API tokens, or real credential hashes.

### Connection Tracking

```yaml
tracking:
    idle_timeout: 300 # Remove idle connections after N seconds
    cleanup_interval: 60 # Cleanup check interval
```

### Statistics

```yaml
stats:
    window_size: 60 # Aggregation window (seconds)
    history_depth: 24 # Number of windows to retain
```

### Database

```yaml
database:
    path: "./netnet.db" # Must be writable by the daemon
```

Statistics and session data are stored locally in SQLite. Statistics older than seven days are cleaned up daily; this retention period is currently fixed. Central PostgreSQL storage and authenticated TLS export are roadmap work, not available behavior.

### Logging

```yaml
logging:
    level: "info" # debug, info, warn, error
    format: "json" # json (structured JSON Lines) or text
    file: "" # Empty = stdout
    timestamps: true # Text format only; JSON always includes UTC timestamps
```

JSON log records contain `timestamp`, `level`, `component`, and `message` fields. Passwords, API/session tokens, authorization headers, and packet payloads must not be logged. Packet parsing uses frame data transiently to extract headers; aggregation and persistence retain metadata and counters, not packet payloads.

DNS transaction events include queried names, client/resolver IPs, response codes, answer IPs, TTLs, and response timing. They are sensitive network metadata: completed events remain only in a bounded in-memory buffer (256 newest transactions), are available through the authenticated API, are not written to SQLite or sent remotely, and are cleared on process restart or as older events are evicted. The API has no built-in TLS; retain the default loopback binding or use a TLS-terminating front end before remote access.

---

## REST API

### Authentication Endpoints

#### POST `/login`

Authenticate user and receive session token.

**Request:**

```json
{
    "username": "<configured-user>",
    "password": "<configured-password>"
}
```

**Response:**

```json
{
    "token": "<session-token>",
    "username": "<configured-user>",
    "expires_in": 3600
}
```

#### POST `/logout`

Invalidate session token.

**Headers:**

```http
X-Session-Token: <token>
```

---

### Metrics Endpoints

#### GET `/metrics`

Retrieve current network statistics.

**Headers:**

```http
X-Session-Token: <token>
```

Or use the configured API token:

```http
Authorization: Bearer <api_token>
```

**Response:**

```json
{
    "timestamp": 1732656147000,
    "window_start": 1732656140,
    "total_bytes": 1048576,
    "total_packets": 256,
    "bytes_per_second": 104857,
    "protocol_breakdown": {
        "TCP": 900000,
        "UDP": 148576,
        "OTHER": 0
    },
    "active_flows": [
        {
            "iface": "en0",
            "src_ip": "192.168.1.100",
            "src_port": 54321,
            "dst_ip": "142.250.80.46",
            "dst_port": 443,
            "protocol": "TCP",
            "bytes": 15360,
            "packets": 45,
            "state": "established"
        }
    ]
}
```

---

### Control Endpoints

#### POST `/control/start`

Start packet capture.

#### POST `/control/stop`

Stop packet capture.

#### POST `/control/reload`

Reload configuration file.

**Headers (all control endpoints):**

```http
Authorization: Bearer <api_token>
```

See [docs/api.md](docs/api.md) for complete API documentation.

---

## Testing

### CMake/CTest (recommended)

```bash
cmake --preset dev
cmake --build --preset dev --parallel
ctest --preset dev
```

### Makefile alternatives

```bash
make test-cpp       # C++ tests
make test-python    # Python API tests
make test           # Both
```

### Coverage Reports

```bash
make coverage
make coverage-html
```

CTest includes parser/link-type, tracker, aggregator/persistence, adapter, API, and daemon tests. Tests use synthetic packets or offline PCAP fixtures; the suite does not require privileged live capture.

---

## Security

### Implemented Safeguards

- Session tokens are UUID-based, stored in SQLite, and expire according to configuration.
- Control requests are rate limited.
- Packet parsing bounds-checks supported link, network, extension, and transport headers.
- Packet payloads are not written to historical storage or logs; frames are processed transiently to extract metadata.
- The daemon API speaks HTTP. Use loopback for local access; remote access requires a properly configured TLS reverse proxy and network controls.
- The in-tree component named `bcrypt` is legacy PBKDF2 compatibility code, not bcrypt for password hashing. Do not treat it as a new password-storage design.

### Production Checklist

- [ ] Configure non-default users and a unique API token; do not use the test config unchanged
- [ ] Keep `api.host` on `127.0.0.1` unless remote access is protected by TLS and a firewall
- [ ] Grant only the capture permissions needed; do not run the whole daemon as root
- [ ] Restrict local database access and account for the current fixed seven-day statistics retention
- [ ] Review [`docs/securityChecklistReview.md`](docs/securityChecklistReview.md)

---

## Troubleshooting

### No Metrics/Data Showing

```bash
# Check you're capturing on the right interface
ifconfig | grep -B1 "inet "

# Verify the configured interface and BPF filter; an empty filter captures all traffic
```

### Permission Denied

```bash
# Live capture requires OS/device permission. Grant the minimum required
# permission for libpcap, then run the daemon as an unprivileged user.
# Offline PCAP replay does not require capture privileges.
```

### Port Already in Use

```bash
# Check what's using the port
lsof -i :8082
# If needed, stop only the identified process by its specific PID.
```

### Interface Not Found

```bash
# List available interfaces (macOS)
ifconfig | grep -E "^[a-z]" | cut -d: -f1

# Common interfaces:
# macOS WiFi: en0
# macOS Ethernet: en1
# Linux: eth0, wlan0
# Loopback: lo0 (macOS), lo (Linux)
```

### Dashboard Shows "Connection Refused"

1. Check daemon is running: `ps aux | grep netnet-daemon`
2. Check port: `lsof -i :8082`
3. Verify the dashboard URL, configured `api.host`, and `api.port` agree. For local use, set `api.host: "127.0.0.1"`.

### Session Token Invalid

```bash
# Clear browser localStorage (F12 console)
localStorage.clear()
```

---

## Documentation

- [Architecture & Design](docs/design.md)
- [REST API Reference](docs/api.md)
- [Database Schema](docs/EntityRelationshipDataModel.md)
- [Packet Processing Flow](docs/packetFlowDiagram.md)
- [Security Audit](docs/securityChecklistReview.md)

---

## Development Roadmap

Implemented foundations include live/offline libpcap input, canonical flow tracking, monotonic window scheduling, SQLite history, a session/API layer, and a web dashboard. Current parser support and known limitations are described in [docs/design.md](docs/design.md).

The authenticated `/api/system-health` and `/metrics/openmetrics` endpoints report libpcap capture-stat availability, capture loss, and packet parser/ingest outcomes; these counters are in-memory only. Remaining priorities include Linux release-gate validation and authenticated TLS export to a central PostgreSQL service with a bounded local spool. See [docs/development-roadmap.md](docs/development-roadmap.md) for acceptance criteria and sequencing.

---

## Contributing

Contributions welcome! Please:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit changes (`git commit -m 'Add amazing feature'`)
4. Push to branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

**Before submitting:**

- Run tests: `make test`
- Check formatting: `clang-format -i src/**/*.cpp src/**/*.h`
- Update documentation if needed

---

## License

This project is licensed under the MIT License - see [LICENSE](LICENSE) file for details.

---

## Acknowledgments

- [libpcap](https://www.tcpdump.org/) - Packet capture
- [cpp-httplib](https://github.com/yhirose/cpp-httplib) - HTTP server
- [yaml-cpp](https://github.com/jbeder/yaml-cpp) - YAML parsing
- [nlohmann/json](https://github.com/nlohmann/json) - JSON handling
- [GoogleTest](https://github.com/google/googletest) - Unit testing
- [D3.js](https://d3js.org/) - Data visualization
- [Chart.js](https://www.chartjs.org/) - Pie charts
- [OpenSSL](https://www.openssl.org/) - Cryptographic primitives

---

## Contact

- **GitHub Issues:** [github.com/humanauction/net-net/issues](https://github.com/humanauction/net-net/issues)
- **Email:** [humanauction@gmail.com](mailto:humanauction@gmail.com)
