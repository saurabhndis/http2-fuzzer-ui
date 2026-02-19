# HTTP/2 Fuzzer

A command-line interface (CLI) tool for fuzzing HTTP/2 implementations, designed to identify vulnerabilities and robustness issues. This tool can act as both an HTTP/2 client (sending fuzzed requests to a target server) and a simple HTTP/2 server (for testing HTTP/2 clients).

## Features

- **TLS/ALPN Fuzzing:** Test how target servers handle various TLS versions (1.2, 1.3) and Application-Layer Protocol Negotiation (ALPN) values, including incorrect or missing ones.
- **CVE Fuzzing:** Implement specific fuzzing scenarios based on known HTTP/2 vulnerabilities, such as:
    -   **Rapid Reset Attack (CVE-2023-44487):** Sends a rapid succession of `HEADERS` and `RST_STREAM` frames to test for Denial-of-Service.
    -   **CONTINUATION Flood:** Sends a malformed sequence of `HEADERS` and `CONTINUATION` frames without proper termination.
- **General Frame Fuzzing:** Generate valid HTTP/2 frames (e.g., PING, SETTINGS) and apply random mutations (bit flips, byte changes, invalid lengths, types, flags, stream IDs) to them before sending.
- **Simple HTTP/2 Server:** Start a basic HTTP/2 server that responds to requests, useful for local testing or as a target for client fuzzing.
- **Reporting:** Provides a summary of fuzzing campaigns, highlighting successful tests, anomalies, and detected crashes.

## Installation

1.  Navigate to the `http2-fuzzer-core` directory:
    ```bash
    cd http2-fuzzer-core
    ```
2.  Install the Node.js dependencies:
    ```bash
    npm install
    ```

## Usage

The tool has two main commands: `server` and `client`.

### Starting the Fuzzer Server

You can start a simple HTTP/2 server for testing purposes. This server will use self-signed TLS certificates.

```bash
node cli.js server [port]
```

-   `[port]`: (Optional) The port for the server to listen on. Defaults to `8443`.

**Example:**
```bash
node cli.js server 8443
```
Press `Ctrl+C` to stop the server.

### Running Fuzzing Campaigns (Client Mode)

To run fuzzing campaigns against a target HTTP/2 server:

```bash
node cli.js client <host> [port] [options]
```

-   `<host>`: The target host (e.g., `localhost`, `example.com`).
-   `[port]`: (Optional) The target port. Defaults to `8443`.

**Options:**

-   `--tls-fuzz`, `-t`: Run TLS/ALPN fuzzing scenarios.
-   `--cve-fuzz`, `-c`: Run known HTTP/2 CVE fuzzing scenarios (e.g., Rapid Reset, Continuation Flood).
-   `--general-fuzz`, `-g`: Run general HTTP/2 frame mutation fuzzing.
-   `--rapid-reset-count <number>`: Number of `RST_STREAM` frames for Rapid Reset Attack. Defaults to `1000`.
-   `--continuation-count <number>`: Number of `CONTINUATION` frames for Continuation Flood. Defaults to `100`.
-   `--general-fuzz-count <number>`: Number of fuzzed frames to send in general fuzzing. Defaults to `100`.

**Note:** At least one fuzzing type (`--tls-fuzz`, `--cve-fuzz`, or `--general-fuzz`) must be specified.

**Examples:**

1.  **Run all fuzzing scenarios against `localhost:8443`:**
    ```bash
    node cli.js client localhost 8443 -t -c -g
    ```

2.  **Run only CVE fuzzing against `example.com` on port `443`:**
    ```bash
    node cli.js client example.com 443 --cve-fuzz
    ```

3.  **Run general fuzzing with 500 frames against `127.0.0.1`:**
    ```bash
    node cli.js client 127.0.0.1 --general-fuzz --general-fuzz-count 500
    ```

## Project Structure

```
http2-fuzzer-core/
├── cli.js                # Main command-line interface
├── package.json          # Project dependencies and scripts
└── lib/
    ├── http2_client.js   # HTTP/2 client capable of sending high-level requests and raw bytes over TLS
    ├── http2_server.js   # Simple HTTP/2 server for testing
    ├── tls_utils.js      # Utilities for generating self-signed TLS certificates
    ├── frame_generator.js# Functions to generate raw HTTP/2 frames (buffers)
    ├── fuzz_mutator.js   # Functions to apply mutations to raw HTTP/2 frames
    ├── cve_scenarios.js  # Implementations of known HTTP/2 CVE fuzzing scenarios
    ├── tls_fuzzer.js     # Functions to fuzz TLS versions and ALPN parameters
    └── reporter.js       # Collects and reports fuzzing results, anomalies, and crashes
```

## Contributing

Contributions are welcome! Please refer to the existing code for style and conventions.

## License

MIT
