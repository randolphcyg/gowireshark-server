# gowireshark-server

HTTP service layer built on top of `gowireshark` and `gocapture`.

- `gowireshark` provides libwireshark-backed dissection.
- `gocapture` provides realtime packet sources such as libpcap and DPDK.
- This repository owns HTTP, auth, upload, export, realtime streaming, and deployment concerns.

## Docker run

Build the image:

```bash
./build.sh --version test --no-save
```

Build an image for a common Ubuntu x86_64 server:

```bash
./build.sh --version test --ubuntu
```

Build for Ubuntu ARM64:

```bash
./build.sh --version test --ubuntu-arm64
```

Run a single container:

```bash
docker run --rm -d --name gowireshark-server \
  -e AUTH_TOKEN=test-token \
  -e PCAP_BASE_DIR=/app/pcaps \
  -v ./pcaps:/app/pcaps:ro \
  -p 8090:8090 \
  gowireshark:latest
```

Smoke test:

```bash
curl -sS http://127.0.0.1:8090/health

curl -sS -H "Authorization: Bearer test-token" \
  http://127.0.0.1:8090/api/v1/version
```

Paged frame read example:

```bash
curl -sS -X POST "http://127.0.0.1:8090/api/v1/dissect/frames/page" \
  -H "Authorization: Bearer test-token" \
  -H "Content-Type: application/json" \
  -d '{"filepath":"/app/pcaps/test.pcap","page":2,"size":5}' | jq
```

Stop the container:

```bash
docker rm -f gowireshark-server
```

## Docker Compose

Run with nginx reverse proxy:

```bash
export AUTH_TOKEN=test-token
docker compose up -d
docker compose logs -f
```

Compose exposes nginx on `18090`. The same paged read test through nginx:

```bash
curl -sS -X POST "http://127.0.0.1:18090/api/v1/dissect/frames/page" \
  -H "Authorization: Bearer test-token" \
  -H "Content-Type: application/json" \
  -d '{"filepath":"/app/pcaps/test.pcap","page":2,"size":5}' | jq
```

Shutdown:

```bash
docker compose down
```

The compose template is intentionally single-replica. Do not enable multi-replica nginx load balancing in this version: live capture sessions and offline session caches are currently process-local and are not shared across containers.

## Realtime capture backends

`backend` defaults to `libpcap`, preserving the original request shape:

```json
{
  "interface": "en0",
  "filter": "tcp",
  "packetCount": 100
}
```

To use DPDK, provide the backend-specific block instead of an interface name:

```json
{
  "backend": "dpdk",
  "packetCount": 100,
  "dpdk": {
    "ealArgs": ["gowireshark-server", "-l", "0-1", "-n", "4"],
    "portId": 0,
    "queueIds": [0, 1],
    "pollIntervalMs": 0
  }
}
```

- `GET /api/v1/interfaces` lists libpcap interfaces.
- `GET /api/v1/interfaces?backend=dpdk` lists DPDK ports using `DPDK_EAL_ARGS` when request-specific EAL args are not supplied.
- DPDK filters are not exposed yet; filtering remains a libpcap-only request field for now.
- Live DPDK sessions are keyed as `dpdk:<port>:<queues>` and can be stopped with the same DPDK config block used at start.
