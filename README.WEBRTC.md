# nginx-http-webrtc-module

An NGINX streaming media module based on [`winshining/nginx-http-flv-module`](https://github.com/winshining/nginx-http-flv-module) that preserves **100% backward compatibility** with all original RTMP, HTTP-FLV, HLS, MPEG-DASH, recording, redirecting, relaying, statistics, and control directives while adding **bidirectional WebRTC (WHIP ingest + WHEP egress)** and seamless **`RTMP <-> WebRTC`** bridging.

## Features

- **100% Backward Compatible**: Every existing directive and feature from `nginx-rtmp-module` and `nginx-http-flv-module` continues to work unchanged.
- **Bidirectional WebRTC**:
  - **WHIP (RFC 9725)** ingest (`whip_live on;`) — works natively with **OBS Studio**, browsers, FFmpeg, and GStreamer.
  - **WHEP** egress (`whep_live on;`) — ultra-low-latency browser playback.
  - Supports both query-parameter URLs (`/whip?app=live&stream=test`) and REST path URLs (`/whip/live/test`).
- **RTMP <-> WebRTC Bridging**:
  - `RTMP -> WebRTC` (with simultaneous HTTP-FLV, HLS, DASH, RTMP, and recording).
  - `WebRTC -> RTMP` (with simultaneous HTTP-FLV, HLS, DASH, RTMP `push` relay, and recording).
  - `WebRTC -> WebRTC` direct RTP fast-path (zero double audio transcoding + RTCP PLI keyframe forwarding).
- **Multiple Applications & Virtual Hosts**: Full `rtmp { server { application <name> { ... } } }` isolation with per-application `webrtc on|off;` and media policies.
- **Recording**: All `ngx_rtmp_record_module` directives (`record all|video|audio|manual`, `record_path`, `on_record_done`, `/control/record/start|stop`) work identically for both RTMP and WebRTC publishers.
- **Redirecting & Auth Callbacks**:
  - Full compatibility with `on_connect`, `on_publish`, and `on_play` (`200` allow, `4xx/5xx` reject, `3xx` internal stream/app rewrite, and `notify_relay_redirect` RTMP push/pull).
  - Optional HTTP `307 Temporary Redirect` passthrough (`webrtc_redirect_passthrough on;`) when an auth callback returns an `http://` or `https://` `Location` header.
- **Required Media & Crypto Libraries**:
  - Links standard distro packages via `pkg-config`: **OpenSSL**, **`libsrtp2`**, **`libopus`**, and FFmpeg (**`libavcodec`**, **`libswresample`**, **`libavutil`**) so full SRTP (AEAD-AES-128-GCM / AES-CM-128-HMAC-SHA1-80) and bidirectional `AAC <-> Opus` audio transcoding are always available.
  - Verified on **NGINX 1.31.9** for both **static** (`--add-module`) and **dynamic** (`--add-dynamic-module`) compilation.

---

## Compilation (NGINX 1.31.9+)

### Required Dependencies

**Ubuntu / Debian / WSL:**
```bash
sudo apt-get update && sudo apt-get install -y \
  build-essential pkg-config libpcre2-dev zlib1g-dev libssl-dev \
  libsrtp2-dev libopus-dev libavcodec-dev libswresample-dev libavutil-dev
```

**Fedora / RHEL:**
```bash
sudo dnf install -y gcc make pkgconf-pkg-config pcre2-devel zlib-devel openssl-devel \
  libsrtp-devel opus-devel ffmpeg-free-devel
```

**Alpine:**
```bash
apk add build-base pkgconf pcre2-dev zlib-dev openssl-dev libsrtp-dev opus-dev ffmpeg-dev
```

**Arch Linux:**
```bash
sudo pacman -S base-devel pkgconf pcre2 zlib openssl libsrtp opus ffmpeg
```

**macOS (Homebrew):**
```bash
brew install pkg-config pcre2 openssl srtp opus ffmpeg
```

### Static Module Build (`--add-module`)

```bash
curl -fSLO https://nginx.org/download/nginx-1.31.9.tar.gz
tar -xzf nginx-1.31.9.tar.gz
cd nginx-1.31.9

./configure \
  --with-cc-opt="-O2" \
  --with-http_ssl_module \
  --with-threads \
  --add-module=/path/to/nginx-http-webrtc-module

make -j$(nproc)
sudo make install
```

### Dynamic Module Build (`--add-dynamic-module`)

```bash
./configure \
  --with-cc-opt="-O2" \
  --with-http_ssl_module \
  --with-threads \
  --add-dynamic-module=/path/to/nginx-http-webrtc-module

make -j$(nproc)
sudo make install
```

Then add at the top of `nginx.conf`:

```nginx
load_module modules/ngx_http_webrtc_module.so;
```

---

## WebRTC Configuration Directives

### `rtmp` / `server` / `application` Context

| Directive | Context | Default | Description |
|---|---|---|---|
| `webrtc on\|off;` | `rtmp`, `server`, `application` | `off` | Enable WebRTC ingest/egress for an application. |
| `webrtc_udp_port <port>;` | `rtmp` | `8000` | Base UDP media port. Worker `W` binds `port + W` (ensures zero cross-worker UDP misrouting). |
| `webrtc_candidate_ip <ip\|hostname\|auto>;` | `rtmp` | `auto` | Public/LAN IPv4 address or DNS hostname (resolved to IPv4 at config load) advertised in SDP ICE-Lite host candidate. Setting an explicit IP or hostname overrides `webrtc_stun_server`. |
| `webrtc_stun_server <host[:port]\|stun:host[:port]\|off>;` | `rtmp` | `off` | Optional RFC 5389 UDP STUN server (default port `3478`) to auto-discover each worker's NAT-mapped public IP/port and advertise an `srflx` candidate (active when `webrtc_candidate_ip` is `auto`/unset). |
| `webrtc_stun_refresh <time>;` | `rtmp` | `60s` | Periodic STUN refresh interval to detect ISP IP changes and keep NAT pinholes open (`0` = startup only). |
| `webrtc_dtls_cert <path>;` | `rtmp` | *(ephemeral)* | Optional PEM certificate for DTLS (auto-generates ECDSA P-256 cert per worker if unset). |
| `webrtc_dtls_key <path>;` | `rtmp` | *(ephemeral)* | Optional PEM private key for DTLS. |
| `webrtc_timeout <time>;` | `rtmp` | `15s` | Idle UDP session timeout before auto-closing the stream. |
| `webrtc_nack on\|off;` | `rtmp` | `on` | Enable RFC 4585 RTCP NACK packet loss retransmission. |
| `webrtc_nack_buffer_size <n>;` | `rtmp` | `512` | Shared per-publisher RTP packets cached for NACK retransmission (rounded up to power of two). |
| `webrtc_max_sessions <n>;` | `rtmp` | `256` | Maximum concurrent WebRTC sessions per worker (`0` = unlimited). |
| `webrtc_audio_transcode on\|off;` | `rtmp`, `server`, `application` | `on` | Enable shared per-stream `AAC <-> Opus` transcoding. |
| `webrtc_opus_complexity <0-10>;` | `rtmp`, `server`, `application` | `5` | `libopus` encoder complexity (`0` = lowest CPU, `10` = max quality). |
| `webrtc_opus_bitrate <bps>;` | `rtmp`, `server`, `application` | `96000` | Target Opus encoder bitrate in bits/sec (`6000`–`510000`) for `RTMP (AAC) -> WebRTC (Opus)`. |
| `webrtc_bframe_mode warn\|pass\|drop;` | `rtmp`, `server`, `application` | `warn` | Handling of RTMP H.264 B-frames (`CompositionTime != 0`). |
| `webrtc_wait_key on\|off;` | `rtmp`, `server`, `application` | `on` | Wait for an IDR keyframe before starting video egress to new WHEP viewers. |
| `webrtc_keyframe_interval <time>;` | `rtmp`, `server`, `application` | `2s` | Interval for compound RTCP `RR + PLI` keyframe requests to WHIP publishers (ensures smooth HLS splits, recording, and fast viewer joins). |

### `http` / `location` Context

| Directive | Context | Default | Description |
|---|---|---|---|
| `whip_live on\|off;` | `location` | `off` | Enable WHIP ingest endpoint (`POST`/`PATCH`/`DELETE`/`OPTIONS`). |
| `whep_live on\|off;` | `location` | `off` | Enable WHEP egress endpoint (`POST`/`PATCH`/`DELETE`/`OPTIONS`). |
| `webrtc_app <name>;` | `http`, `server`, `location` | `""` | Default RTMP application name if omitted from the request URL. |
| `webrtc_port <port>;` | `http`, `server`, `location` | `1935` | Target RTMP server block port. |
| `webrtc_cors on\|off;` | `http`, `server`, `location` | `on` | Automatically emit WHIP/WHEP CORS headers (`Location`, `ETag`, `Accept-Patch`). |
| `webrtc_cors_origin <origin>;` | `http`, `server`, `location` | `"*"` | Value emitted in `Access-Control-Allow-Origin` when `webrtc_cors` is `on`. |
| `webrtc_redirect_passthrough on\|off;` | `http`, `server`, `location` | `on` | Forward external `http(s)://` `Location` headers from `on_publish`/`on_play` as HTTP `307`. |

---

## Testing with OBS Studio & Browser Test Console

A ready-to-run test setup is included in `test/webrtc/`:

```bash
./test/webrtc/run_test.sh
```

Then open **`http://localhost:8080/`** in your browser to test:
- **OBS WHIP Ingest**: Settings → Stream → Service: `WHIP`, Server: `http://localhost:8080/whip/live/test`
- **OBS RTMP Ingest**: Settings → Stream → Server: `rtmp://localhost:1935/live`, Stream Key: `test` *(recommend x264 `zerolatency` / `bframes=0` for RTMP → WebRTC)*
- **Browser WHIP Publish**: Synthetic test pattern + 440Hz tone, Webcam/Mic, or Screen Share
- **Simultaneous Playback**: WebRTC (WHEP), HTTP-FLV, and HLS side-by-side
- **Control & Recording**: One-click `/control/record/start`, `/control/record/stop`, `/control/drop/publisher`, `/control/redirect/publisher`, and live JSON `/stat` inspector.

### Automated Verification Suite

```bash
python3 test/webrtc/e2e_verify.py
```
