# nginx-http-webrtc-module

A full-featured NGINX media streaming module based on [`winshining/nginx-http-flv-module`](https://github.com/winshining/nginx-http-flv-module) (originally forked from [`arut/nginx-rtmp-module`](https://github.com/arut/nginx-rtmp-module)).

It preserves **100% backward compatibility** with every directive and feature from `nginx-rtmp-module` and `nginx-http-flv-module` (RTMP, HTTP-FLV, HLS, MPEG-DASH, GOP caching, virtual hosts, recording, relaying, `on_*` HTTP callbacks/redirects, `/stat` XML/JSON, `/control`, `exec`, and `rtmp_auto_push`), while adding **bidirectional WebRTC (WHIP ingest + WHEP egress)** and seamless **`RTMP <-> WebRTC`** bridging.

### Credits

* Igor Sysoev, the creator of [NGINX](https://nginx.org).
* Roman Arutyunyan, creator of [nginx-rtmp-module](https://github.com/arut/nginx-rtmp-module).
* Winshining, creator of [nginx-http-flv-module](https://github.com/winshining/nginx-http-flv-module).
* Contributors — see [AUTHORS](AUTHORS) for details.

---

## Features

* All features provided by [nginx-rtmp-module](https://github.com/arut/nginx-rtmp-module) and [nginx-http-flv-module](https://github.com/winshining/nginx-http-flv-module).
* Feature comparison:

| Features | nginx-http-webrtc-module | nginx-http-flv-module | nginx-rtmp-module | Remarks |
| :-- | :-: | :-: | :-: | :-- |
| **WebRTC Ingest (WHIP, RFC 9725)** | √ | x | x | H.264, **H.265 (HEVC)**, & **AV1** (OBS Studio, browsers, FFmpeg, GStreamer) |
| **WebRTC Egress (WHEP)** | √ | x | x | Ultra-low-latency browser playback (H.264, **H.265**, **AV1**) |
| **Bidirectional `RTMP <-> WebRTC` Bridge** | √ | x | x | Legacy + **Enhanced RTMP (`hvc1`/`av01`)** & `AAC <-> Opus` transcoder |
| **`WebRTC -> WebRTC` Fast-Path** | √ | x | x | Direct RTP forwarding (zero double audio transcoding) |
| **RTCP NACK & Periodic Compound PLI** | √ | x | x | Loss recovery, instant viewer joins, clean HLS/recording keyframes |
| **Multi-App WebRTC & Recording** | √ | x | x | Full `record` + `/control/record/*` support for WHIP streams |
| **WebRTC `on_*` Callbacks & Redirects** | √ | x | x | `on_connect`/`on_publish`/`on_play`/`on_*_done`/`on_update` + `307` passthrough |
| HTTP-FLV (HTTP/1.x for play) | √ | √ | x | HTTPS-FLV, chunked response, & Enhanced FLV (**H.265 `hvc1`**, **AV1 `av01`**) |
| HLS & MPEG-DASH | √ | √ | √ | H.264 & **H.265** MPEG-TS HLS; H.264, **H.265**, & **AV1** MPEG-DASH fMP4 |
| GOP cache | √ | √ | x | Works for HTTP-FLV/RTMP viewers watching RTMP or WHIP streams |
| Virtual Host | √ | √ | x | |
| Omit `listen` directive | √ | √ | Partial | At least one `listen` directive is required |
| Audio-only support for RTMP/HTTP-FLV | √ | √ | Partial | Requires `wait_video off` / `wait_key off` |
| Single-track support for HLS | √ | √ | x | |
| `reuseport` support | √ | √ | x | |
| Timer for access log | √ | √ | x | |
| JSON & XML statistics (`/stat`) | √ | √ | XML only | Reports `rtmp`, `http-flv`, and `webrtc` client protocols |
| Statistics for recordings | √ | √ | x | |
| Timeout for play connections | √ | √ | x | |

---

## Compatibility & Supported Clients

* **NGINX Version**: Verified against **NGINX 1.31.9** for both **static** (`--add-module`) and **dynamic** (`--add-dynamic-module`) compilation. (Dynamic modules require NGINX >= 1.9.11.)
* **Operating Systems**: Linux / WSL2 (recommended), FreeBSD, macOS.
* **Publishers**: [OBS Studio](https://obsproject.com) (WHIP & RTMP), modern WebRTC browsers (Chrome, Firefox, Safari, Edge), [FFmpeg](https://ffmpeg.org), GStreamer.
* **Players**: Any WebRTC browser (WHEP), [mpegts.js](https://github.com/xqq/mpegts.js) >= 1.8.0 (HTTP-FLV including H.265 & AV1) / [flv.js](https://github.com/Bilibili/flv.js), [hls.js](https://github.com/video-dev/hls.js) / Safari (HLS), [dash.js](https://github.com/Dash-Industry-Forum/dash.js) (MPEG-DASH fMP4 for H.264/H.265/AV1), [VLC](https://www.videolan.org) (RTMP & HTTP-FLV), `ffplay`.

---

## Prerequisites & Required Dependencies

Building `nginx-http-webrtc-module` requires `pkg-config`, **OpenSSL**, **`libsrtp2`**, **`libopus`**, and FFmpeg (**`libavcodec`**, **`libswresample`**, **`libavutil`**). `./configure` verifies these packages via `pkg-config` and aborts with install instructions if any are missing.

### Ubuntu / Debian / WSL

```bash
sudo apt-get update && sudo apt-get install -y \
  build-essential pkg-config libpcre2-dev zlib1g-dev libssl-dev \
  libsrtp2-dev libopus-dev libavcodec-dev libswresample-dev libavutil-dev
```

### Fedora / RHEL

```bash
sudo dnf install -y \
  gcc make pkgconf-pkg-config pcre2-devel zlib-devel openssl-devel \
  libsrtp-devel opus-devel ffmpeg-free-devel
```

### Alpine Linux

```bash
apk add build-base pkgconf pcre2-dev zlib-dev openssl-dev libsrtp-dev opus-dev ffmpeg-dev
```

### Arch Linux

```bash
sudo pacman -S base-devel pkgconf pcre2 zlib openssl libsrtp opus ffmpeg
```

### macOS (Homebrew)

```bash
brew install pkg-config pcre2 openssl srtp opus ffmpeg
```

---

## Build

> **Note**: `nginx-http-webrtc-module` includes all functionality from `nginx-rtmp-module` and `nginx-http-flv-module`. **Do not** compile it alongside either of those modules.

Download and extract [NGINX](https://nginx.org) (e.g. `1.31.9`), then run `./configure` from the NGINX source directory.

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

> **Performance Tip**: NGINX defaults to `-O` (`-O1`). Passing `--with-cc-opt="-O2"` (or `-O3 -march=native` on dedicated single-host builds) enables auto-vectorization and inlining across the RTP, H.264/H.265/AV1, and STUN hot loops for ~10–25% lower CPU usage.

For dynamic builds, load the module at the top of `nginx.conf` (before `events {}`):

```nginx
load_module modules/ngx_http_webrtc_module.so;
```

---

## Usage

### Publish

#### via WebRTC (WHIP — RFC 9725)

Both REST path URLs and `flv_live`-style query-parameter URLs are supported:

* REST path: `http://example.com[:port]/whip/<app>/<stream>` (or `/whip/<stream>` when `webrtc_app` is set)
* Query params: `http://example.com[:port]/whip?app=<app>&stream=<stream>[&port=1935]`

In **OBS Studio**:
* **Settings → Stream → Service**: `WHIP`
* **Server**: `http://example.com:8080/whip/live/mystream`
* **Bearer Token**: *(optional, or append `?token=...` query parameters for `on_publish`)*

WHIP ingest automatically bridges **H.264**, **H.265 (HEVC)**, or **AV1** video and Opus audio (`Opus -> AAC`) onto the internal RTMP / Enhanced RTMP bus, so a single WHIP publisher simultaneously feeds **WHEP**, **HTTP-FLV**, **RTMP**, **HLS** (H.264 & H.265), **MPEG-DASH fMP4** (H.264, H.265, & AV1), **Recording**, and **RTMP `push` relays**.

#### via RTMP / Enhanced RTMP

```bash
# Legacy H.264 + AAC
ffmpeg -re -i input.mp4 -c copy -f flv rtmp://example.com[:port]/appname/streamname

# Enhanced RTMP H.265 (HEVC) or AV1 (FFmpeg 6.1+ / OBS Studio 29+)
ffmpeg -re -i input.mp4 -c:v libx265 -x265-params bframes=0 -c:a aac -f flv rtmp://example.com[:port]/appname/streamname
ffmpeg -re -i input.mp4 -c:v libsvtav1 -preset 10 -c:a aac -f flv rtmp://example.com[:port]/appname/streamname
```

> **Tip for `RTMP -> WebRTC`**: Browsers decode WebRTC H.264/H.265 best without B-frames. When publishing over RTMP (e.g. from OBS or FFmpeg) for WHEP playback, configure x264 `tune=zerolatency` or `bframes=0`. You can also control B-frame handling via `webrtc_bframe_mode warn|pass|drop;`.

### Play

#### via WebRTC (WHEP)

* REST path: `http://example.com[:port]/whep/<app>/<stream>`
* Query params: `http://example.com[:port]/whep?app=<app>&stream=<stream>[&port=1935]`

Works seamlessly whether the publisher connected via **WHIP** (direct RTP fast-path) or **RTMP / Enhanced RTMP** (H.264/H.265/AV1 → RTP + `AAC -> Opus` transcoding). WHEP automatically negotiates the active publisher's video codec (or returns HTTP `406 Not Acceptable` if the viewer's SDP offer does not support the stream's codec).

#### via HTTP-FLV

```text
http://example.com[:port]/flv?[port=1935&]app=appname&stream=streamname
```

* When using `ffplay`, quote the URL so the shell does not interpret `&`.
* If a player does not support HTTP chunked encoding, set `chunked_transfer_encoding off;` inside the `flv_live` location.

#### via RTMP

```text
rtmp://example.com[:port]/appname/streamname
```

#### via HLS / MPEG-DASH

```text
http://example.com[:port]/hls/streamname.m3u8
http://example.com[:port]/dash/streamname.mpd
```

---

## Recording, Callbacks (`on_*`), and Redirecting

### Recording

All `ngx_rtmp_record_module` directives (`record all|video|audio|manual`, `record_path`, `record_suffix`, `record_unique`, `record_max_size`, `record_interval`, `on_record_done`) and `/control/record/start|stop` work identically for both **RTMP** and **WHIP** publishers. When recording starts on a WHIP stream, the module immediately sends a compound RTCP `RR + PLI` request to the publisher so an IDR keyframe is captured without delay.

### `on_*` HTTP Callbacks & Redirects

WebRTC sessions execute through the full `ngx_rtmp_notify_module` pipeline:

| Directive | Behavior with WebRTC (WHIP / WHEP) |
| :--- | :--- |
| `on_connect` | Runs on WHIP/WHEP `POST`; `2xx` allows, `4xx/5xx` returns HTTP `403`, `3xx` with `Location: <new_app>` switches application. |
| `on_publish` | Runs on WHIP `POST`; `2xx` returns `201 Created` + SDP answer, `4xx/5xx` returns `403`, `3xx` rewrites stream name (`Location: <name>`), starts RTMP push (`Location: rtmp://...`), or returns HTTP `307 Temporary Redirect` (`Location: http(s)://...` when `webrtc_redirect_passthrough on;`). |
| `on_play` | Runs on WHEP `POST`; same allow (`2xx`), reject (`403`), stream rename (`3xx`), RTMP pull (`rtmp://...`), and HTTP `307` passthrough (`http(s)://...`) semantics. |
| `on_publish_done` / `on_play_done` / `on_done` / `on_disconnect` | Fires when the session ends via `DELETE`, `webrtc_timeout`, DTLS close, or `/control/drop`. |
| `on_record_done` | Fires when a WHIP or RTMP recording closes, with `recorder`, `name`, and `path`. |
| `on_update` | Periodically polls (`notify_update_timeout`, `notify_update_strict`) and tears down the WebRTC session if rejected. |

Callbacks receive `flashver=webrtc-whip 1.0` (WHIP) or `flashver=webrtc-whep 1.0` (WHEP), client IP in `addr`, and all query parameters from the WHIP/WHEP request URL. `notify_method` (`get`/`post`), `notify_relay_redirect`, and `notify_no_resolve` are all honored.

---

## WebRTC Configuration Directives

### `rtmp` / `server` / `application` Context

| Directive | Context | Default | Description |
| :--- | :--- | :--- | :--- |
| `webrtc on\|off;` | `rtmp`, `server`, `application` | `off` | Enable WebRTC ingest and egress for an application. |
| `webrtc_udp_port <port>;` | `rtmp` | `8000` | Base UDP media port. Worker `W` binds `port + W` to prevent cross-worker UDP misrouting. |
| `webrtc_candidate_ip <ip\|hostname\|auto>;` | `rtmp` | `auto` | Public/LAN IPv4 address or DNS hostname (resolved to IPv4 at config load / reload) advertised in the SDP ICE-Lite host candidate. Any explicit IP or hostname overrides and disables `webrtc_stun_server`. |
| `webrtc_stun_server <host[:port]\|stun:host[:port]\|off>;` | `rtmp` | `off` | Optional RFC 5389 UDP STUN server (default port `3478`) used by each worker to discover its NAT-mapped public IP/port from its WebRTC UDP socket and advertise an `srflx` candidate alongside local host candidates. Ignored if `webrtc_candidate_ip` is explicitly set. |
| `webrtc_stun_refresh <time>;` | `rtmp` | `60s` | Periodic STUN refresh interval for detecting ISP IP changes and keeping UDP NAT mappings alive (`0` = startup discovery only). |
| `webrtc_dtls_cert <path>;` | `rtmp` | *(ephemeral)* | Optional PEM certificate for DTLS (auto-generates an ECDSA P-256 cert per worker if omitted). |
| `webrtc_dtls_key <path>;` | `rtmp` | *(ephemeral)* | Optional PEM private key for DTLS. |
| `webrtc_timeout <time>;` | `rtmp` | `15s` | Idle UDP session timeout before auto-closing the stream. |
| `webrtc_nack on\|off;` | `rtmp` | `on` | Enable RFC 4585 RTCP NACK packet-loss retransmission. |
| `webrtc_nack_buffer_size <n>;` | `rtmp` | `512` | Shared per-publisher RTP packet ring buffer size for NACK retransmission (rounded up to the next power of two). |
| `webrtc_max_sessions <n>;` | `rtmp` | `256` | Maximum concurrent WebRTC sessions per worker (`0` = unlimited). |
| `webrtc_audio_transcode on\|off;` | `rtmp`, `server`, `application` | `on` | Enable shared per-stream bidirectional `AAC <-> Opus` transcoding. |
| `webrtc_opus_complexity <0-10>;` | `rtmp`, `server`, `application` | `5` | `libopus` encoder computational complexity (`0` = lowest CPU, `10` = max quality; `5` cuts Opus encoding CPU ~40–60% vs `libopus`'s default `10`). |
| `webrtc_opus_bitrate <bps>;` | `rtmp`, `server`, `application` | `96000` | Target Opus encoder bitrate in bits/sec (`6000`–`510000`) for `RTMP (AAC) -> WebRTC (Opus)` transcoding. |
| `webrtc_bframe_mode warn\|pass\|drop;` | `rtmp`, `server`, `application` | `warn` | Handling of RTMP H.264 / H.265 B-frames (`CompositionTime != 0`). |
| `webrtc_wait_key on\|off;` | `rtmp`, `server`, `application` | `on` | Wait for an IDR keyframe before sending video to newly joined WHEP viewers. |
| `webrtc_keyframe_interval <time>;` | `rtmp`, `server`, `application` | `2s` | Interval for sending compound RTCP `RR + PLI` keyframe requests to WHIP publishers (ensures smooth HLS segments, recording, and quick viewer joins). |

### `http` / `location` Context

| Directive | Context | Default | Description |
| :--- | :--- | :--- | :--- |
| `whip_live on\|off;` | `location` | `off` | Enable WHIP ingest endpoint (`POST`/`PATCH`/`DELETE`/`OPTIONS`). |
| `whep_live on\|off;` | `location` | `off` | Enable WHEP egress endpoint (`POST`/`PATCH`/`DELETE`/`OPTIONS`). |
| `webrtc_app <name>;` | `http`, `server`, `location` | `""` | Default RTMP application name when omitted from the request URL. |
| `webrtc_port <port>;` | `http`, `server`, `location` | `1935` | Target RTMP `server` block port. |
| `webrtc_cors on\|off;` | `http`, `server`, `location` | `on` | Emit WHIP/WHEP CORS headers (`Location`, `ETag`, `Accept-Patch`). |
| `webrtc_cors_origin <origin>;` | `http`, `server`, `location` | `"*"` | Value emitted in `Access-Control-Allow-Origin` when `webrtc_cors` is `on`. |
| `webrtc_redirect_passthrough on\|off;` | `http`, `server`, `location` | `on` | Return HTTP `307` when `on_publish`/`on_play` returns an `http(s)://` `Location`. |

For all existing RTMP, HTTP-FLV, HLS, DASH, GOP cache, record, relay, exec, and stat directives, refer to the original [nginx-rtmp-module directives documentation](https://github.com/arut/nginx-rtmp-module/wiki/Directives).

---

## Example `nginx.conf`

> **Worker Process Note**: Setting `worker_processes 1;` is recommended when using `/stat`, `/control`, and WebRTC on a single UDP port (`webrtc_udp_port`). With multiple workers (`worker_processes N;`), worker `W` listens on UDP `webrtc_udp_port + W`, so ensure all `N` UDP ports are open in your firewall and consider `rtmp_auto_push on;` for cross-worker RTMP distribution.

```nginx
worker_processes  1;

# Required only for dynamic builds (--add-dynamic-module):
# load_module modules/ngx_http_webrtc_module.so;

error_log logs/error.log info;

events {
    worker_connections 4096;
}

http {
    include       mime.types;
    default_type  application/octet-stream;
    keepalive_timeout 65;

    server {
        listen 8080;

        # WebRTC WHIP Ingest (POST /whip/<app>/<stream> or /whip?app=...&stream=...)
        location /whip {
            whip_live on;
            webrtc_app live;
            webrtc_port 1935;
            webrtc_cors on;
            webrtc_redirect_passthrough on;
        }

        # WebRTC WHEP Egress (POST /whep/<app>/<stream> or /whep?app=...&stream=...)
        location /whep {
            whep_live on;
            webrtc_app live;
            webrtc_port 1935;
            webrtc_cors on;
            webrtc_redirect_passthrough on;
        }

        # Backward-compatible HTTP-FLV playback
        location /flv {
            flv_live on;
            chunked_transfer_encoding on;
            add_header 'Access-Control-Allow-Origin' '*';
        }

        # HLS playback
        location /hls {
            types {
                application/vnd.apple.mpegurl m3u8;
                video/mp2t ts;
            }
            root /tmp;
            add_header 'Cache-Control' 'no-cache';
            add_header 'Access-Control-Allow-Origin' '*';
        }

        # MPEG-DASH fMP4 playback (supports H.264, H.265, & AV1)
        location /dash {
            types {
                application/dash+xml mpd;
                video/mp4 m4v;
                audio/mp4 m4a;
            }
            root /tmp;
            add_header 'Cache-Control' 'no-cache';
            add_header 'Access-Control-Allow-Origin' '*';
        }

        # Statistics (JSON or XML)
        location /stat {
            rtmp_stat all;
            rtmp_stat_format json;
            # Restrict access in production:
            # allow 127.0.0.1;
            # deny all;
        }

        # Control API (/control/record/start|stop, /control/drop/*, /control/redirect/*)
        location /control {
            rtmp_control all;
            # Restrict access in production:
            # allow 127.0.0.1;
            # deny all;
        }
    }
}

rtmp {
    out_queue           4096;
    out_cork            8;
    max_streams         128;
    timeout             15s;
    drop_idle_publisher 15s;

    # Global WebRTC media settings
    webrtc_udp_port         8000;
    webrtc_candidate_ip     auto;   # IP, DNS hostname (overrides STUN), or auto
    # webrtc_stun_server    stun:stun.l.google.com:19302;  # Auto-discover public NAT IP/port
    # webrtc_stun_refresh   60s;
    webrtc_timeout          15s;
    webrtc_nack             on;
    webrtc_nack_buffer_size 512;

    server {
        listen 1935;

        application live {
            live on;
            gop_cache on;

            # Enable WebRTC ingest & egress
            webrtc on;
            webrtc_audio_transcode on;
            webrtc_bframe_mode warn;
            webrtc_wait_key on;
            webrtc_keyframe_interval 2s;

            # Simultaneous HLS output (H.264 & H.265 MPEG-TS)
            hls on;
            hls_path /tmp/hls;
            hls_fragment 2s;
            hls_playlist_length 12s;

            # Simultaneous MPEG-DASH fMP4 output (H.264, H.265, & AV1)
            dash on;
            dash_path /tmp/dash;
            dash_fragment 2s;
            dash_playlist_length 12s;

            # Manual recording via /control/record/start & /control/record/stop
            record all manual;
            record_path /tmp/rec;
            record_unique on;

            # Optional auth/redirect webhooks:
            # on_publish http://127.0.0.1:9000/auth/publish;
            # on_play    http://127.0.0.1:9000/auth/play;
            # on_record_done http://127.0.0.1:9000/hooks/record_done;
        }

        application secondary {
            live on;
            gop_cache on;
            webrtc on;
            record all;
            record_path /tmp/rec;
            record_unique on;
        }
    }
}
```

---

## Scalability & Performance Architecture

`nginx-http-webrtc-module` includes built-in, zero-configuration media-plane optimizations for high viewer density:

* **O(1) Session Demux**: 1024-bucket intrusive hash tables keyed by `(ip, port)`, `local_ufrag`, and session `id` (with automatic peer re-indexing on NAT rebinding).
* **Shared Per-Publisher NACK Ring Buffer**: Stores unencrypted RTP payloads once per publisher instead of duplicating per viewer, cutting NACK memory overhead by `N×` and eliminating per-viewer `memcpy`s on fan-out.
* **Batched UDP I/O (`recvmmsg` / `sendmmsg`)**: Batches up to 32 UDP datagrams per syscall on Linux (with `recvfrom`/`sendto` fallback on other OSes) and caps per-tick UDP reads at 256 packets so bursts cannot starve HTTP/RTMP/timers.
* **PLI Keyframe-Storm Coalescing**: Coalesces concurrent viewer PLI requests to at most 1 PLI per 500 ms per publisher.
* **Adaptive UDP Socket Buffers & Single Sweep Timer**: Automatically negotiates 16 MB → 8 MB → 4 MB `SO_RCVBUF`/`SO_SNDBUF` and uses a single cancelable worker sweep timer for idle/pre-SRTP session cleanup.
* **Horizontal Origin → Edge Fan-Out**: Combine `webrtc_redirect_passthrough on;` (HTTP `307` redirects from `on_play`/`on_publish`) with RTMP / Enhanced RTMP `pull`/`push` relays so WHEP viewers connect directly to regional Edge nodes without L4 UDP proxy hops.

---

## Testing Console & Automated Verification

A browser testing console (with OBS WHIP/RTMP helpers, browser WHIP publisher with **H.264 / H.265 / AV1** preference selector, side-by-side **WHEP**, **HTTP-FLV (`mpegts.js@1.8.0`)**, **HLS**, and **MPEG-DASH (`dash.js@4.7.4`)** players, `/control` buttons, and live `/stat` viewer) is included in [`test/webrtc/`](test/webrtc/):

```bash
./test/webrtc/run_test.sh
```

Then open **`http://localhost:8080/`** in your browser.

To run the automated end-to-end verification suite against both the static and dynamic NGINX builds (covering WHIP/WHEP, UDP STUN, H.264/H.265/AV1 negotiation & Enhanced RTMP → DASH/HLS, `on_*` redirects, recording, and security checks):

```bash
python3 test/webrtc/e2e_verify.py
```

---

## Production Security Recommendations

* **Serve WHIP/WHEP over HTTPS**: Always put `/whip` and `/whep` behind TLS (`listen 443 ssl;`) in production so SDP credentials (`ice-ufrag`, `ice-pwd`, DTLS fingerprints) and bearer tokens cannot be intercepted in transit.
* **Authenticate Publishers & Viewers**: Configure `on_publish` / `on_play` (or NGINX `auth_request`) and rate-limiting (`limit_req_zone`) on `/whip` and `/whep`. Session `DELETE`/`PATCH` requests automatically enforce `Authorization` header binding (SHA-256 hash match) or client IP match.
* **Lock Down `/control` and `/stat`**: Restrict `/control` and `/stat` to internal/admin networks (`allow 127.0.0.1; deny all;`) or strong authentication — never expose `rtmp_control all;` publicly.
* **Restrict CORS Origins**: `webrtc_cors_origin` defaults to `*` for convenience. For restricted production deployments, set `webrtc_cors_origin https://app.example.com;` (or `webrtc_cors off;`).
* **Firewall UDP Ports & NAT**: Only open `webrtc_udp_port` (through `webrtc_udp_port + worker_processes - 1`) for UDP traffic. When behind 1:1 NAT, Full-Cone NAT, or port-forwarded NAT with a dynamic ISP IP, set `webrtc_candidate_ip auto;` with `webrtc_stun_server stun:stun.l.google.com:19302;` (or set `webrtc_candidate_ip` explicitly to a static public IP or DNS hostname to override STUN). Note that because the server uses `a=ice-lite`, Symmetric or Port-Restricted Cone NATs without port forwarding still require UDP port forwarding or a TURN relay.
