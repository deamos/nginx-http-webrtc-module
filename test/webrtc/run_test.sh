#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
NGX_BIN="${1:-$REPO_DIR/.build/inst-static/sbin/nginx}"
WORK_DIR="/tmp/nginx-webrtc-test"

mkdir -p "$WORK_DIR/logs" /tmp/nginx-webrtc-rec/secondary /tmp/nginx-webrtc-hls /tmp/nginx-webrtc-dash

sed "s|TEST_WEBROOT_PATH|$REPO_DIR/test/webrtc|g" \
    "$REPO_DIR/test/webrtc/nginx.conf" > "$WORK_DIR/nginx.conf"

if [ -f "$WORK_DIR/logs/nginx.pid" ]; then
    "$NGX_BIN" -p "$WORK_DIR" -c "$WORK_DIR/nginx.conf" -s quit 2>/dev/null || true
    sleep 1
fi

"$NGX_BIN" -p "$WORK_DIR" -c "$WORK_DIR/nginx.conf" -t
"$NGX_BIN" -p "$WORK_DIR" -c "$WORK_DIR/nginx.conf"

echo "nginx-http-webrtc-module test server started!"
echo "  OBS & Browser Test Console: http://localhost:8080/"
echo "  OBS WHIP URL:               http://localhost:8080/whip/live/test"
echo "  OBS RTMP URL:               rtmp://localhost:1935/live (key: test)"
echo "  WHEP URL:                   http://localhost:8080/whep/live/test"
echo "  HTTP-FLV URL:               http://localhost:8080/flv?app=live&stream=test"
echo "  HLS URL:                    http://localhost:8080/hls/test.m3u8"
echo "  JSON Stats:                 http://localhost:8080/stat"
echo ""
echo "To stop: $NGX_BIN -p $WORK_DIR -c $WORK_DIR/nginx.conf -s quit"
