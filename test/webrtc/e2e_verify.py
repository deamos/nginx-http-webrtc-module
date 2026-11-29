#!/usr/bin/env python3
"""
End-to-end verification suite for nginx-http-webrtc-module (NGINX 1.31.9):
  - Verifies both static (--add-module) and dynamic (--add-dynamic-module) builds
  - Verifies backward compatibility: RTMP ingest, HTTP-FLV, HLS, /stat, /control, recording
  - Verifies multi-application routing (live & secondary)
  - Verifies WHIP & WHEP HTTP signaling (OPTIONS/POST/PATCH/DELETE), SDP answer structure
  - Verifies real UDP ICE-Lite STUN Binding Request/Response with MESSAGE-INTEGRITY & FINGERPRINT
  - Verifies async on_publish / on_play auth: 200 allow, 403 deny, 302 stream rewrite, 307 external redirect
  - Verifies OBS & Browser test console page at GET /
"""

import hashlib
import hmac
import http.server
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zlib

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
STATIC_NGX = os.path.join(REPO, ".build", "inst-static", "sbin", "nginx")
DYNAMIC_NGX = os.path.join(REPO, ".build", "inst-dynamic", "sbin", "nginx")
DYNAMIC_SO = os.path.join(REPO, ".build", "inst-dynamic", "modules", "ngx_http_webrtc_module.so")
WEBROOT = os.path.join(REPO, "test", "webrtc")

SAMPLE_OFFER_SDP = (
    "v=0\r\n"
    "o=- 4611731400430051336 2 IN IP4 127.0.0.1\r\n"
    "s=-\r\n"
    "t=0 0\r\n"
    "a=group:BUNDLE 0 1\r\n"
    "m=video 9 UDP/TLS/RTP/SAVPF 96 97\r\n"
    "c=IN IP4 0.0.0.0\r\n"
    "a=rtcp:9 IN IP4 0.0.0.0\r\n"
    "a=ice-ufrag:testufrag\r\n"
    "a=ice-pwd:testpassword123456789012\r\n"
    "a=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r\n"
    "a=setup:actpass\r\n"
    "a=mid:0\r\n"
    "a=sendonly\r\n"
    "a=rtcp-mux\r\n"
    "a=rtpmap:96 H264/90000\r\n"
    "a=fmtp:96 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f\r\n"
    "a=rtcp-fb:96 nack\r\n"
    "a=rtcp-fb:96 nack pli\r\n"
    "a=rtpmap:97 rtx/90000\r\n"
    "a=fmtp:97 apt=96\r\n"
    "a=ssrc:11223344 cname:test\r\n"
    "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
    "c=IN IP4 0.0.0.0\r\n"
    "a=ice-ufrag:testufrag\r\n"
    "a=ice-pwd:testpassword123456789012\r\n"
    "a=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r\n"
    "a=setup:actpass\r\n"
    "a=mid:1\r\n"
    "a=sendonly\r\n"
    "a=rtcp-mux\r\n"
    "a=rtpmap:111 opus/48000/2\r\n"
    "a=ssrc:55667788 cname:test\r\n"
)


class AuthNotifyHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        params = dict(p.split("=", 1) for p in body.split("&") if "=" in p)
        name = params.get("name", "")

        if name == "deny_me":
            self.send_response(403)
            self.end_headers()
        elif name == "rewrite_me":
            self.send_response(302)
            self.send_header("Location", "rewritten_target")
            self.end_headers()
        elif name == "external_redirect":
            self.send_response(302)
            self.send_header("Location", "https://edge2.example.com/whep/authapp/external_redirect")
            self.end_headers()
        else:
            self.send_response(200)
            self.end_headers()


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


opener = urllib.request.build_opener(NoRedirectHandler())


def http_req(method, url, body=None, headers=None):
    data = body.encode("utf-8") if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with opener.open(req, timeout=8) as r:
            return r.status, dict(r.headers), r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", errors="replace")


def build_stun_binding_request(server_ufrag, client_ufrag, server_pwd):
    txn_id = os.urandom(12)
    username = f"{server_ufrag}:{client_ufrag}".encode("ascii")
    pad = (4 - (len(username) % 4)) % 4
    attrs = struct.pack("!HH", 0x0006, len(username)) + username + (b"\x00" * pad)

    # MESSAGE-INTEGRITY (24 bytes)
    hdr_mi = struct.pack("!HHI12s", 0x0001, len(attrs) + 24, 0x2112A442, txn_id)
    mi_digest = hmac.new(server_pwd.encode("ascii"), hdr_mi + attrs, hashlib.sha1).digest()
    attrs += struct.pack("!HH", 0x0008, 20) + mi_digest

    # FINGERPRINT (8 bytes)
    hdr_fp = struct.pack("!HHI12s", 0x0001, len(attrs) + 8, 0x2112A442, txn_id)
    crc = (zlib.crc32(hdr_fp + attrs) ^ 0x5354554E) & 0xFFFFFFFF
    attrs += struct.pack("!HHI", 0x8028, 4, crc)

    return hdr_fp + attrs, txn_id


def write_test_conf(work_dir, load_module_line, rtmp_port, http_port, udp_port, auth_port):
    rec_dir = os.path.join(work_dir, "rec")
    hls_dir = os.path.join(work_dir, "hls")
    dash_dir = os.path.join(work_dir, "dash")
    os.makedirs(rec_dir, exist_ok=True)
    os.makedirs(os.path.join(rec_dir, "secondary"), exist_ok=True)
    os.makedirs(hls_dir, exist_ok=True)
    os.makedirs(dash_dir, exist_ok=True)
    os.makedirs(os.path.join(work_dir, "logs"), exist_ok=True)

    conf = f"""
{load_module_line}
worker_processes 1;
error_log logs/error.log info;
pid logs/nginx.pid;

events {{
    worker_connections 1024;
}}

rtmp {{
    webrtc_udp_port {udp_port};
    webrtc_candidate_ip 127.0.0.1;
    webrtc_timeout 15s;
    webrtc_nack on;

    server {{
        listen {rtmp_port};
        chunk_size 4096;

        application live {{
            live on;
            gop_cache on;
            webrtc on;
            record all manual;
            record_path {rec_dir};
            record_unique on;
            hls on;
            hls_path {hls_dir};
            hls_fragment 1s;
            hls_playlist_length 6s;
            dash on;
            dash_path {dash_dir};
            dash_fragment 1s;
            dash_playlist_length 6s;
        }}

        application secondary {{
            live on;
            gop_cache on;
            webrtc on;
            record all;
            record_path {rec_dir}/secondary;
            record_unique on;
        }}

        application authapp {{
            live on;
            webrtc on;
            on_publish http://127.0.0.1:{auth_port}/on_publish;
            on_play http://127.0.0.1:{auth_port}/on_play;
        }}
    }}
}}

http {{
    default_type application/octet-stream;
    server {{
        listen {http_port};
        server_name localhost;

        location / {{
            root {WEBROOT};
            index index.html;
        }}
        location /whip {{
            whip_live on;
            webrtc_port {rtmp_port};
            webrtc_cors on;
            webrtc_redirect_passthrough on;
        }}
        location /whep {{
            whep_live on;
            webrtc_port {rtmp_port};
            webrtc_cors on;
            webrtc_redirect_passthrough on;
        }}
        location /flv {{
            flv_live on;
            chunked_transfer_encoding on;
        }}
        location /hls {{
            alias {hls_dir};
        }}
        location /dash {{
            alias {dash_dir};
        }}
        location /stat {{
            rtmp_stat all;
            rtmp_stat_format json;
        }}
        location /stat.xml {{
            rtmp_stat all;
            rtmp_stat_format xml;
        }}
        location /control {{
            rtmp_control all;
        }}
    }}
}}
"""
    conf_path = os.path.join(work_dir, "nginx.conf")
    with open(conf_path, "w") as f:
        f.write(conf)
    return conf_path, rec_dir, hls_dir, dash_dir


def run_suite_for_binary(label, ngx_bin, load_module_line, base_port):
    print(f"\n========== TESTING {label} ==========")
    rtmp_port = base_port
    http_port = base_port + 1
    udp_port = base_port + 2
    auth_port = base_port + 3

    auth_srv = http.server.HTTPServer(("127.0.0.1", auth_port), AuthNotifyHandler)
    auth_thread = threading.Thread(target=auth_srv.serve_forever, daemon=True)
    auth_thread.start()

    work_dir = tempfile.mkdtemp(prefix=f"ngx_webrtc_{label.lower()}_")
    conf_path, rec_dir, hls_dir, dash_dir = write_test_conf(
        work_dir, load_module_line, rtmp_port, http_port, udp_port, auth_port
    )

    ff_proc = None
    try:
        # 1. Config test & start
        subprocess.run([ngx_bin, "-p", work_dir, "-c", conf_path, "-t"], check=True)
        subprocess.run([ngx_bin, "-p", work_dir, "-c", conf_path], check=True)
        time.sleep(0.5)
        print(f"  [PASS] {label} nginx -t & startup")

        base_url = f"http://127.0.0.1:{http_port}"

        # 2. Test Console HTML
        st, hdrs, body = http_req("GET", f"{base_url}/")
        assert st == 200 and "nginx-http-webrtc-module" in body, f"Index failed: {st}"
        print("  [PASS] Test console page GET /")

        # 3. CORS preflight OPTIONS
        st, hdrs, _ = http_req("OPTIONS", f"{base_url}/whip/live/test")
        assert st == 204, f"OPTIONS failed: {st}"
        hdrs_lc = {k.lower(): v for k, v in hdrs.items()}
        assert "location" in hdrs_lc.get("access-control-expose-headers", "").lower()
        print("  [PASS] WHIP/WHEP CORS preflight OPTIONS")

        # 4. WHIP POST + SDP Answer + STUN ICE-Lite UDP + /stat + DELETE
        st, hdrs, sdp_ans = http_req(
            "POST", f"{base_url}/whip/live/whip_demo",
            body=SAMPLE_OFFER_SDP,
            headers={"Content-Type": "application/sdp"},
        )
        assert st == 201, f"WHIP POST failed: {st} {sdp_ans}"
        hdrs_lc = {k.lower(): v for k, v in hdrs.items()}
        whip_loc = hdrs_lc["location"]
        assert "a=ice-lite" in sdp_ans and f"127.0.0.1 {udp_port} typ host" in sdp_ans, sdp_ans

        ufrag_m = re.search(r"a=ice-ufrag:(\S+)", sdp_ans)
        pwd_m = re.search(r"a=ice-pwd:(\S+)", sdp_ans)
        assert ufrag_m and pwd_m, "SDP answer missing ice-ufrag/ice-pwd"
        srv_ufrag, srv_pwd = ufrag_m.group(1), pwd_m.group(1)

        # Send real RFC 5389 STUN Binding Request over UDP
        # First verify unauthenticated STUN (missing MESSAGE-INTEGRITY) & wrong remote_ufrag are dropped
        bad_uname = f"{srv_ufrag}:testufrag".encode("ascii")
        bad_pad = (4 - (len(bad_uname) % 4)) % 4
        bad_attrs = struct.pack("!HH", 0x0006, len(bad_uname)) + bad_uname + (b"\x00" * bad_pad)
        no_mi_pkt = struct.pack("!HHI12s", 0x0001, len(bad_attrs), 0x2112A442, os.urandom(12)) + bad_attrs
        wrong_ufrag_pkt, _ = build_stun_binding_request(srv_ufrag, "wrongufrag", srv_pwd)

        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_sock.settimeout(0.25)
        for bad_pkt in (no_mi_pkt, wrong_ufrag_pkt):
            udp_sock.sendto(bad_pkt, ("127.0.0.1", udp_port))
            try:
                udp_sock.recvfrom(2048)
                raise AssertionError("Server responded to invalid STUN request!")
            except socket.timeout:
                pass

        udp_sock.settimeout(3.0)
        stun_req, txn_id = build_stun_binding_request(srv_ufrag, "testufrag", srv_pwd)
        udp_sock.sendto(stun_req, ("127.0.0.1", udp_port))
        stun_resp, _ = udp_sock.recvfrom(2048)
        udp_sock.close()
        resp_type, resp_len, resp_cookie, resp_txn = struct.unpack("!HHI12s", stun_resp[:20])
        assert resp_type == 0x0101 and resp_cookie == 0x2112A442 and resp_txn == txn_id
        print("  [PASS] WHIP SDP Answer (201) + real UDP STUN ICE-Lite handshake (+ spoofed STUN rejected)")

        # Verify PATCH trickle-ICE & /stat shows protocol="webrtc"
        st_patch, _, _ = http_req("PATCH", f"{base_url}{whip_loc}", body="")
        assert st_patch == 204, f"PATCH failed: {st_patch}"

        st_stat, _, stat_body = http_req("GET", f"{base_url}/stat")
        stat_json = json.loads(stat_body)
        apps = stat_json["http-flv"]["servers"][0]["applications"]
        live_app = [a for a in apps if a["name"] == "live"][0]
        whip_streams = [s for s in live_app["live"]["streams"] if s["name"] == "whip_demo"]
        assert len(whip_streams) == 1 and whip_streams[0]["clients"][0]["protocol"] == "webrtc"
        print("  [PASS] /stat JSON reports active WebRTC WHIP publisher")

        # Multi-application test: publish simultaneously to 'secondary' app
        st2, hdrs2, sdp2 = http_req(
            "POST", f"{base_url}/whip/secondary/sec_stream",
            body=SAMPLE_OFFER_SDP,
            headers={"Content-Type": "application/sdp"},
        )
        assert st2 == 201, f"Secondary app WHIP failed: {st2}"
        sec_loc = {k.lower(): v for k, v in hdrs2.items()}["location"]
        st_del2, _, _ = http_req("DELETE", f"{base_url}{sec_loc}")
        assert st_del2 == 200
        print("  [PASS] Multi-application WebRTC publish ('live' + 'secondary')")

        # Teardown WHIP session via DELETE
        st_del, _, _ = http_req("DELETE", f"{base_url}{whip_loc}")
        assert st_del == 200
        time.sleep(0.2)
        _, _, stat_after = http_req("GET", f"{base_url}/stat")
        live_after = [a for a in json.loads(stat_after)["http-flv"]["servers"][0]["applications"] if a["name"] == "live"][0]
        assert not [s for s in live_after["live"]["streams"] if s["name"] == "whip_demo"]
        print("  [PASS] WHIP DELETE cleanly tears down session")

        # 4b. Security checks: SDP fingerprint requirement, SDP char validation, Bearer DELETE auth
        sdp_no_fp = "\r\n".join(l for l in SAMPLE_OFFER_SDP.split("\r\n") if not l.startswith("a=fingerprint:"))
        st_nofp, _, _ = http_req("POST", f"{base_url}/whip/live/sec_fp",
                                 body=sdp_no_fp, headers={"Content-Type": "application/sdp"})
        assert st_nofp == 400, f"Expected 400 for missing fingerprint, got {st_nofp}"

        sdp_bad_ufrag = SAMPLE_OFFER_SDP.replace("ice-ufrag:testufrag", "ice-ufrag:bad ufrag!")
        st_baduf, _, _ = http_req("POST", f"{base_url}/whip/live/sec_uf",
                                  body=sdp_bad_ufrag, headers={"Content-Type": "application/sdp"})
        assert st_baduf == 400, f"Expected 400 for invalid ice-ufrag, got {st_baduf}"

        st_ba, hdrs_ba, _ = http_req(
            "POST", f"{base_url}/whip/live/bearer_stream",
            body=SAMPLE_OFFER_SDP,
            headers={"Content-Type": "application/sdp", "Authorization": "Bearer secret123"},
        )
        assert st_ba == 201, f"Bearer WHIP POST failed: {st_ba}"
        ba_loc = {k.lower(): v for k, v in hdrs_ba.items()}["location"]
        st_unauth_del, _, _ = http_req("DELETE", f"{base_url}{ba_loc}")
        assert st_unauth_del == 401, f"Expected 401 for unauthenticated DELETE, got {st_unauth_del}"
        st_wrong_del, _, _ = http_req("DELETE", f"{base_url}{ba_loc}",
                                      headers={"Authorization": "Bearer wrong"})
        assert st_wrong_del == 401, f"Expected 401 for wrong token DELETE, got {st_wrong_del}"
        st_ok_del, _, _ = http_req("DELETE", f"{base_url}{ba_loc}",
                                   headers={"Authorization": "Bearer secret123"})
        assert st_ok_del == 200, f"Expected 200 for authorized DELETE, got {st_ok_del}"
        print("  [PASS] Security checks (SDP sha-256 fingerprint, token sanitization, Bearer DELETE protection)")

        # 4c. Multi-codec H.265 & AV1 WHIP/WHEP SDP negotiation + 406 mismatch check
        h265_offer = SAMPLE_OFFER_SDP.replace("H264/90000", "H265/90000").replace(
            "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f",
            "profile-id=1;level-id=93;tier-flag=0"
        )
        st_h265, hdrs_h265, ans_h265 = http_req(
            "POST", f"{base_url}/whip/live/hevc_demo",
            body=h265_offer, headers={"Content-Type": "application/sdp"}
        )
        assert st_h265 == 201 and "H265/90000" in ans_h265, f"H.265 WHIP failed: {st_h265} {ans_h265}"
        h265_loc = {k.lower(): v for k, v in hdrs_h265.items()}["location"]

        # H.264-only WHEP viewer trying to watch H.265 stream -> 406 Not Acceptable
        st_mis, _, _ = http_req(
            "POST", f"{base_url}/whep/live/hevc_demo",
            body=SAMPLE_OFFER_SDP.replace("sendonly", "recvonly"),
            headers={"Content-Type": "application/sdp"}
        )
        assert st_mis == 406, f"Expected 406 codec mismatch for H264 viewer on H265 stream, got {st_mis}"

        # H.265-capable WHEP viewer -> 201 with H265/90000
        st_w265, hdrs_w265, ans_w265 = http_req(
            "POST", f"{base_url}/whep/live/hevc_demo",
            body=h265_offer.replace("sendonly", "recvonly"),
            headers={"Content-Type": "application/sdp"}
        )
        assert st_w265 == 201 and "H265/90000" in ans_w265, f"H.265 WHEP failed: {st_w265}"
        http_req("DELETE", f"{base_url}{ {k.lower(): v for k, v in hdrs_w265.items()}['location'] }")
        http_req("DELETE", f"{base_url}{h265_loc}")

        av1_offer = SAMPLE_OFFER_SDP.replace("H264/90000", "AV1/90000").replace(
            "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f",
            "profile=0;level-idx=5;tier=0"
        )
        st_av1, hdrs_av1, ans_av1 = http_req(
            "POST", f"{base_url}/whip/live/av1_demo",
            body=av1_offer, headers={"Content-Type": "application/sdp"}
        )
        assert st_av1 == 201 and "AV1/90000" in ans_av1, f"AV1 WHIP failed: {st_av1} {ans_av1}"
        av1_loc = {k.lower(): v for k, v in hdrs_av1.items()}["location"]
        st_wav1, hdrs_wav1, ans_wav1 = http_req(
            "POST", f"{base_url}/whep/live/av1_demo",
            body=av1_offer.replace("sendonly", "recvonly"),
            headers={"Content-Type": "application/sdp"}
        )
        assert st_wav1 == 201 and "AV1/90000" in ans_wav1, f"AV1 WHEP failed: {st_wav1}"
        http_req("DELETE", f"{base_url}{ {k.lower(): v for k, v in hdrs_wav1.items()}['location'] }")
        http_req("DELETE", f"{base_url}{av1_loc}")
        print("  [PASS] Multi-codec WebRTC SDP negotiation (H.265 & AV1 WHIP/WHEP + 406 mismatch)")

        # 5. Auth & Redirecting Matrix (on_publish / on_play)
        # 5a. 403 Deny
        st, _, _ = http_req("POST", f"{base_url}/whip/authapp/deny_me",
                            body=SAMPLE_OFFER_SDP, headers={"Content-Type": "application/sdp"})
        assert st == 403, f"Expected 403 deny, got {st}"
        # 5b. 302 Internal stream name rewrite
        st, hdrs, _ = http_req("POST", f"{base_url}/whip/authapp/rewrite_me",
                               body=SAMPLE_OFFER_SDP, headers={"Content-Type": "application/sdp"})
        assert st == 201, f"Expected 201 after 302 rewrite, got {st}"
        rw_loc = {k.lower(): v for k, v in hdrs.items()}["location"]
        _, _, st_rw = http_req("GET", f"{base_url}/stat")
        auth_app = [a for a in json.loads(st_rw)["http-flv"]["servers"][0]["applications"] if a["name"] == "authapp"][0]
        assert any(s["name"] == "rewritten_target" for s in auth_app["live"]["streams"]), auth_app
        http_req("DELETE", f"{base_url}{rw_loc}")
        # 5c. 307 External HTTP redirect passthrough
        st, hdrs, _ = http_req("POST", f"{base_url}/whep/authapp/external_redirect",
                               body=SAMPLE_OFFER_SDP.replace("sendonly", "recvonly"),
                               headers={"Content-Type": "application/sdp"})
        hdrs_lc = {k.lower(): v for k, v in hdrs.items()}
        assert st == 307 and hdrs_lc.get("location") == "https://edge2.example.com/whep/authapp/external_redirect", (st, hdrs_lc)
        print("  [PASS] Auth & Redirects (403 deny, 302 internal rename, 307 edge passthrough)")

        # 6. Backward-compatible RTMP ingest -> WHEP + HTTP-FLV + HLS + Recording
        ff_proc = subprocess.Popen(
            [
                "ffmpeg", "-hide_banner", "-loglevel", "error", "-re",
                "-f", "lavfi", "-i", "testsrc=size=320x240:rate=25",
                "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=48000",
                "-t", "8",
                "-c:v", "libx264", "-pix_fmt", "yuv420p", "-profile:v", "baseline", "-bf", "0", "-g", "25", "-preset", "ultrafast",
                "-c:a", "aac", "-ar", "48000", "-ac", "2", "-b:a", "64k",
                "-f", "flv", f"rtmp://127.0.0.1:{rtmp_port}/live/rtmp_test"
            ],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
        )
        time.sleep(2.0)

        # Verify WHEP playback subscribes to live RTMP stream
        whep_offer = SAMPLE_OFFER_SDP.replace("sendonly", "recvonly")
        st, hdrs, sdp_w = http_req(
            "POST", f"{base_url}/whep/live/rtmp_test",
            body=whep_offer, headers={"Content-Type": "application/sdp"}
        )
        assert st == 201 and "a=sendonly" in sdp_w, f"WHEP failed: {st}"
        whep_loc = {k.lower(): v for k, v in hdrs.items()}["location"]

        # Verify Control Record Start / Stop on active stream
        st_rs, _, rec_path = http_req("GET", f"{base_url}/control/record/start?app=live&name=rtmp_test")
        assert st_rs == 200 and rec_path.strip().endswith(".flv"), (st_rs, rec_path)
        time.sleep(2.0)
        st_re, _, _ = http_req("GET", f"{base_url}/control/record/stop?app=live&name=rtmp_test")
        assert st_re == 200
        assert os.path.exists(rec_path.strip()) and os.path.getsize(rec_path.strip()) > 1000
        print(f"  [PASS] RTMP ingest -> WHEP subscribe + Control Recording ({os.path.getsize(rec_path.strip())} bytes)")

        # Verify HTTP-FLV & HLS backward compatibility
        req_flv = urllib.request.urlopen(f"{base_url}/flv?port={rtmp_port}&app=live&stream=rtmp_test", timeout=5)
        flv_hdr = req_flv.read(16)
        req_flv.close()
        assert flv_hdr[:3] == b"FLV", f"Bad FLV header: {flv_hdr[:4]}"

        st_hls, _, hls_m3u8 = http_req("GET", f"{base_url}/hls/rtmp_test.m3u8")
        assert st_hls == 200 and "#EXTM3U" in hls_m3u8, f"HLS failed: {st_hls}"

        st_xml, _, xml_body = http_req("GET", f"{base_url}/stat.xml")
        assert st_xml == 200 and "<protocol>webrtc</protocol>" in xml_body
        print("  [PASS] Backward-compatible HTTP-FLV, HLS (.m3u8), and /stat.xml")

        # Exercise multiple concurrent WHEP viewers joining & tearing down (stream->webrtc_subs list)
        extra_wheps = []
        for _ in range(3):
            st_w2, hdrs_w2, sdp_w2 = http_req(
                "POST", f"{base_url}/whep/live/rtmp_test",
                body=SAMPLE_OFFER_SDP.replace("a=sendonly", "a=recvonly"),
                headers={"Content-Type": "application/sdp"},
            )
            assert st_w2 == 201 and "a=sendonly" in sdp_w2, f"Extra WHEP POST failed: {st_w2}"
            extra_wheps.append({k.lower(): v for k, v in hdrs_w2.items()}["location"])
        # Tear down middle, first, last, and original WHEP viewers to exercise all list unlink paths
        for loc in [extra_wheps[1], extra_wheps[0], whep_loc, extra_wheps[2]]:
            st_d, _, _ = http_req("DELETE", f"{base_url}{loc}")
            assert st_d == 200, f"WHEP DELETE failed: {st_d}"
        print("  [PASS] Multi-WHEP subscriber list join & out-of-order teardown")

        # 7. Enhanced RTMP H.265 & AV1 ingest -> DASH fMP4 (ffprobe verified) + HEVC HLS + /stat
        for codec_tag, enc_args, stream_name, mpd_codec, check_hls in [
            ("HEVC", ["-c:v", "libx265", "-preset", "ultrafast", "-x265-params", "bframes=0:keyint=25:log-level=error"],
             "hevc_rtmp", "hvc1.", True),
            ("AV1", ["-c:v", "libsvtav1", "-preset", "12", "-g", "25"],
             "av1_rtmp", "av01.", False),
        ]:
            enc_proc = subprocess.Popen(
                [
                    "ffmpeg", "-hide_banner", "-loglevel", "error", "-re",
                    "-f", "lavfi", "-i", "testsrc=size=320x240:rate=25",
                    "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=48000",
                    "-t", "5",
                    *enc_args, "-pix_fmt", "yuv420p",
                    "-c:a", "aac", "-ar", "48000", "-ac", "2", "-b:a", "64k",
                    "-f", "flv", f"rtmp://127.0.0.1:{rtmp_port}/live/{stream_name}"
                ],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
            )
            try:
                mpd_body = ""
                for _ in range(25):
                    time.sleep(0.3)
                    st_m, _, mpd_body = http_req("GET", f"{base_url}/dash/{stream_name}.mpd")
                    if st_m == 200 and mpd_codec in mpd_body:
                        break
                assert mpd_codec in mpd_body, f"{codec_tag} DASH MPD missing {mpd_codec}: {mpd_body[:300]}"

                # Verify /stat reports HEVC / AV1
                _, _, st_json_s = http_req("GET", f"{base_url}/stat")
                assert f'"codec": "{codec_tag}"' in st_json_s or f'"codec":"{codec_tag}"' in st_json_s, (
                    f"/stat missing codec {codec_tag}"
                )

                # Verify init.m4v & init.m4a with ffprobe (including 48000 Hz audio sample rate!)
                init_v = os.path.join(dash_dir, f"{stream_name}-init.m4v")
                init_a = os.path.join(dash_dir, f"{stream_name}-init.m4a")
                pv = subprocess.run(
                    ["ffprobe", "-v", "error", "-show_entries", "stream=codec_name,width,height",
                     "-of", "default=noprint_wrappers=1", init_v],
                    capture_output=True, text=True, check=True
                ).stdout
                pa = subprocess.run(
                    ["ffprobe", "-v", "error", "-show_entries", "stream=codec_name,sample_rate,channels",
                     "-of", "default=noprint_wrappers=1", init_a],
                    capture_output=True, text=True, check=True
                ).stdout
                assert f"codec_name={codec_tag.lower()}" in pv, f"Unexpected init.m4v ffprobe: {pv}"
                assert "codec_name=aac" in pa and "sample_rate=48000" in pa, f"Unexpected init.m4a ffprobe: {pa}"

                if check_hls:
                    st_h, _, h_body = http_req("GET", f"{base_url}/hls/{stream_name}.m3u8")
                    assert st_h == 200 and "#EXTM3U" in h_body, f"HEVC HLS failed: {st_h}"
            finally:
                if enc_proc.poll() is None:
                    enc_proc.terminate()
                    enc_proc.wait(timeout=5)
        print("  [PASS] Enhanced RTMP H.265 & AV1 ingest -> DASH fMP4 (ffprobe 48kHz AAC + video) & HEVC HLS")
    finally:
        if ff_proc and ff_proc.poll() is None:
            ff_proc.terminate()
            ff_proc.wait(timeout=5)
        subprocess.run([ngx_bin, "-p", work_dir, "-c", conf_path, "-s", "quit"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        auth_srv.shutdown()
        time.sleep(0.3)


def build_stun_binding_response(txn_id, mapped_ip, mapped_port):
    magic = 0x2112A442
    xport = mapped_port ^ (magic >> 16)
    ip_int = struct.unpack("!I", socket.inet_aton(mapped_ip))[0]
    xip = ip_int ^ magic
    attr = struct.pack("!HHBBHI", 0x0020, 8, 0, 1, xport, xip)
    return struct.pack("!HHI12s", 0x0101, len(attr), magic, txn_id) + attr


class MockStunServer:
    def __init__(self, mapped_ip="203.0.113.42", mapped_port=45678):
        self.mapped_ip = mapped_ip
        self.mapped_port = mapped_port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self.requests = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 20:
                continue
            mtype, mlen, magic, txn_id = struct.unpack("!HHI12s", data[:20])
            if mtype == 0x0001 and magic == 0x2112A442:
                self.requests.append((addr, txn_id))
                resp = build_stun_binding_response(txn_id, self.mapped_ip, self.mapped_port)
                self.sock.sendto(resp, addr)

    def reset_count(self):
        self.requests.clear()

    def close(self):
        self._stop.set()
        self._thread.join(timeout=1.0)
        self.sock.close()


def write_minimal_webrtc_conf(work_dir, load_module_line, rtmp_port, http_port, udp_port, extra_rtmp_lines):
    os.makedirs(os.path.join(work_dir, "logs"), exist_ok=True)
    conf = f"""
{load_module_line}
worker_processes 1;
error_log logs/error.log info;
pid logs/nginx.pid;

events {{
    worker_connections 256;
}}

rtmp {{
    webrtc_udp_port {udp_port};
{extra_rtmp_lines}

    server {{
        listen {rtmp_port};
        application live {{
            live on;
            webrtc on;
        }}
    }}
}}

http {{
    server {{
        listen {http_port};
        server_name localhost;
        location /whip {{
            whip_live on;
            webrtc_port {rtmp_port};
        }}
    }}
}}
"""
    conf_path = os.path.join(work_dir, "nginx.conf")
    with open(conf_path, "w") as f:
        f.write(conf)
    return conf_path


def run_stun_discovery_tests(label, ngx_bin, load_module_line, base_port):
    print(f"\n---------- STUN DISCOVERY & OVERRIDE TESTS ({label}) ----------")
    mock_stun = MockStunServer("203.0.113.42", 45678)
    try:
        # A. Startup discovery + spoofing rejection + periodic ISP IP refresh
        rtmp_port, http_port, udp_port = base_port, base_port + 1, base_port + 2
        work_dir = tempfile.mkdtemp(prefix=f"ngx_stun_{label.lower()}_")
        conf_path = write_minimal_webrtc_conf(
            work_dir, load_module_line, rtmp_port, http_port, udp_port,
            f"    webrtc_candidate_ip auto;\n"
            f"    webrtc_stun_server stun:127.0.0.1:{mock_stun.port};\n"
            f"    webrtc_stun_refresh 1s;\n"
        )
        subprocess.run([ngx_bin, "-p", work_dir, "-c", conf_path, "-t"], check=True)
        subprocess.run([ngx_bin, "-p", work_dir, "-c", conf_path], check=True)
        try:
            for _ in range(30):
                if len(mock_stun.requests) >= 1:
                    break
                time.sleep(0.1)
            assert len(mock_stun.requests) >= 1, "Worker did not send startup STUN Binding Request"
            first_addr, first_txn = mock_stun.requests[0]
            assert first_addr[1] == udp_port, f"STUN request came from wrong port {first_addr[1]} != {udp_port}"
            time.sleep(0.2)

            st, hdrs, sdp_ans = http_req(
                "POST", f"http://127.0.0.1:{http_port}/whip/live/stun_test",
                body=SAMPLE_OFFER_SDP,
                headers={"Content-Type": "application/sdp"},
            )
            assert st == 201, f"WHIP POST failed: {st} {sdp_ans}"
            assert "a=candidate:3 1 udp 1694498815 203.0.113.42 45678 typ srflx raddr " in sdp_ans, sdp_ans
            assert f" rport {udp_port}\r\n" in sdp_ans, sdp_ans
            http_req("DELETE", f"http://127.0.0.1:{http_port}{hdrs['Location']}")
            print(f"  [PASS] {label} startup STUN discovery -> SDP srflx 203.0.113.42:45678")

            # Spoofing test from unauthorized UDP source port
            spoof_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            spoof_sock.sendto(build_stun_binding_response(os.urandom(12), "192.0.2.99", 9999), ("127.0.0.1", udp_port))
            spoof_sock.sendto(build_stun_binding_response(first_txn, "192.0.2.99", 9999), ("127.0.0.1", udp_port))
            spoof_sock.close()
            time.sleep(0.15)

            st, hdrs, sdp_ans2 = http_req(
                "POST", f"http://127.0.0.1:{http_port}/whip/live/stun_spoof",
                body=SAMPLE_OFFER_SDP,
                headers={"Content-Type": "application/sdp"},
            )
            assert st == 201 and "203.0.113.42 45678 typ srflx" in sdp_ans2 and "192.0.2.99" not in sdp_ans2, sdp_ans2
            http_req("DELETE", f"http://127.0.0.1:{http_port}{hdrs['Location']}")
            print(f"  [PASS] {label} spoofed STUN Binding Responses rejected")

            # Non-unicast (multicast 224.0.0.1) STUN response must be rejected, preserving valid IP
            prev_reqs = len(mock_stun.requests)
            mock_stun.mapped_ip = "224.0.0.1"
            mock_stun.mapped_port = 55555
            for _ in range(30):
                if len(mock_stun.requests) > prev_reqs:
                    break
                time.sleep(0.1)
            assert len(mock_stun.requests) > prev_reqs, "STUN refresh for multicast test did not fire"
            time.sleep(0.2)

            st, hdrs, sdp_mcast = http_req(
                "POST", f"http://127.0.0.1:{http_port}/whip/live/stun_mcast",
                body=SAMPLE_OFFER_SDP,
                headers={"Content-Type": "application/sdp"},
            )
            assert st == 201 and "203.0.113.42 45678 typ srflx" in sdp_mcast and "224.0.0.1" not in sdp_mcast, sdp_mcast
            http_req("DELETE", f"http://127.0.0.1:{http_port}{hdrs['Location']}")
            print(f"  [PASS] {label} non-unicast (multicast) STUN mapped address rejected")

            # Periodic ISP IP change refresh (no restart!)
            prev_reqs = len(mock_stun.requests)
            mock_stun.mapped_ip = "198.51.100.77"
            mock_stun.mapped_port = 54321
            for _ in range(30):
                if len(mock_stun.requests) > prev_reqs:
                    break
                time.sleep(0.1)
            assert len(mock_stun.requests) > prev_reqs, "Periodic STUN refresh did not fire"
            time.sleep(0.2)

            st, hdrs, sdp_ans3 = http_req(
                "POST", f"http://127.0.0.1:{http_port}/whip/live/stun_refresh",
                body=SAMPLE_OFFER_SDP,
                headers={"Content-Type": "application/sdp"},
            )
            assert st == 201 and "198.51.100.77 54321 typ srflx" in sdp_ans3, sdp_ans3
            http_req("DELETE", f"http://127.0.0.1:{http_port}{hdrs['Location']}")
            print(f"  [PASS] {label} periodic STUN refresh updated srflx -> 198.51.100.77:54321")
        finally:
            subprocess.run([ngx_bin, "-p", work_dir, "-c", conf_path, "-s", "quit"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.3)

        # B. Explicit webrtc_candidate_ip overrides STUN (both literal IPv4 and DNS hostname)
        for idx, (cand_val, expect_ip) in enumerate([("203.0.113.99", "203.0.113.99"), ("localhost", "127.0.0.1")]):
            mock_stun.reset_count()
            r_p, h_p, u_p = base_port + 10 + idx * 3, base_port + 11 + idx * 3, base_port + 12 + idx * 3
            wd = tempfile.mkdtemp(prefix=f"ngx_stun_ovr_{label.lower()}_")
            cp = write_minimal_webrtc_conf(
                wd, load_module_line, r_p, h_p, u_p,
                f"    webrtc_candidate_ip {cand_val};\n"
                f"    webrtc_stun_server stun:127.0.0.1:{mock_stun.port};\n"
            )
            subprocess.run([ngx_bin, "-p", wd, "-c", cp, "-t"], check=True)
            subprocess.run([ngx_bin, "-p", wd, "-c", cp], check=True)
            try:
                time.sleep(0.5)
                assert len(mock_stun.requests) == 0, (
                    f"STUN should be disabled when webrtc_candidate_ip={cand_val}, got {len(mock_stun.requests)} reqs"
                )
                st, hdrs, ans = http_req(
                    "POST", f"http://127.0.0.1:{h_p}/whip/live/ovr_test",
                    body=SAMPLE_OFFER_SDP,
                    headers={"Content-Type": "application/sdp"},
                )
                assert st == 201, f"WHIP POST failed: {st} {ans}"
                assert f"a=candidate:1 1 udp 2130706431 {expect_ip} {u_p} typ host\r\n" in ans, ans
                assert "typ srflx" not in ans, f"Unexpected srflx when overridden: {ans}"
                http_req("DELETE", f"http://127.0.0.1:{h_p}{hdrs['Location']}")
            finally:
                subprocess.run([ngx_bin, "-p", wd, "-c", cp, "-s", "quit"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                time.sleep(0.3)
        print(f"  [PASS] {label} explicit webrtc_candidate_ip (IPv4 & DNS 'localhost') overrides STUN")

        # C. Config validation (valid & invalid directives)
        for valid_lines in [
            "    webrtc_stun_server off;\n",
            "    webrtc_stun_server 127.0.0.1:3478;\n",
            "    webrtc_stun_server stun:127.0.0.1;\n",
            "    webrtc_stun_refresh 0;\n",
            "    webrtc_candidate_ip localhost;\n",
            "    webrtc_opus_complexity 5;\n    webrtc_opus_bitrate 64000;\n",
            "    webrtc_opus_complexity 0;\n    webrtc_opus_bitrate 510000;\n",
        ]:
            wd = tempfile.mkdtemp(prefix="ngx_cfg_ok_")
            cp = write_minimal_webrtc_conf(wd, load_module_line, base_port + 30, base_port + 31, base_port + 32, valid_lines)
            subprocess.run([ngx_bin, "-p", wd, "-c", cp, "-t"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)

        for bad_lines in [
            "    webrtc_stun_server turn:127.0.0.1:3478;\n",
            "    webrtc_stun_server stuns:127.0.0.1:5349;\n",
            "    webrtc_stun_server stun:127.0.0.1:3478/badpath;\n",
            "    webrtc_stun_refresh 10ms;\n",
            "    webrtc_candidate_ip http://127.0.0.1;\n",
            "    webrtc_candidate_ip 127.0.0.1:8000;\n",
            "    webrtc_opus_complexity 11;\n",
            "    webrtc_opus_bitrate 1000;\n",
            "    webrtc_opus_bitrate 600000;\n",
        ]:
            wd = tempfile.mkdtemp(prefix="ngx_cfg_bad_")
            cp = write_minimal_webrtc_conf(wd, load_module_line, base_port + 30, base_port + 31, base_port + 32, bad_lines)
            res = subprocess.run([ngx_bin, "-p", wd, "-c", cp, "-t"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            assert res.returncode != 0, f"Expected nginx -t failure for: {bad_lines.strip()}"
        print(f"  [PASS] {label} nginx -t config validation (valid/invalid STUN & candidate_ip)")
    finally:
        mock_stun.close()


if __name__ == "__main__":
    run_suite_for_binary("STATIC", STATIC_NGX, "", 19350)
    run_stun_discovery_tests("STATIC", STATIC_NGX, "", 19400)
    run_suite_for_binary("DYNAMIC", DYNAMIC_NGX, f"load_module {DYNAMIC_SO};", 19360)
    run_stun_discovery_tests("DYNAMIC", DYNAMIC_NGX, f"load_module {DYNAMIC_SO};", 19450)
    print("\nALL STATIC AND DYNAMIC E2E TESTS PASSED!")
