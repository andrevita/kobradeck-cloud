# /// script
# requires-python = ">=3.12"
# dependencies = ["paho-mqtt>=2.0.0"]
# RSA (the MQTT password and Agora's key wrap) is implemented on top of the
# standard library, so nothing compiled is installed or loaded at runtime.
#
# [tool.orcaslicer.plugin]
# name = "KobraDeck Cloud"
# description = "Painel das impressoras Anycubic pela nuvem dentro do OrcaSlicer: status ao vivo, câmera, impressão direta com mapa de cores do ACE, banco de impressões, fila e calculadora de custos (beta, não oficial)."
# author = "Maker Vita (KobraDeck Cloud), baseado no Anycubic Cloud de Quantum Coders"
# version = "0.15.1"
# ///
"""
Anycubic Cloud plugin for OrcaSlicer.

Provides:
  * A "Anycubic Cloud" main-window page (Pages capability) showing live printer
    status polled from the cloud MQTT broker.
  * Script capabilities (Plugins dialog -> Run):
      - "Anycubic Login"     : paste the RS256 access token, exchange it for a
                               workbench token, cache it locally.
      - "Select Printer"     : pick the Anycubic printer to monitor. Monitoring
                                starts automatically when a printer is selected.
  * A custom Config tab (login form) via has_config_ui()/get_config_ui().
  * A "Print from folder" panel on the dashboard: lists G-code from a watched
    folder, uploads it to Anycubic Cloud, and (after explicit confirmation)
    starts the print with order 1 on the selected printer. Folder scanning runs
    on a background watcher; the dashboard only reads its cached snapshot.
  * A "Camera" panel on the dashboard: opens the printer's cloud camera with
    order 1001 and plays its WebRTC feed. Newer firmware publishes through
    Agora ("shengwang"), older firmware through AWS Kinesis Video Streams; both
    are handled. Stop closes the stream with MQTT stopCapture (KVS only) and
    order 1002. The camera is monitoring-only; it never touches an active
    print.

Protocol details (verified):
  HTTP  : XX-Signature = MD5(KEY_A + ts + XX-Version + KEY_B + nonce + KEY_A)
  Login : POST /v3/public/loginWithAccessToken  {device_type, access_token, pc_id}
  MQTT  : clientId = pcf_md5(token)
          username = user|pcf|email|md5("pcf_"+md5(token)+password+"pcf_"+md5(token))
          password = base64(RSA_PKCS1v15(broker_pub, token))
          subscribe anycubic/anycubicCloud/v1/+/public/{machine_type}/{unionid}/#
  Upload: lockStorageSpace -> PUT preSignUrl -> profile/newUploadFile -> unlock
  Print : POST /work/operation/sendOrder {order_id:1, ...}
  Control: POST /work/operation/sendOrder {order_id:2|3|4, printer_id, project_id, ...}
  Camera : POST /work/operation/sendOrder {order_id:"1001", printer_id,
           shengwang_rtc_support:true} -> data.shengwang (Agora) or data.token
           (legacy AWS STS). Agora needs no MQTT command; KVS needs
           MQTT video/startCapture and plays a SigV4-presigned WSS URL.
           POST /work/operation/sendOrder {order_id:1002} closes the session.

Control commands are limited to the explicitly confirmed "Upload + start print"
and the confirmed Pause/Resume/Stop buttons on the dashboard. Every command is
re-checked against the cloud's active project immediately before it is sent,
so a stale dashboard cannot act on a job that has already finished. The camera
is strictly a viewer: its only printer-side messages are the legacy KVS
startCapture and stopCapture.
"""

import base64
import hashlib
import hmac
import io
import json
import os
import queue
import re
import socketserver
import ssl
import threading
import time
import uuid
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import orca


# ============================================================================
# Constants (verified from reverse engineering)
# ============================================================================

KEY_A = "f9b3528877c94d5c9c5af32245db46ef"
KEY_B = "0cf75926606049a3937f56b0373b99fb"
XX_VERSION = "2.0.0.3"
CLOUD_BASE = "https://cloud-universe.anycubic.com"
GATEWAY_PREFIX = "/p/p/workbench/api"
DEVICE_TYPE = "pcf"
IS_CN = "0"
LANGUAGE = "US"

MQTT_HOST = "mqtt-universe.anycubic.com"
MQTT_PORT = 8883
MQTT_SUB_TEMPLATE = "anycubic/anycubicCloud/v1/+/public/{machine_type}/{unionid}/#"
MQTT_VIDEO_TEMPLATE = "anycubic/anycubicCloud/v1/web/printer/{machine_type}/{unionid}/video"
# paho-mqtt passes source_address=("", 0) to socket.create_connection even when
# no bind address is configured, so the host's audit hook sees socket.bind.
# A first connect can be blocked while the permission prompt is open; retry
# until the user approves instead of giving up permanently.
MQTT_CONNECT_RETRY_MIN = 2.0
MQTT_CONNECT_RETRY_MAX = 30.0

LOGIN_PATH = "/v3/public/loginWithAccessToken"
PRINTERS_PATH = "/work/printer/getPrinters"
UPLOAD_LOCK_PATH = "/v2/cloud_storage/lockStorageSpace"
UPLOAD_UNLOCK_PATH = "/v2/cloud_storage/unlockStorageSpace"
UPLOAD_CLAIM_PATH = "/v2/profile/newUploadFile"
SEND_ORDER_PATH = "/work/operation/sendOrder"
PROJECTS_PATH = "/work/project/getProjects"

PLUGIN_DIR = os.path.dirname(os.path.abspath(__file__))
STATE_PATH = os.path.join(PLUGIN_DIR, "state.json")
TLS_DIR = os.path.join(PLUGIN_DIR, "tls")
CA_PATH = os.path.join(TLS_DIR, "ca.pem")
BROKER_PUB_PATH = os.path.join(TLS_DIR, "broker_pub.pem")

# The Orca plugin hub installs a single .py or .whl file, so a sibling tls/
# directory will not exist for hub-installed copies. Keep the PEMs embedded as
# the always-available fallback; the files above remain an override for local
# development.
CA_PEM = """-----BEGIN CERTIFICATE-----
MIIECDCCAvCgAwIBAgIBATANBgkqhkiG9w0BAQsFADCBmzELMAkGA1UEBhMCQ04x
EjAQBgNVBAgMCUd1YW5nZG9uZzERMA8GA1UEBwwIU2hlbnpoZW4xETAPBgNVBAoM
CEFueWN1YmljMREwDwYDVQQLDAhBbnljdWJpYzETMBEGA1UEAwwKQUMgUm9vdCBD
QTEqMCgGCSqGSIb3DQEJARYbYW55Y3ViaWNfY2xvdWRAYW55Y3ViaWMuY29tMCAX
DTIzMDcxMjA2NDgwNVoYDzIxMjMwNzEzMDY0ODA1WjCBmzELMAkGA1UEBhMCQ04x
EjAQBgNVBAgMCUd1YW5nZG9uZzERMA8GA1UEBwwIU2hlbnpoZW4xETAPBgNVBAoM
CEFueWN1YmljMREwDwYDVQQLDAhBbnljdWJpYzETMBEGA1UEAwwKQUMgUm9vdCBD
QTEqMCgGCSqGSIb3DQEJARYbYW55Y3ViaWNfY2xvdWRAYW55Y3ViaWMuY29tMIIB
IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAn2Kpx1AzT2Df1kf1MImTdqCg
q5JDGdFTMw/Mx4TN6+oYUQyVUcSs8j+EPFlaCja7t9nXoNLrfS26PwdDzJEt+wVD
CdoWvNxuie+0w2Zk8lpRHn76z+waTONO3OLaneWe0xINNMtAqmuV0w2HSoNmvrLq
J7iO8moNeUO92fHUAnwkrNCtKeWpB80DLdVJBZRUeiL7KKH+7ud343KcfWLpC5cj
9RyZYVCEShwY9/tPN40Jg+jk43JiFbu5ruAMPuUWn5Iy/6ENnyBKk21uYxED3y/O
KNVJyl8+fZMgZriCzIP2YsU52O7nbr2iWytA1a1ZTIyiUPpGYQSYY8PSV7vwxwID
AQABo1MwUTAdBgNVHQ4EFgQUJZA6qRREX697ta0fYDWzSrYKxyIwHwYDVR0jBBgw
FoAUJZA6qRREX697ta0fYDWzSrYKxyIwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG
9w0BAQsFAAOCAQEALPq1pVM6KjsJJx2Dk12JEN3AdYjj6oBKTBOYm1GvuuY+zN/a
ZTCuNADJQHg/UUypx5ZygJudIkDcLLmYPv99C+kNacbPIl6BqUQUEo4qNuxHqvCT
d48HMO6dngGY98pjBzHfHUH25LLAb0I/BqIx++XgZK/u7hea7xOkcBi11gpSplnj
Bzf3h7gl9iGr+FEAWmZAKVyNXZ9tMsf5AEJVgfaDG6UXyPKeMhO6zVC58quArL5r
LXVIJknBKbtnQ9n3qqExNyBWsvkQxgD+o07rZzdehnExZ5+LjeF6ktyP0e7BgFqW
mqBFWhzKUShFFw+6tjt9piDil2agec2b2JEEuA==
-----END CERTIFICATE-----
"""

BROKER_PUB_PEM = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAn2Kpx1AzT2Df1kf1MImT
dqCgq5JDGdFTMw/Mx4TN6+oYUQyVUcSs8j+EPFlaCja7t9nXoNLrfS26PwdDzJEt
+wVDCdoWvNxuie+0w2Zk8lpRHn76z+waTONO3OLaneWe0xINNMtAqmuV0w2HSoNm
vrLqJ7iO8moNeUO92fHUAnwkrNCtKeWpB80DLdVJBZRUeiL7KKH+7ud343KcfWLp
C5cj9RyZYVCEShwY9/tPN40Jg+jk43JiFbu5ruAMPuUWn5Iy/6ENnyBKk21uYxED
3y/OKNVJyl8+fZMgZriCzIP2YsU52O7nbr2iWytA1a1ZTIyiUPpGYQSYY8PSV7vw
xwIDAQAB
-----END PUBLIC KEY-----
"""

PLUGIN_VERSION = "0.15.1"

# Local OctoPrint-compatible bridge. OrcaSlicer's Physical Printer "Octo/Klipper"
# host type uploads to this loopback server, which forwards the file to Anycubic
# Cloud and (when print=true) starts it on the selected printer. The port is
# fixed so the OrcaSlicer printer preset only has to be configured once; the
# socket grant in register_capabilities() matches this exact address.
BRIDGE_HOST = "127.0.0.1"
BRIDGE_PORT = 5766
BRIDGE_MAX_UPLOAD = 1024 * 1024 * 1024
BRIDGE_RETRY_SECONDS = 10.0

# G-code files are read from a local folder. The host grants file-read access
# per directory tree, so keep the allowed roots to the usual export folders.
WATCH_ROOTS = tuple(
    os.path.realpath(os.path.expanduser(path))
    for path in ("~/Downloads", "~/Desktop", "~/Documents")
)
DEFAULT_WATCH_DIR = os.path.join(os.path.expanduser("~"), "Downloads")
# Orca documents a "<folder>/*" grant as covering the folder itself, but its
# audit hook blocks a scan of the root unless the exact path is granted too.
# Request both so listing ~/Downloads is allowed.
WATCH_PERMISSIONS = []
for _root in WATCH_ROOTS:
    WATCH_PERMISSIONS.extend([_root, os.path.join(_root, "*")])
WATCH_EXTENSIONS = (".gcode", ".gco")
WATCH_FILE_LIMIT = 40
WATCH_CACHE_SECONDS = 5.0

# v0.6.1: directory enumeration can block indefinitely on macOS (TCC / file
# provider / iCloud). It must therefore never run on the UI thread. A single
# daemon watcher owns all filesystem access and publishes a cached snapshot;
# build_status() only copies that snapshot. Set WATCH_BACKGROUND = False in
# tests to use the old synchronous scanner.
WATCH_BACKGROUND = True
WATCH_SCAN_INTERVAL = 5.0
WATCH_STALL_SECONDS = 20.0

START_PRINT_RETRIES = 3
START_PRINT_RETRY_DELAY = 3.0

# status/report is published on change plus roughly every 5 minutes.
STATUS_INTERVAL = 300.0
STALE_AFTER = 2 * STATUS_INTERVAL

# Printer states that mean "do not start another job".
BUSY_STATES = {
    "printing", "working", "busy", "paused", "pausing", "resuming",
    "heating", "leveling", "preparing", "starting", "calibrating",
}

# Print-task states from /work/project/getProjects. 1=printing, 2=complete,
# 3=cancelled, 4=downloading, 5=checking, 6=preheating, 7=slicing.
ACTIVE_PROJECT_STATES = {1, 4, 5, 6, 7}
PAUSE_RESUME_PROJECT_STATE = 1

# Anycubic order IDs for the project control endpoint.
CONTROL_ORDERS = {"pause": 2, "resume": 3, "stop": 4}
CONTROL_VERBS = {"pause": "Pause", "resume": "Resume", "stop": "Stop"}

# The active-project record is fetched over HTTP, not MQTT. Polling it every
# few seconds keeps the controls accurate without hammering the cloud.
PROJECT_REFRESH_INTERVAL = 5.0

# --- Camera (verified 2026-10-27, Agora 2026-10-30) -------------------------
# Order 1001 returns either data.shengwang (Agora, newer firmware) or
# data.token (temporary AWS STS credentials for KVS, older firmware). On KVS
# the printer publishes on the channel named after the printer key and only
# starts sending media after MQTT video/startCapture. On Agora the order
# itself makes the printer join and publish; no MQTT command is involved.
CAMERA_OPEN_ORDER = 1001
CAMERA_CLOSE_ORDER = 1002
KVS_SERVICE = "kinesisvideo"
KVS_DEFAULT_REGION = "us-east-2"
KVS_WSS_EXPIRES = 299
KVS_REGIONS = (
    "us-east-1", "us-east-2", "us-west-2", "eu-west-1", "ap-northeast-1",
)
# The KVS ICE endpoint is a per-channel r-*.kinesisvideo host that cannot be
# known before the camera is opened, and Orca grants URLs, not host wildcards.
# Public STUN is enough for the normal home-network case and keeps the Python
# side limited to the fixed regional KVS control-plane host.
KVS_STUN_SERVERS = (
    {"urls": "stun:stun.l.google.com:19302"},
    {"urls": "stun:stun1.l.google.com:19302"},
    {"urls": "stun:stun.cloudflare.com:3478"},
)
CAMERA_FIRST_FRAME_TIMEOUT = 20.0

# Orca grants URLs/socket addresses, not host wildcards. The regional KVS
# control-plane hosts are fixed, so request the regions the Anycubic service
# uses. (The r-*.kinesisvideo ICE host and v-*.kinesisvideo WSS host are
# discovered at runtime; the WSS connection is made by the dashboard WebView,
# and the plugin uses public STUN instead of the dynamic ICE endpoint.)
# Orca canonicalizes every network URL to scheme://host. That grant covers
# every path, query and port on the host and also authorizes raw socket events
# for it, so one entry per host is enough. The old bare-host, :port and
# ("host", port) variants are only needed by older Orca builds and made the
# single permission dialog overflow small screens.
KVS_HTTP_PERMISSIONS = [
    "https://kinesisvideo.%s.amazonaws.com" % region for region in KVS_REGIONS
]


# --- Agora ("shengwang") camera ---------------------------------------------
# Newer Anycubic printers publish their camera over Agora SD-RTN instead of
# AWS Kinesis Video Streams. The camera order itself is unchanged, but the
# cloud only returns the Agora block when the request advertises
# shengwang_rtc_support. Without that flag it answers "Video service upgraded.
# Update the slicer to enable." even for printers that still use KVS.
#
# The signaling protocol below is Agora's Web SDK wire format (v4.24.0), as
# reconstructed by the hass-anycubic project. The browser stays the WebRTC
# peer: Python only performs the HTTP/WebSocket signaling handshake and builds
# the SDP answer. The edge websocket is opened by the dashboard, because Orca's
# plugin sandbox cannot grant the dynamic *.edge.agora.io host.
AGORA_AP_PATH = "/api/v2/transpond/webrtc?v=2"
AGORA_AP_DOMAINS = (
    "webrtc2-ap-web-1.agora.io",
    "webrtc2-2.ap.sd-rtn.com",
)
AGORA_AP_BACKUPS = (
    "webrtc2-ap-web-3.agora.io",
    "webrtc2-4.ap.sd-rtn.com",
)
AGORA_AP_TIMEOUT = 7.0
AGORA_JOIN_TIMEOUT = 20.0
AGORA_STREAM_ANNOUNCE_TIMEOUT = 10.0
AGORA_PING_INTERVAL = 3.0
AGORA_SDK_VERSION = "4.24.0"
AGORA_CHANNEL_MODE = "live"
AGORA_CHANNEL_CODEC = "h264"
AGORA_ROLE = "host"
AGORA_BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
)
# Agora's 1024-bit channel-key wrapping key, from agora-rtc-sdk-ng 4.24.0.
AGORA_PUBLIC_KEY_B64 = (
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDCMnXAHkKIGAM+x4N22gCI+Wyu"
    "STM9ztkT3uYslTT2PuKmZfPzhH6kVdO7PTjGCOZnAsyb3oTtWat0KcxQ4jxvqQV+"
    "HvYl3iI1Yd4vl2c3qRMJPLtRDfNxa2Mcxgq7e9aEUibzdd0st+OJAy3tOj/Y0aVy"
    "xQiYDz3vqa6bP29adwIDAQAB"
)
AGORA_AP_HTTP_PERMISSIONS = [
    "https://" + host for host in AGORA_AP_DOMAINS + AGORA_AP_BACKUPS
]


# ============================================================================
# Small helpers
# ============================================================================

def _now() -> float:
    return time.time()


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _fmt_size(num: float) -> str:
    num = float(num or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if num < 1024 or unit == "GB":
            return ("%d %s" % (num, unit)) if unit == "B" else ("%.1f %s" % (num, unit))
        num /= 1024.0
    return "%.1f GB" % num


def _jwt_payload(token: str) -> dict:
    """Decode (without verifying) the payload of a JWT."""
    try:
        part = token.split(".")[1]
        part += "=" * (-len(part) % 4)
        return json.loads(base64.urlsafe_b64decode(part.encode("ascii")))
    except Exception:
        return {}


_JWT_TOKEN_RE = None


def _extract_access_token(text: str) -> str:
    """Pull a raw JWT out of pasted text (URL, id_token=..., quotes, whitespace)."""
    global _JWT_TOKEN_RE
    value = str(text or "").strip().strip("\"'")
    if not value:
        return ""
    if _JWT_TOKEN_RE is None:
        import re
        _JWT_TOKEN_RE = re.compile(r"eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
    match = _JWT_TOKEN_RE.search(value)
    return match.group(0) if match else value


def _jwt_exp(token: str) -> int:
    try:
        return int(_jwt_payload(token).get("exp", 0))
    except Exception:
        return 0


_LOG_TOKEN_RE = re.compile(
    r"id_token=(eyJhbGciOiJSUzI1NiIs[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)")


def _token_from_log_text(content: str):
    """Return the first RS256 id_token found in log text, whatever its key id."""
    match = _LOG_TOKEN_RE.search(content or "")
    if match and len(match.group(1)) >= 100:
        return match.group(1)
    return None


def _find_anycubic_log_token():
    """Search Anycubic Slicer Next logs for an RS256 token (id_token URL param)."""
    import glob, os, re
    log_dirs = [
        os.path.expanduser("~/Library/Application Support/AnycubicSlicerNext/log"),
        os.path.expanduser("~/Library/Application Support/Anycubic Slicer Next/log"),
        os.path.expanduser("~/.config/AnycubicSlicerNext/log"),
        os.path.expanduser("~/.config/Anycubic Slicer Next/log"),
    ]
    if os.name == "nt":
        appdata = os.environ.get("APPDATA", "")
        if appdata:
            log_dirs.extend([
                os.path.join(appdata, "AnycubicSlicerNext", "log"),
                os.path.join(appdata, "Anycubic Slicer Next", "log"),
            ])
    for log_dir in log_dirs:
        if not os.path.isdir(log_dir):
            continue
        for log_file in sorted(glob.glob(os.path.join(log_dir, "*.log")), key=os.path.getmtime, reverse=True)[:5]:
            try:
                with open(log_file, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                found = _token_from_log_text(content)
                if found:
                    return found
            except Exception:
                continue
    return None


def _anycubic_log_dir():
    """Return the Anycubic Slicer Next log directory, or None if not found."""
    import os
    candidates = [
        os.path.expanduser("~/Library/Application Support/AnycubicSlicerNext/log"),
        os.path.expanduser("~/Library/Application Support/Anycubic Slicer Next/log"),
        os.path.expanduser("~/.config/AnycubicSlicerNext/log"),
        os.path.expanduser("~/.config/Anycubic Slicer Next/log"),
    ]
    if os.name == "nt":
        appdata = os.environ.get("APPDATA", "")
        if appdata:
            candidates.extend([
                os.path.join(appdata, "AnycubicSlicerNext", "log"),
                os.path.join(appdata, "Anycubic Slicer Next", "log"),
            ])
    for d in candidates:
        if os.path.isdir(d):
            return d
    return None


def _signature(ts: str, nonce: str, version: str = XX_VERSION) -> str:
    prehash = KEY_A + ts + version + KEY_B + nonce + KEY_A
    return hashlib.md5(prehash.encode("utf-8")).hexdigest().upper()


def _http_json(method: str, path: str, body=None, token: str = "", timeout: int = 20):
    """Perform a signed Anycubic cloud API request, return parsed JSON dict."""
    from urllib import request as urlrequest
    from urllib import error as urlerror

    ts = str(int(_now() * 1000))
    nonce = uuid.uuid4().hex
    headers = {
        "Accept": "*/*",
        "Accept-Encoding": "identity",
        "Content-Type": "application/json; charset=UTF-8" if method != "GET"
        else "application/x-www-form-urlencoded",
        "User-Agent": "AnycubicSlicerNext/2.5.8.6 (pcf; anycubic-cloud-plugin)",
        "XX-Device-Type": DEVICE_TYPE,
        "XX-IS-CN": IS_CN,
        "XX-LANGUAGE": LANGUAGE,
        "XX-Nonce": nonce,
        "XX-Signature": _signature(ts, nonce),
        "XX-Timestamp": ts,
        "XX-Version": XX_VERSION,
    }
    if token:
        headers["XX-Token"] = token

    data = None
    if body is not None and method != "GET":
        data = json.dumps(body, separators=(",", ":")).encode("utf-8")

    req = urlrequest.Request(
        CLOUD_BASE + GATEWAY_PREFIX + path,
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with urlrequest.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urlerror.HTTPError as exc:
        body_text = exc.read().decode("utf-8", "replace") if exc.fp else ""
        raise RuntimeError("HTTP %s %s: %s" % (exc.code, exc.reason, body_text))
    return json.loads(raw)


# ----------------------------------------------------------------------------
# AWS SigV4 (dependency-free)
# ----------------------------------------------------------------------------
# The camera uses two AWS APIs:
#   * Kinesis Video control plane (POST, fixed regional host) to look up the
#     channel ARN and the viewer WSS endpoint.
#   * A presigned WSS URL for the signaling channel. The URL contains the
#     temporary session token and must be generated in Python; the dashboard
#     only ever receives the signed URL, never the AWS secret key.

def _aws_quote(value, safe="-_.~"):
    from urllib.parse import quote
    return quote(str(value), safe=safe)


def _aws_canonical_query(params):
    return "&".join(
        "%s=%s" % (_aws_quote(key), _aws_quote(value))
        for key, value in sorted(params.items())
    )


def _aws_signing_key(secret_key, date_stamp, region, service):
    key = ("AWS4" + secret_key).encode("utf-8")
    for part in (date_stamp, region, service, "aws4_request"):
        key = hmac.new(key, part.encode("utf-8"), hashlib.sha256).digest()
    return key


def _aws_sigv4_headers(method, url, body, region, service, creds, now=None):
    """Return the headers for a SigV4-signed AWS REST-JSON request."""
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    host = parts.netloc
    canonical_uri = _aws_quote(parts.path or "/", safe="/-_.~")
    canonical_query = ""
    payload = body or b""
    payload_hash = hashlib.sha256(payload).hexdigest()
    stamp = time.strftime("%Y%m%dT%H%M%SZ", now or time.gmtime())
    date_stamp = stamp[:8]
    headers = {
        "host": host,
        "x-amz-date": stamp,
        "x-amz-security-token": creds["session_token"],
    }
    if body is not None:
        headers["content-type"] = "application/json"
    signed_headers = sorted(headers)
    canonical_headers = "".join(
        "%s:%s\n" % (key, " ".join(str(headers[key]).split()))
        for key in signed_headers
    )
    canonical_request = "\n".join([
        method.upper(), canonical_uri, canonical_query,
        canonical_headers, ";".join(signed_headers), payload_hash,
    ])
    scope = "%s/%s/%s/aws4_request" % (date_stamp, region, service)
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256", stamp, scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])
    signing_key = _aws_signing_key(
        creds["secret_key"], date_stamp, region, service)
    signature = hmac.new(
        signing_key, string_to_sign.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    headers["Authorization"] = (
        "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s"
        % (creds["access_key"], scope, ";".join(signed_headers), signature)
    )
    return headers


def _aws_presign_url(base_url, params, region, service, creds,
                     expires=KVS_WSS_EXPIRES, now=None):
    """Create a SigV4 presigned URL (used for the KVS WebSocket endpoint)."""
    from urllib.parse import urlsplit

    parts = urlsplit(base_url)
    host = parts.netloc
    path = parts.path or "/"
    stamp = time.strftime("%Y%m%dT%H%M%SZ", now or time.gmtime())
    date_stamp = stamp[:8]
    scope = "%s/%s/%s/aws4_request" % (date_stamp, region, service)
    query = dict(params)
    query.update({
        "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
        "X-Amz-Credential": "%s/%s" % (creds["access_key"], scope),
        "X-Amz-Date": stamp,
        "X-Amz-Expires": str(int(expires)),
        "X-Amz-SignedHeaders": "host",
    })
    if creds.get("session_token"):
        query["X-Amz-Security-Token"] = creds["session_token"]
    canonical_query = _aws_canonical_query(query)
    canonical_request = "\n".join([
        "GET", path, canonical_query,
        "host:%s\n" % host, "host", hashlib.sha256(b"").hexdigest(),
    ])
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256", stamp, scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])
    signing_key = _aws_signing_key(
        creds["secret_key"], date_stamp, region, service)
    signature = hmac.new(
        signing_key, string_to_sign.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    query["X-Amz-Signature"] = signature
    return "%s://%s%s?%s" % (
        parts.scheme, host, path, _aws_canonical_query(query))


def _aws_request_json(region, path, body, creds, timeout=20):
    """POST a REST-JSON request to the Kinesis Video control plane."""
    from urllib import error as urlerror, request as urlrequest

    host = "kinesisvideo.%s.amazonaws.com" % region
    url = "https://%s%s" % (host, path)
    data = json.dumps(body, separators=(",", ":")).encode("utf-8")
    headers = _aws_sigv4_headers(
        "POST", url, data, region, KVS_SERVICE, creds)
    req = urlrequest.Request(url, data=data, headers=headers, method="POST")
    try:
        with urlrequest.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urlerror.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", "replace")[:500]
        except Exception:
            pass
        raise RuntimeError(
            "AWS request failed (HTTP %s): %s"
            % (exc.code, detail or exc.reason))
    except Exception as exc:
        raise RuntimeError("AWS request failed: %s" % exc)
    try:
        return json.loads(raw) if raw else {}
    except Exception:
        raise RuntimeError("AWS returned an unexpected response.")


def _camera_credentials(token_data):
    """Normalise the order-1001 credential blob into the AWS field names."""
    data = token_data if isinstance(token_data, dict) else {}
    region = str(data.get("region") or KVS_DEFAULT_REGION)
    access_key = str(data.get("tmpSecretId") or "")
    secret_key = str(data.get("tmpSecretKey") or "")
    session_token = str(data.get("sessionToken") or "")
    if not access_key or not secret_key or not session_token:
        raise RuntimeError(
            "The camera token response did not include AWS credentials.")
    return {
        "region": region,
        "access_key": access_key,
        "secret_key": secret_key,
        "session_token": session_token,
    }


def _kvs_channel_arn(channel_name, creds):
    response = _aws_request_json(
        creds["region"], "/describeSignalingChannel",
        {"ChannelName": channel_name}, creds)
    info = response.get("ChannelInfo") or {}
    arn = info.get("ChannelARN") or ""
    if not arn:
        raise RuntimeError("AWS did not return a signaling channel ARN.")
    return arn


def _kvs_wss_endpoint(channel_arn, creds):
    response = _aws_request_json(
        creds["region"], "/getSignalingChannelEndpoint",
        {
            "ChannelARN": channel_arn,
            "SingleMasterChannelEndpointConfiguration": {
                "Protocols": ["WSS"],
                "Role": "VIEWER",
            },
        },
        creds,
    )
    for entry in response.get("ResourceEndpointList") or []:
        if str(entry.get("Protocol") or "").upper() == "WSS":
            endpoint = entry.get("ResourceEndpoint") or ""
            if endpoint:
                return endpoint
    raise RuntimeError("AWS did not return a WSS signaling endpoint.")


# ----------------------------------------------------------------------------
# Agora (shengwang) signaling
# ----------------------------------------------------------------------------
# The cloud camera handshake has three hops:
#   1. POST /work/operation/sendOrder {order_id:"1001", shengwang_rtc_support}
#      returns data.shengwang (appid, channel, rtc_token, client_uid, ...).
#   2. POST Agora's access point to turn that channel into an edge address.
#   3. The dashboard opens a websocket to the edge and relays the Agora
#      join/answer frames; Python builds the ORTC join and the SDP answer.
# The browser is the WebRTC peer, so the AES channel key is wrapped for the
# edge (RSA-OAEP/SHA-256) and the media arrives as ordinary DTLS-SRTP.

class AgoraCredentials:
    """One camera session's short-lived Agora join credentials."""

    def __init__(self, appid, channel, rtc_token, client_uid,
                 device_uid=None, encryption_key="", encryption_mode="",
                 encryption_kdf_salt="", event_id="", msgid="",
                 printer_id=0):
        self.appid = str(appid or "")
        self.channel = str(channel or "")
        self.rtc_token = str(rtc_token or "")
        self.client_uid = int(client_uid or 0)
        self.device_uid = int(device_uid) if device_uid is not None else None
        self.encryption_key = str(encryption_key or "")
        self.encryption_mode = str(encryption_mode or "")
        self.encryption_kdf_salt = str(encryption_kdf_salt or "")
        self.event_id = str(event_id or "")
        self.msgid = str(msgid or "")
        self.printer_id = int(printer_id or 0)

    @property
    def web_encryption_mode(self):
        return self.encryption_mode.lower().replace("_", "-")

    @property
    def is_encrypted(self):
        return bool(
            self.encryption_mode
            and self.encryption_mode.lower() != "none"
            and self.encryption_key
        )

    def __repr__(self):
        return (
            "AgoraCredentials(appid=%s, channel=%s, uid=%s, mode=%s)"
            % (self.appid, self.channel, self.client_uid,
               self.encryption_mode or "none")
        )


def _agora_credentials(order_data, printer_id=0):
    """Parse the order-1001 data block into AgoraCredentials, or None."""
    data = order_data if isinstance(order_data, dict) else {}
    block = data.get("shengwang")
    if not isinstance(block, dict) or not block:
        return None
    appid = block.get("appid") or ""
    channel = block.get("channel") or ""
    token = block.get("rtc_token") or ""
    uid = _as_int(block.get("client_uid") or block.get("uid"))
    if not appid or not channel or not token or not uid:
        raise RuntimeError(
            "The camera response did not include usable Agora credentials.")
    device = data.get("shengwang_device")
    if not isinstance(device, dict):
        device = {}
    return AgoraCredentials(
        appid=appid,
        channel=channel,
        rtc_token=token,
        client_uid=uid,
        device_uid=device.get("uid", block.get("uid")),
        encryption_key=block.get("encryption_key") or "",
        encryption_mode=block.get("encryption_mode") or "",
        encryption_kdf_salt=block.get("encryption_kdf_salt") or "",
        event_id=block.get("event_id") or "",
        msgid=data.get("msgid") or "",
        printer_id=printer_id,
    )


def _agora_ap_post(host, body):
    """POST one choose-server request to an Agora access point."""
    from urllib import request as urlrequest

    boundary = "----anycubic" + uuid.uuid4().hex
    blob = json.dumps(body, separators=(",", ":")).encode("utf-8")
    data = (
        ("--%s\r\nContent-Disposition: form-data; name=\"request\"\r\n"
         "Content-Type: application/json\r\n\r\n") % boundary
    ).encode("utf-8") + blob + ("\r\n--%s--\r\n" % boundary).encode("utf-8")
    req = urlrequest.Request(
        "https://%s%s" % (host, AGORA_AP_PATH),
        data=data,
        headers={
            "Accept": "*/*",
            "Content-Type": "multipart/form-data; boundary=%s" % boundary,
        },
        method="POST",
    )
    with urlrequest.urlopen(req, timeout=AGORA_AP_TIMEOUT) as response:
        raw = response.read().decode("utf-8", "replace")
    return json.loads(raw)


def _agora_parse_ap(payload):
    """Turn an access-point response into the block the join echoes back."""
    bodies = payload.get("response_body") or []
    if not bodies:
        raise RuntimeError("Agora's access point returned no response body.")
    base_detail = payload.get("detail") or {}
    blocks = {}
    rejected = []
    for item in bodies:
        buffer = item.get("buffer") or {}
        try:
            code = int(buffer.get("code", -1))
        except Exception:
            code = -1
        if code != 0:
            # The rejected buffer's detail echoes the credential, so never
            # put it in an error the dashboard or a log can show.
            rejected.append(str(code))
            continue

        detail = dict(base_detail)
        detail.update(buffer.get("detail") or {})
        fingerprints = [
            value.strip()
            for value in str(detail.get("19", "")).split(";")
            if value.strip()
        ]
        addresses = []
        for index, edge in enumerate(buffer.get("edges_services") or []):
            ip = edge.get("ip")
            port = edge.get("port")
            if not ip or not port:
                continue
            try:
                port = int(port)
            except Exception:
                continue
            addresses.append({
                "ip": str(ip),
                "port": port,
                "ticket": str(buffer.get("cert") or ""),
                "fingerprint": (
                    fingerprints[index] if index < len(fingerprints) else ""),
            })
        try:
            flag = int(buffer.get("flag", 0))
        except Exception:
            flag = 0
        blocks[flag] = {
            "code": code,
            "uid": _as_int(buffer.get("uid")),
            "cid": _as_int(buffer.get("cid")),
            "cname": str(buffer.get("cname") or ""),
            "ticket": str(buffer.get("cert") or ""),
            "flag": flag,
            "opid": _as_int(payload.get("opid")),
            "server_ts": _as_int(
                payload.get("enter_ts") or int(_now() * 1000)),
            "detail": detail,
            "addresses": addresses,
        }
    if not blocks:
        raise RuntimeError(
            "Agora rejected the camera token (%s)."
            % (", ".join(rejected[:2]) or "no service block"))
    chosen = blocks.get(4096) or next(iter(blocks.values()))
    if not chosen["addresses"]:
        raise RuntimeError("Agora returned no camera edge address.")
    return chosen


def _agora_choose_server(credentials):
    """Ask Agora which SD-RTN edge serves this channel."""
    body = {
        "appid": credentials.appid,
        "client_ts": int(_now() * 1000),
        "opid": uuid.uuid4().int % 1000000000000,
        "sid": uuid.uuid4().hex.upper(),
        "request_bodies": [{
            "uri": 22,
            "buffer": {
                "cname": credentials.channel,
                "detail": {"11": "CN,GLOBAL", "17": "1", "22": "CN,GLOBAL"},
                "key": credentials.rtc_token,
                "service_ids": [11, 26],
                "uid": credentials.client_uid,
            },
        }],
    }
    errors = []
    for host in AGORA_AP_DOMAINS + AGORA_AP_BACKUPS:
        try:
            return _agora_parse_ap(_agora_ap_post(host, body))
        except Exception as exc:
            errors.append("%s: %s" % (host, exc))
    raise RuntimeError(
        "Could not reach Agora's camera service: " + "; ".join(errors))


def _agora_id():
    return uuid.uuid4().hex[:6]


# ============================================================================
# RSA (standard library only)
# ============================================================================
# The MQTT password and Agora's channel-key wrap are both RSA *public-key*
# operations. They used `cryptography`, whose wheels ship a compiled `_rust`
# extension: OrcaSlicer's Microsoft Store (MSIX) build embeds a Python that
# cannot load it ("DLL load failed while importing _rust"), which took out MQTT
# and the camera. Both operations need only big-integer arithmetic, so they are
# done here with pow() and hashlib instead, and cryptography is no longer
# imported or installed. The smoke test checks the outputs against
# `cryptography` whenever that library is importable.


def _der_load_tlv(buf, offset):
    """Read one DER TLV. Returns ``(tag, value, next_offset)``."""
    if not 0 <= offset < len(buf):
        raise ValueError("truncated DER")
    tag = buf[offset]
    offset += 1
    if tag & 0x1F == 0x1F:
        raise ValueError("high tag numbers are not supported")
    if offset >= len(buf):
        raise ValueError("truncated DER length")
    if buf[offset] & 0x80:
        count = buf[offset] & 0x7F
        offset += 1
        if count == 0 or count > 4 or offset + count > len(buf):
            raise ValueError("unsupported DER length")
        length = int.from_bytes(buf[offset:offset + count], "big")
        offset += count
    else:
        length = buf[offset]
        offset += 1
    if offset + length > len(buf):
        raise ValueError("truncated DER value")
    return tag, buf[offset:offset + length], offset + length


def _rsa_numbers_from_spki(der):
    """Return ``(n, e)`` from a DER SubjectPublicKeyInfo holding an RSA key."""
    tag, body, _ = _der_load_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("not a DER sequence")
    tag, _algorithm, after = _der_load_tlv(body, 0)
    if tag != 0x30:
        raise ValueError("missing algorithm identifier")
    tag, bitstring, _ = _der_load_tlv(body, after)
    if tag != 0x03 or not bitstring:
        raise ValueError("missing public key bits")
    if bitstring[0] != 0:
        raise ValueError("unused bits in the key are not zero")
    tag, key, _ = _der_load_tlv(bitstring[1:], 0)
    if tag != 0x30:
        raise ValueError("not an RSA public key")
    tag, modulus, offset = _der_load_tlv(key, 0)
    if tag != 0x02:
        raise ValueError("missing RSA modulus")
    tag, exponent, _ = _der_load_tlv(key, offset)
    if tag != 0x02:
        raise ValueError("missing RSA exponent")
    return int.from_bytes(modulus, "big"), int.from_bytes(exponent, "big")


_PEM_BLOCK = re.compile(
    r"-----BEGIN [^-]+-----(.*?)-----END [^-]+-----", re.S)


def _rsa_numbers(data):
    """Accept a PEM string/bytes or raw DER and return ``(n, e)``."""
    if isinstance(data, str):
        data = data.encode("ascii", "replace")
    match = _PEM_BLOCK.search(data.decode("ascii", "replace"))
    if match:
        try:
            data = base64.b64decode("".join(match.group(1).split()), validate=True)
        except Exception as exc:
            raise ValueError("bad base64 in PEM: %s" % exc)
    return _rsa_numbers_from_spki(bytes(data))


def _rsa_random(length, rng=None):
    """Random, non-zero filler bytes; ``rng`` makes tests deterministic."""
    if length <= 0:
        return b""
    if rng is None:
        chunk = bytearray(os.urandom(length))
        for index in range(len(chunk)):
            while chunk[index] == 0:
                chunk[index] = os.urandom(1)[0]
        return bytes(chunk)
    out = bytearray()
    while len(out) < length:
        out.extend(rng(length - len(out)))
    return bytes(out[:length])


def _rsa_message_length(n):
    return (n.bit_length() + 7) // 8


def _rsa_pkcs1v15_encrypt(n, e, plaintext, rng=None):
    """EMSA-PKCS1-v1_5 encryption with the public key ``(n, e)``."""
    size = _rsa_message_length(n)
    body = (plaintext if isinstance(plaintext, (bytes, bytearray))
            else str(plaintext).encode("utf-8"))
    if len(body) > size - 11:
        raise ValueError("message too long for this RSA key")
    filler = _rsa_random(size - len(body) - 3, rng)
    block = b"\x00\x02" + filler + b"\x00" + body
    return pow(int.from_bytes(block, "big"), e, n).to_bytes(size, "big")


def _mgf1(seed, length, algorithm=hashlib.sha256):
    out = b""
    counter = 0
    while len(out) < length:
        out += algorithm(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def _xor_bytes(left, right):
    return bytes(a ^ b for a, b in zip(left, right))


def _rsa_oaep_sha256_encrypt(n, e, plaintext, label=b"", rng=None):
    """RSAES-OAEP encryption with SHA-256 for both hashes and the mask."""
    size = _rsa_message_length(n)
    digest_size = hashlib.sha256().digest_size
    body = (plaintext if isinstance(plaintext, (bytes, bytearray))
            else str(plaintext).encode("utf-8"))
    if len(body) > size - 2 * digest_size - 2:
        raise ValueError("message too long for this RSA key")
    label_hash = hashlib.sha256(bytes(label)).digest()
    data_block = (label_hash
                  + b"\x00" * (size - len(body) - 2 * digest_size - 2)
                  + b"\x01" + body)
    seed = _rsa_random(digest_size, rng)
    masked_db = _xor_bytes(data_block, _mgf1(seed, len(data_block)))
    masked_seed = _xor_bytes(seed, _mgf1(masked_db, digest_size))
    return pow(int.from_bytes(
        b"\x00" + masked_seed + masked_db, "big"), e, n).to_bytes(size, "big")


def _agora_wrap_key(encryption_key):
    """RSA-OAEP/SHA-256 wrap the raw channel string for the join message."""
    if not encryption_key:
        raise RuntimeError("Agora's channel is encrypted but no key was sent.")
    try:
        numbers = _rsa_numbers(base64.b64decode(AGORA_PUBLIC_KEY_B64))
    except Exception as exc:
        raise RuntimeError("Could not load Agora's channel key: %s" % exc)
    plaintext = encryption_key.encode("utf-8")
    # A 1024-bit key leaves 62 bytes after OAEP/SHA-256 overhead; a valid
    # Anycubic key is 32 ASCII characters.
    if len(plaintext) > 62:
        raise RuntimeError("The Agora channel key is too long to wrap.")
    wrapped = _rsa_oaep_sha256_encrypt(numbers[0], numbers[1], plaintext)
    return base64.b64encode(wrapped).decode("ascii")


def _agora_validate_salt(salt):
    """Agora's KDF salt is base64 for exactly 32 bytes; pass it through."""
    try:
        raw = base64.b64decode(salt, validate=True)
    except Exception:
        raise RuntimeError("Agora's channel salt is not valid base64.")
    if len(raw) != 32:
        raise RuntimeError("Agora's channel salt has the wrong length.")
    return salt


# --- SDP <-> ORTC -----------------------------------------------------------
# Agora's join message carries an ORTC object, not SDP. These helpers are a
# dependency-free port of the parser used by hass-anycubic (MIT), itself based
# on the Agora Web SDK. The browser's offer and the gateway's answer are the
# only two SDP documents involved.

_SDP_DIRECTIONS = frozenset(
    {"sendrecv", "sendonly", "recvonly", "inactive"})
_SDP_SCALARS = {
    "ice-ufrag": "iceUfrag",
    "ice-pwd": "icePwd",
    "ice-options": "iceOptions",
    "setup": "setup",
    "mid": "mid",
}


def _sdp_parse(sdp):
    session = {"media": []}
    scope = session
    for raw_line in str(sdp or "").splitlines():
        line = raw_line.strip()
        if len(line) < 2 or line[1] != "=":
            continue
        kind, value = line[0], line[2:]
        if kind == "m":
            scope = _sdp_new_media(session, value)
        elif kind == "a":
            _sdp_parse_attribute(scope, session, value)
        elif kind == "v":
            session["version"] = value
        elif kind == "s":
            session["name"] = value
        elif kind == "o":
            parts = value.split()
            if len(parts) >= 6:
                session["origin"] = {
                    "username": parts[0], "sessionId": parts[1],
                    "sessionVersion": parts[2], "netType": parts[3],
                    "ipVer": parts[4], "address": parts[5],
                }
    return session


def _sdp_new_media(session, value):
    parts = value.split()
    if len(parts) < 3:
        raise RuntimeError("The camera offer has a malformed media line.")
    try:
        port = int(parts[1])
    except ValueError:
        raise RuntimeError("The camera offer has a malformed media port.")
    media = {
        "type": parts[0], "port": port, "protocol": parts[2],
        "payloads": " ".join(parts[3:]), "rtp": [], "fmtp": [],
        "rtcpFb": [], "ext": [], "fingerprints": [],
    }
    session["media"].append(media)
    return media


def _sdp_parse_attribute(scope, session, value):
    name, sep, rest = value.partition(":")
    payload = rest if sep else None
    if name in _SDP_DIRECTIONS:
        scope["direction"] = name
        return
    if name == "extmap-allow-mixed":
        session["extmapAllowMixed"] = True
        return
    if name == "rtcp-mux":
        scope["rtcpMux"] = True
        return
    if name in _SDP_SCALARS and payload is not None:
        scope[_SDP_SCALARS[name]] = payload
        return
    if payload is None:
        return
    if name == "fingerprint":
        parts = payload.split()
        if len(parts) >= 2:
            entry = {"hash": parts[0], "fingerprint": parts[1]}
            scope.setdefault("fingerprints", []).append(entry)
            scope["fingerprint"] = entry
    elif name == "rtpmap":
        parts = payload.split(None, 1)
        if len(parts) < 2:
            return
        try:
            payload_type = int(parts[0])
        except ValueError:
            return
        fields = parts[1].split("/")
        scope.setdefault("rtp", []).append({
            "payload": payload_type,
            "codec": fields[0],
            "rate": (int(fields[1])
                     if len(fields) > 1 and fields[1].isdigit() else 90000),
            "encoding": fields[2] if len(fields) > 2 else None,
        })
    elif name == "fmtp":
        parts = payload.split(None, 1)
        if not parts:
            return
        try:
            payload_type = int(parts[0])
        except ValueError:
            return
        scope.setdefault("fmtp", []).append({
            "payload": payload_type,
            "config": parts[1] if len(parts) > 1 else "",
        })
    elif name == "rtcp-fb":
        parts = payload.split()
        if len(parts) < 2:
            return
        if parts[0] == "*":
            payload_type = "*"
        else:
            try:
                payload_type = int(parts[0])
            except ValueError:
                return
        scope.setdefault("rtcpFb", []).append({
            "payload": payload_type,
            "type": parts[1],
            "subtype": " ".join(parts[2:]) if len(parts) > 2 else None,
        })
    elif name == "extmap":
        parts = payload.split()
        if len(parts) < 2:
            return
        try:
            entry = int(parts[0].split("/", 1)[0])
        except ValueError:
            return
        scope.setdefault("ext", []).append({
            "value": entry, "uri": parts[1]})
    elif name == "candidate":
        parts = payload.removeprefix("candidate:").split()
        if len(parts) < 8 or parts[6] != "typ":
            return
        try:
            candidate = {
                "foundation": parts[0],
                "protocol": parts[2],
                "priority": int(parts[3]),
                "ip": parts[4],
                "port": int(parts[5]),
                "type": parts[7],
            }
        except (TypeError, ValueError):
            return
        scope.setdefault("candidates", []).append(candidate)
    elif name == "group":
        parts = payload.split()
        if parts:
            session.setdefault("groups", []).append({
                "type": parts[0], "mids": " ".join(parts[1:])})
    elif name == "msid-semantic":
        parts = payload.split()
        if parts:
            session["msidSemantic"] = {
                "semantic": parts[0],
                "token": parts[1] if len(parts) > 1 else "",
            }


def _sdp_capabilities():
    return {
        "audioCodecs": [], "audioExtensions": [],
        "videoCodecs": [], "videoExtensions": [],
    }


def _sdp_codec(rtp, media):
    payload_type = rtp["payload"]
    feedbacks = [
        {"type": item["type"], "parameter": item["subtype"]}
        for item in media.get("rtcpFb", [])
        if item["payload"] in (payload_type, "*")
    ]
    parameters = {}
    for item in media.get("fmtp", []):
        if item["payload"] != payload_type:
            continue
        for part in str(item.get("config", "")).split(";"):
            key, sep, value = part.partition("=")
            if sep:
                parameters[key.strip()] = value.strip()
    return {
        "payloadType": payload_type,
        "rtpMap": {
            "encodingName": rtp["codec"],
            "clockRate": rtp["rate"],
            "encodingParameters": rtp["encoding"],
        },
        "rtcpFeedbacks": feedbacks,
        "fmtp": {"parameters": parameters},
    }


def _sdp_transport(session):
    ice = {}
    dtls = {}
    candidates = []
    for scope in list(session.get("media", [])) + [session]:
        if not ice and scope.get("iceUfrag"):
            ice = {
                "iceUfrag": scope.get("iceUfrag"),
                "icePwd": scope.get("icePwd"),
            }
        if not dtls and scope.get("fingerprints"):
            dtls = {
                "fingerprints": [
                    {"hashFunction": item["hash"],
                     "fingerprint": item["fingerprint"]}
                    for item in scope["fingerprints"]
                ],
            }
        for candidate in scope.get("candidates", []):
            if candidate not in candidates:
                candidates.append(candidate)
    if candidates:
        ice["candidates"] = candidates
    dtls["role"] = "client"
    return ice, dtls


def _sdp_offer_to_ortc(session):
    ice, dtls = _sdp_transport(session)
    if not ice.get("iceUfrag") or not ice.get("icePwd"):
        raise RuntimeError("The camera offer carries no ICE credentials.")
    if not dtls.get("fingerprints"):
        raise RuntimeError("The camera offer carries no DTLS fingerprint.")
    send = _sdp_capabilities()
    recv = _sdp_capabilities()
    for media in session.get("media", []):
        media_type = media.get("type")
        if media_type not in ("audio", "video"):
            continue
        codecs = [_sdp_codec(rtp, media) for rtp in media.get("rtp", [])]
        extensions = [
            {"entry": item["value"], "extensionName": item["uri"]}
            for item in media.get("ext", [])
        ]
        direction = media.get("direction", "sendrecv")
        if direction == "sendonly":
            targets = [send]
        elif direction == "recvonly":
            targets = [recv]
        elif direction == "inactive":
            targets = []
        else:
            targets = [send, recv]
        for target in targets:
            target["%sCodecs" % media_type].extend(codecs)
            target["%sExtensions" % media_type].extend(extensions)
    return {
        "iceParameters": ice,
        "dtlsParameters": dtls,
        "rtpCapabilities": {"send": send, "recv": recv},
        "version": "2",
    }


def _sdp_parse_offer(offer_sdp):
    session = _sdp_parse(offer_sdp)
    media_sections = session.get("media", [])
    if not media_sections:
        raise RuntimeError("The camera offer contains no media sections.")
    ice, _ = _sdp_transport(session)
    audio_extensions = []
    video_extensions = []
    for media in media_sections:
        if media.get("type") == "video":
            target = video_extensions
        elif media.get("type") == "audio":
            target = audio_extensions
        else:
            continue
        target.extend(
            {"entry": item["value"], "extensionName": item["uri"]}
            for item in media.get("ext", [])
        )
    bundle_mids = " ".join(
        str(item.get("mid", index))
        for index, item in enumerate(media_sections))
    for group in session.get("groups", []):
        if group.get("type") == "BUNDLE":
            bundle_mids = group["mids"]
            break
    return {
        "parsed": session,
        "media": media_sections,
        "ice_ufrag": ice.get("iceUfrag") or "",
        "ice_pwd": ice.get("icePwd") or "",
        "bundle_mids": bundle_mids,
        "extmap_allow_mixed": bool(session.get("extmapAllowMixed")),
        "audio_extensions": audio_extensions,
        "video_extensions": video_extensions,
    }


def _sdp_select_capabilities(ortc):
    capabilities = ortc.get("rtpCapabilities") or {}
    for key in ("sendrecv", "recv", "send"):
        block = capabilities.get(key)
        if block:
            return block
    return capabilities


def _sdp_fingerprint_line(dtls):
    for item in dtls.get("fingerprints", []):
        value = item.get("fingerprint")
        if value:
            algorithm = (
                item.get("hashFunction") or item.get("algorithm") or "sha-256")
            return "%s %s" % (algorithm, value)
    raise RuntimeError("Agora's answer carries no DTLS fingerprint.")


def _sdp_candidate_lines(candidates):
    lines = []
    for index, item in enumerate(candidates or []):
        address = item.get("ip") or item.get("address")
        port = item.get("port")
        if not address or not port:
            continue
        lines.append(
            "a=candidate:%s 1 %s %s %s %s typ %s" % (
                item.get("foundation", "agora%s" % index),
                item.get("protocol", "udp"),
                item.get("priority", 2103266323),
                address, port, item.get("type", "host"),
            )
        )
    return lines


def _sdp_answer_direction(offered):
    return {
        "sendonly": "recvonly",
        "recvonly": "sendonly",
        "sendrecv": "sendrecv",
    }.get(offered, "inactive")


def _sdp_codec_lines(codecs):
    lines = []
    for codec in codecs:
        payload_type = codec.get("payloadType")
        rtp_map = codec.get("rtpMap") or {}
        name = rtp_map.get("encodingName", "")
        clock_rate = rtp_map.get("clockRate", 90000)
        encoding = rtp_map.get("encodingParameters")
        suffix = "/%s" % encoding if encoding else ""
        lines.append(
            "a=rtpmap:%s %s/%s%s" % (
                payload_type, name, clock_rate, suffix))
        for feedback in codec.get("rtcpFeedbacks", []):
            parameter = feedback.get("parameter")
            tail = " %s" % parameter if parameter else ""
            lines.append(
                "a=rtcp-fb:%s %s%s" % (
                    payload_type, feedback.get("type"), tail))
        parameters = (codec.get("fmtp") or {}).get("parameters") or {}
        if parameters:
            config = ";".join(
                "%s=%s" % (key, value) for key, value in parameters.items())
            lines.append("a=fmtp:%s %s" % (payload_type, config))
    return lines


def _sdp_extension_lines(offered, accepted):
    offered_ids = {
        item.get("extensionName"): item.get("entry") for item in offered}
    return [
        "a=extmap:%s %s" % (offered_ids[name], name)
        for item in accepted
        if (name := item.get("extensionName")) in offered_ids
    ]


def _sdp_ssrc_lines(stream):
    if not stream:
        return []
    cname = stream.get("cname") or "agora"
    ssrc = stream.get("ssrc")
    rtx_ssrc = stream.get("rtx_ssrc")
    lines = [
        "a=msid:agora agora-video",
        "a=ssrc:%s cname:%s" % (ssrc, cname),
        "a=ssrc:%s msid:agora agora-video" % ssrc,
        "a=ssrc:%s mslabel:agora" % ssrc,
        "a=ssrc:%s label:agora-video" % ssrc,
    ]
    if rtx_ssrc is not None:
        lines.append("a=ssrc-group:FID %s %s" % (ssrc, rtx_ssrc))
        lines.append("a=ssrc:%s cname:%s" % (rtx_ssrc, cname))
    return lines


def _sdp_media_answer(media, index, capabilities, offer_info,
                      ice_ufrag, ice_pwd, fingerprint, candidates, stream):
    media_type = str(media.get("type", "video"))
    codecs = capabilities.get("%sCodecs" % media_type) or []
    accepted_extensions = (
        capabilities.get("%sExtensions" % media_type) or [])
    offered_extensions = (
        offer_info["audio_extensions"] if media_type == "audio"
        else offer_info["video_extensions"])
    direction = _sdp_answer_direction(
        str(media.get("direction", "sendrecv")))
    payload_types = [str(item.get("payloadType")) for item in codecs]
    if not payload_types:
        payload_types = str(media.get("payloads", "")).split()
        direction = "inactive"
    mid = str(media.get("mid", index))
    lines = [
        "m=%s 9 UDP/TLS/RTP/SAVPF %s" % (
            media_type, " ".join(payload_types)),
        "c=IN IP4 127.0.0.1",
        "a=rtcp:9 IN IP4 0.0.0.0",
        "a=ice-ufrag:%s" % ice_ufrag,
        "a=ice-pwd:%s" % ice_pwd,
        "a=ice-options:trickle",
        "a=fingerprint:%s" % fingerprint,
        "a=setup:active",
        "a=mid:%s" % mid,
    ]
    lines.extend(candidates)
    lines.extend(_sdp_extension_lines(
        offered_extensions, accepted_extensions))
    lines.extend(["a=%s" % direction, "a=rtcp-mux", "a=rtcp-rsize"])
    lines.extend(_sdp_codec_lines(codecs))
    if media_type == "video" and direction != "inactive":
        lines.extend(_sdp_ssrc_lines(stream))
    return lines


def _sdp_build_answer(ortc, offer_info, stream=None):
    ice = ortc.get("iceParameters") or {}
    capabilities = _sdp_select_capabilities(ortc)
    fingerprint = _sdp_fingerprint_line(ortc.get("dtlsParameters") or {})
    ice_ufrag = ice.get("iceUfrag") or uuid.uuid4().hex[:8]
    ice_pwd = ice.get("icePwd") or uuid.uuid4().hex
    media_sections = offer_info.get("media") or []
    if not media_sections:
        raise RuntimeError("The camera offer has nothing to answer.")
    lines = [
        "v=0",
        "o=- 0 0 IN IP4 127.0.0.1",
        "s=AgoraGateway",
        "t=0 0",
        "a=group:BUNDLE %s" % offer_info["bundle_mids"],
        "a=msid-semantic: WMS",
        "a=ice-lite",
    ]
    if offer_info["extmap_allow_mixed"]:
        lines.append("a=extmap-allow-mixed")
    candidates = _sdp_candidate_lines(ice.get("candidates") or [])
    for index, media in enumerate(media_sections):
        lines.extend(_sdp_media_answer(
            media, index, capabilities, offer_info,
            ice_ufrag, ice_pwd, fingerprint, candidates, stream))
    return "\r\n".join(lines) + "\r\n"


# --- gateway messages -------------------------------------------------------

def _agora_subscribe(uid, ssrc):
    return {
        "_id": _agora_id(),
        "_type": "subscribe",
        "_message": {
            "stream_id": uid,
            "stream_type": "video",
            "mode": AGORA_CHANNEL_MODE,
            "codec": AGORA_CHANNEL_CODEC,
            "p2p_id": 1,
            "twcc": True,
            "rtx": True,
            "extend": "",
            "ssrcId": ssrc,
        },
    }


def _agora_video_info(message):
    uid = _as_int(message.get("uid"))
    ssrc = _as_int(message.get("ssrcId"))
    if not uid or not ssrc:
        return None
    if message.get("video") is False:
        return None
    rtx = message.get("rtxSsrcId")
    return {
        "uid": uid,
        "ssrc": ssrc,
        "rtx_ssrc": _as_int(rtx) if rtx is not None else None,
        "cname": message.get("cname") or "",
    }


def _agora_find_video_streams(payload):
    found = []
    seen = set()

    def visit(node):
        if isinstance(node, dict):
            info = None
            looks_like_video = (
                node.get("video") is True
                or node.get("stream_type") == "video"
                or node.get("type") == "video"
                or node.get("codec") in ("h264", "h265")
                or node.get("rtxSsrcId") is not None
            )
            if looks_like_video:
                info = _agora_video_info(node)
            if info:
                key = (info["uid"], info["ssrc"])
                if key not in seen:
                    seen.add(key)
                    found.append(info)
            for value in node.values():
                visit(value)
        elif isinstance(node, list):
            for value in node:
                visit(value)

    visit(payload)
    return found


def _agora_merge_fingerprints(ortc, ap_response):
    dtls = ortc.setdefault("dtlsParameters", {})
    fingerprints = dtls.setdefault("fingerprints", [])
    seen = {
        str(item.get("fingerprint", "")).lower()
        for item in fingerprints if item.get("fingerprint")
    }
    for address in ap_response.get("addresses", []):
        value = address.get("fingerprint")
        if not value:
            continue
        algorithm, _, fingerprint = value.partition(" ")
        if not fingerprint:
            algorithm, fingerprint = "sha-256", value
        if fingerprint.lower() in seen:
            continue
        fingerprints.append({
            "hashFunction": algorithm or "sha-256",
            "fingerprint": fingerprint,
        })
        seen.add(fingerprint.lower())


def _agora_join_message(credentials, ap_response, edge, ortc, session_id):
    ap_payload = {
        "code": ap_response["code"],
        "server_ts": ap_response["server_ts"],
        "uid": ap_response["uid"],
        "cid": ap_response["cid"],
        "cname": ap_response["cname"],
        "detail": ap_response["detail"],
        "flag": ap_response["flag"],
        "opid": ap_response["opid"],
        "cert": ap_response["ticket"],
        "ticket": ap_response["ticket"],
    }
    if edge.get("ticket"):
        ap_payload["ticket"] = edge["ticket"]
    body = {
        "p2p_id": 1,
        "session_id": session_id,
        "app_id": credentials.appid,
        "channel_key": credentials.rtc_token,
        "channel_name": credentials.channel,
        "sdk_version": AGORA_SDK_VERSION,
        "browser": AGORA_BROWSER_UA,
        "process_id": "process-%s" % uuid.uuid4().hex[:16],
        "mode": AGORA_CHANNEL_MODE,
        "codec": AGORA_CHANNEL_CODEC,
        "role": AGORA_ROLE,
        "has_changed_gateway": False,
        "ap_response": ap_payload,
        "extend": "",
        "details": {},
        "features": {"rejoin": True},
        "attributes": {
            "userAttributes": {
                "enableAudioMetadata": False,
                "enableAudioPts": False,
                "enablePublishedUserList": True,
                "maxSubscription": 50,
                "enableUserLicenseCheck": True,
                "enableRTX": True,
                "enableInstantVideo": False,
                "enableDataStream2": False,
                "enableAutFeedback": True,
                "enableUserAutoRebalanceCheck": True,
                "enableXR": True,
                "enableLossbasedBwe": True,
                "enableAutCC": True,
                "enablePreallocPC": False,
                "enablePubTWCC": False,
                "enableSubTWCC": True,
                "enablePubRTX": True,
                "enableSubRTX": True,
            },
        },
        "join_ts": int(_now() * 1000),
        "ortc": ortc,
    }
    if credentials.is_encrypted:
        body["aes_mode"] = credentials.web_encryption_mode
        body["aes_secret"] = _agora_wrap_key(credentials.encryption_key)
        body["aes_encrypt"] = True
        if credentials.encryption_kdf_salt:
            body["aes_salt"] = _agora_validate_salt(
                credentials.encryption_kdf_salt)
    return {
        "_id": _agora_id(),
        "_type": "join_v3",
        "_message": body,
    }


def _agora_describe(response):
    message = response.get("_message")
    if isinstance(message, dict):
        code = message.get("code") or message.get("error_code")
        reason = (
            message.get("reason") or message.get("error_str")
            or message.get("error"))
        if code == 2028:
            return "code 2028 (ILLEGAL_AES_PASSWORD)"
        if code is not None or reason is not None:
            return "code %s: %s" % (code, reason)
    return "result=%s" % response.get("_result")


class AgoraSession(threading.Thread):
    """Broker one browser camera session through Agora's signaling gateway.

    The dashboard owns the websocket; this thread owns the protocol. Frames
    from the page arrive on ``frames`` and messages back to the page are
    posted with ``post_message``. Keeping the socket in the browser is what
    avoids needing a per-session permission for the dynamic edge host.
    """

    def __init__(self, page, credentials, offer_sdp, generation):
        threading.Thread.__init__(
            self, name="anycubic-agora", daemon=True)
        self.page = page
        self.credentials = credentials
        self.offer_sdp = offer_sdp
        self.generation = generation
        self.frames = queue.Queue()
        self.closed = False
        self.streams = {}
        self.answer_sent = False

    # -- messaging ---------------------------------------------------------

    def feed(self, data):
        if not self.closed:
            self.frames.put(data)

    def stop(self):
        self.closed = True
        self.frames.put(None)

    def _post(self, payload):
        # A stop or a reconnect bumps the generation; never let a worker from
        # a superseded session talk to the dashboard or close the new camera.
        if self.closed or self.generation != _webcam_generation:
            return
        try:
            self.page.post_message(payload)
        except Exception:
            pass

    def _send(self, message):
        self._post({
            "type": "webcam_agora_send",
            "message": json.dumps(message),
            "session": self.generation,
        })

    def _next(self, timeout):
        try:
            item = self.frames.get(timeout=max(0.05, timeout))
        except queue.Empty:
            return ""
        if item is None:
            self.closed = True
            return None
        return item

    def _parse(self, raw):
        try:
            payload = json.loads(raw)
        except Exception:
            return None
        return payload if isinstance(payload, dict) else None

    def _fail(self, message):
        if self.closed:
            return
        if self.generation != _webcam_generation:
            self.stop()
            return
        self._post({
            "type": "webcam",
            "state": "error",
            "error": message,
        })
        with STATE.lock:
            if STATE.camera_state in ("starting", "connecting", "live"):
                STATE.camera_state = "error"
                STATE.camera_error = message
                STATE.camera_started = 0.0
        try:
            camera_close(self.credentials.printer_id, timeout=10)
        except Exception:
            pass
        self.stop()

    # -- gateway events ----------------------------------------------------

    def _handle_event(self, payload):
        event = payload.get("_type")
        message = payload.get("_message") or {}
        if event == "on_add_video_stream":
            info = _agora_video_info(message)
            if info:
                key = (info["uid"], info["ssrc"])
                self.streams[key] = info
                self._send(_agora_subscribe(info["uid"], info["ssrc"]))
        elif event == "on_remove_video_stream":
            uid = _as_int(message.get("uid"))
            for key in list(self.streams):
                if key[0] == uid:
                    self.streams.pop(key, None)
        elif event == "on_crypt_error":
            self._fail(
                "Agora rejected the camera channel encryption: %s" % message)
        elif event == "on_p2p_lost":
            self._fail("Agora lost the camera media path.")
        elif event == "on_token_privilege_did_expire":
            self._fail("The camera token expired. Start the camera again.")
        elif event == "error":
            # The gateway emits non-fatal errors during normal reconnects.
            pass

    # -- lifecycle ---------------------------------------------------------

    def run(self):
        try:
            offer_info = _sdp_parse_offer(self.offer_sdp)
            ortc = _sdp_offer_to_ortc(offer_info["parsed"])
            ap_response = _agora_choose_server(self.credentials)
            if self.closed:
                return
            edge = ap_response["addresses"][0]
            session_id = uuid.uuid4().hex
            join = _agora_join_message(
                self.credentials, ap_response, edge, ortc, session_id)
            join_id = join["_id"]
            ws_url = "wss://%s.edge.agora.io:%s" % (
                edge["ip"].replace(".", "-"), edge["port"])
            self._post({
                "type": "webcam_agora_join",
                "ws_url": ws_url,
                "join": json.dumps(join),
                "session": self.generation,
            })

            # The browser forwards every gateway frame here. The first one
            # that carries our join id is the answer to the join.
            message = None
            deadline = time.monotonic() + AGORA_JOIN_TIMEOUT
            while not self.closed:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError(
                        "Agora did not answer the camera join request.")
                raw = self._next(remaining)
                if raw is None:
                    return
                payload = self._parse(raw) if raw else None
                if not payload:
                    continue
                if payload.get("_id") == join_id:
                    if payload.get("_result") != "success":
                        raise RuntimeError(
                            "Agora rejected the camera join: %s"
                            % _agora_describe(payload))
                    message = payload.get("_message") or {}
                    break
                self._handle_event(payload)
            if self.closed:
                return

            reply_ortc = message.get("ortc") if message else None
            if not isinstance(reply_ortc, dict) or not reply_ortc:
                raise RuntimeError(
                    "Agora accepted the camera join but sent no media "
                    "parameters.")
            _agora_merge_fingerprints(reply_ortc, ap_response)
            self._send({
                "_id": _agora_id(),
                "_type": "set_client_role",
                "_message": {
                    "role": AGORA_ROLE,
                    "level": 0,
                    "client_ts": int(_now() * 1000),
                },
            })
            for info in _agora_find_video_streams(message):
                self.streams[(info["uid"], info["ssrc"])] = info
                self._send(_agora_subscribe(info["uid"], info["ssrc"]))

            # The remote SSRC must be in the first answer; the browser cannot
            # learn it later without a renegotiation the gateway does not
            # support. Wait briefly for the printer to start publishing.
            deadline = time.monotonic() + AGORA_STREAM_ANNOUNCE_TIMEOUT
            while (not self.streams and not self.closed
                   and time.monotonic() < deadline):
                raw = self._next(min(0.5, deadline - time.monotonic()))
                if raw is None:
                    return
                payload = self._parse(raw) if raw else None
                if payload:
                    self._handle_event(payload)
            if self.closed:
                return

            stream = next(iter(self.streams.values()), None)
            answer = _sdp_build_answer(reply_ortc, offer_info, stream)
            self.answer_sent = True
            self._post({
                "type": "webcam_agora_answer",
                "sdp": answer,
                "session": self.generation,
            })

            while not self.closed:
                raw = self._next(1.0)
                if raw is None:
                    return
                payload = self._parse(raw) if raw else None
                if payload:
                    self._handle_event(payload)
        except Exception as exc:
            self._fail("Agora camera failed: %s" % exc)


class PluginState:
    def __init__(self):
        self.lock = threading.RLock()
        self.pc_id = uuid.uuid4().hex.upper()
        self.workbench_token = ""
        self.token_exp = 0
        self.email = ""
        self.printer = None
        self.failed_token_sha = ""
        self.status_payload = None
        self.print_payload = None
        self.project = None          # active cloud project (id + pause state)
        self.project_ts = 0.0
        self.project_error = ""
        self.mqtt_service = None
        self.monitoring = False
        self.mqtt_connected = False
        self.mqtt_error = ""
        self.last_message_ts = 0.0
        self.camera_state = "idle"   # idle | starting | connecting | live | error
        self.camera_error = ""
        self.camera_started = 0.0
        self.video_payload = None
        self.video_ts = 0.0
        self.notice = ""
        self.notice_error = False
        self.recent_messages = []
        self.watch_dir = DEFAULT_WATCH_DIR
        self.bridge_api_key = ""
        self.upload = None
        self.pending = None          # uploaded print waiting for the ACE mapping
        self.last_slice = None       # numbers of the latest Orca slice (cost card)
        self.live_follower = False   # another window owns the live connection
        self.live_note = ""
        self._state_mtime = 0
        self._load()

    # ---- persistence -------------------------------------------------------

    @staticmethod
    def _state_file_mtime() -> int:
        try:
            return os.stat(STATE_PATH).st_mtime_ns
        except OSError:
            return 0

    def _load(self):
        try:
            with open(STATE_PATH, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except Exception:
            self._state_mtime = self._state_file_mtime()
            return
        if not isinstance(data, dict):
            self._state_mtime = self._state_file_mtime()
            return
        self.pc_id = data.get("pc_id") or self.pc_id
        self.workbench_token = data.get("workbench_token") or ""
        self.token_exp = int(data.get("token_exp") or 0)
        self.email = data.get("email") or ""
        self.printer = data.get("printer") if isinstance(data.get("printer"), dict) else None
        self.failed_token_sha = data.get("failed_token_sha") or ""
        self.watch_dir = data.get("watch_dir") or DEFAULT_WATCH_DIR
        self.bridge_api_key = data.get("bridge_api_key") or ""
        self._state_mtime = self._state_file_mtime()

    def reload_if_changed(self) -> bool:
        """Pick up a state.json rewritten by another process (CLI sign-in, reinstall)."""
        mtime = self._state_file_mtime()
        with self.lock:
            if mtime == self._state_mtime:
                return False
            self._load()
        return True

    def save(self):
        with self.lock:
            data = {
                "pc_id": self.pc_id,
                "workbench_token": self.workbench_token,
                "token_exp": self.token_exp,
                "email": self.email,
                "printer": self.printer,
                "failed_token_sha": self.failed_token_sha,
                "watch_dir": self.watch_dir,
                "bridge_api_key": self.bridge_api_key,
            }
        tmp = STATE_PATH + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2)
            os.replace(tmp, STATE_PATH)
            self._state_mtime = self._state_file_mtime()
        except Exception:
            try:
                os.remove(tmp)
            except Exception:
                pass

    # ---- auth --------------------------------------------------------------

    def is_logged_in(self) -> bool:
        with self.lock:
            return bool(self.workbench_token) and (self.token_exp == 0 or _now() < self.token_exp - 60)

    def set_notice(self, text: str, error: bool = False):
        with self.lock:
            self.notice = text or ""
            self.notice_error = bool(error)

    def take_notice(self):
        with self.lock:
            text, err = self.notice, self.notice_error
            self.notice, self.notice_error = "", False
        return text, err

    # ---- upload progress ---------------------------------------------------

    def set_upload(self, value):
        with self.lock:
            self.upload = dict(value) if isinstance(value, dict) else None

    def patch_upload(self, **fields):
        with self.lock:
            upload = dict(self.upload or {})
            upload.update(fields)
            self.upload = upload
            return dict(upload)

    def upload_active(self) -> bool:
        with self.lock:
            upload = self.upload or {}
        return bool(upload) and not upload.get("done")


STATE = PluginState()


# ============================================================================
# Auth / cloud API
# ============================================================================

def login_with_rs256(rs256_token: str):
    """Exchange an RS256 access token for a workbench token. Returns (ok, message)."""
    global _projects_ts

    token = _extract_access_token(rs256_token)
    if not token or token.count(".") != 2:
        return False, "That does not look like a JWT. Paste the RS256 access token from the Anycubic Slicer Next logs."

    try:
        resp = _http_json(
            "POST",
            LOGIN_PATH,
            {"device_type": DEVICE_TYPE, "access_token": token, "pc_id": STATE.pc_id},
        )
    except Exception as exc:
        return False, "Login request failed: %s" % exc

    if resp.get("code") != 1:
        return False, "Login rejected (code %s): %s" % (resp.get("code"), resp.get("msg"))

    data = resp.get("data") or {}
    workbench = data.get("token") or ""
    if not workbench:
        return False, "Login succeeded but no token was returned."

    email = ""
    user = data.get("user") or {}
    if isinstance(user, dict):
        email = user.get("user_email") or ""
    if not email:
        email = _jwt_payload(token).get("email") or ""

    with STATE.lock:
        STATE.workbench_token = workbench
        STATE.token_exp = _jwt_exp(workbench) or int(_now() + 86400)
        STATE.email = email or STATE.email
        STATE.failed_token_sha = ""
        STATE.project = None
        STATE.project_ts = 0.0
        STATE.project_error = ""
    with _projects_lock:
        _projects_ts = 0.0
    STATE.save()
    return True, "Signed in as %s" % (STATE.email or "your Anycubic account")


def get_printers():
    """Return the account's FDM printers."""
    with STATE.lock:
        token = STATE.workbench_token
    if not token:
        raise RuntimeError("Not signed in.")

    body = {
        "page": 1, "limit": 1000, "is_farm": 0, "query_status": 0,
        "printer_id": 0, "machine_type": 0, "bulk_id": 0, "query_project": 0,
        "sort_by": 0, "type": "FDM", "label_name": None,
        "printer_ids": [],
        "ams_info": {"use_ams": False, "padding2": 0, "padding1": 0,
                     "padding": 0, "ams_box_mapping": []},
    }
    resp = _http_json("POST", PRINTERS_PATH, body, token=token)
    if resp.get("code") != 1:
        raise RuntimeError("getPrinters failed (code %s): %s" % (resp.get("code"), resp.get("msg")))
    data = resp.get("data")
    return data if isinstance(data, list) else []


def get_projects(limit=20):
    """Return the account's newest print tasks (cloud project records)."""
    with STATE.lock:
        token = STATE.workbench_token
    if not token:
        raise RuntimeError("Not signed in.")

    query = "%s?page=1&limit=%d" % (PROJECTS_PATH, max(1, int(limit)))
    resp = _http_json("GET", query, None, token=token)
    if resp.get("code") != 1:
        raise RuntimeError("getProjects failed (code %s): %s" % (resp.get("code"), resp.get("msg")))
    data = resp.get("data")
    return data if isinstance(data, list) else []


def _project_status(project):
    return _as_int(project.get("print_status")) if isinstance(project, dict) else None


def _project_active(project):
    return _project_status(project) in ACTIVE_PROJECT_STATES


def _project_paused(project):
    """A paused job keeps print_status=1 and sets pause to a non-zero value."""
    if not _project_active(project):
        return False
    return _as_int(project.get("pause")) not in (None, 0)


def _project_settings(project):
    """The project's ``settings`` field is a JSON string with layer details."""
    raw = project.get("settings") if isinstance(project, dict) else None
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip().startswith("{"):
        try:
            value = json.loads(raw)
        except Exception:
            return {}
        return value if isinstance(value, dict) else {}
    return {}


def _project_for_printer(project, printer_id):
    pid = _as_int(project.get("printer_id")) if isinstance(project, dict) else None
    wanted = _as_int(printer_id)
    return pid is not None and wanted is not None and pid == wanted


def find_active_project(projects, printer_id):
    """Newest active project for ``printer_id``, or None."""
    for project in projects or []:
        if _project_for_printer(project, printer_id) and _project_active(project):
            return project
    return None


def select_printer(printer: dict):
    global _projects_ts

    if not isinstance(printer, dict):
        return
    keep = {}
    for key in ("id", "key", "machine_type", "name", "model", "device_status",
                "is_printing", "machine_mac", "version", "parameter",
                "last_update_time", "reason", "ready_status",
                "multi_color_box", "max_box_num"):
        if key in printer:
            keep[key] = printer[key]
    with STATE.lock:
        old_id = (STATE.printer or {}).get("id")
        STATE.printer = keep
        if old_id != keep.get("id"):
            STATE.project = None
            STATE.project_ts = 0.0
            STATE.project_error = ""
            # Maker Vita fix: MQTT reports belong to the previous printer. An
            # idle printer sends no print report, so a stale one would keep
            # showing the other printer's job on this dashboard.
            STATE.status_payload = None
            STATE.print_payload = None
            STATE.last_message_ts = 0.0
            STATE.recent_messages = []
    with _projects_lock:
        if old_id != keep.get("id"):
            _projects_ts = 0.0
    STATE.save()


# The cloud's getPrinters record is the only source of the online/offline flag,
# and it is a snapshot: cached at login it would keep saying "offline" forever
# after the printer comes back. Re-fetch it in the background, at most every
# two minutes, so the dashboard and the MQTT badge agree.
REFRESH_INTERVAL = 120.0
_refresh_lock = threading.Lock()
_refresh_ts = 0.0
_refresh_thread = None


def refresh_printer(force: bool = False):
    global _refresh_ts, _refresh_thread

    with STATE.lock:
        printer = dict(STATE.printer or {})
        logged_in = STATE.is_logged_in()
    if not logged_in or not printer.get("id"):
        return

    now = _now()
    with _refresh_lock:
        if not force and (now - _refresh_ts) < REFRESH_INTERVAL:
            return
        if _refresh_thread is not None and _refresh_thread.is_alive():
            return
        _refresh_ts = now

        def worker():
            try:
                wanted = printer.get("id")
                for item in get_printers():
                    if item.get("id") == wanted:
                        select_printer(item)
                        return
            except Exception:
                pass

        _refresh_thread = threading.Thread(
            target=worker, name="anycubic-refresh", daemon=True)
        _refresh_thread.start()


# Active-project state is only needed for the control buttons. It is cached so
# build_status() never performs network I/O on the UI thread, and refreshed on
# a background thread at most every PROJECT_REFRESH_INTERVAL seconds.
_projects_lock = threading.Lock()
_projects_ts = 0.0
_projects_thread = None


def refresh_project(force: bool = False):
    global _projects_ts, _projects_thread

    with STATE.lock:
        printer = dict(STATE.printer or {})
        logged_in = STATE.is_logged_in()
    printer_id = printer.get("id")
    if not logged_in or not printer_id:
        with STATE.lock:
            STATE.project = None
            STATE.project_ts = 0.0
            STATE.project_error = ""
        return

    now = _now()
    with _projects_lock:
        if not force and (now - _projects_ts) < PROJECT_REFRESH_INTERVAL:
            return
        if _projects_thread is not None and _projects_thread.is_alive():
            return
        _projects_ts = now

        def worker():
            try:
                projects = get_projects()
            except Exception as exc:
                with STATE.lock:
                    STATE.project_error = str(exc)
                return
            with STATE.lock:
                wanted = (STATE.printer or {}).get("id")
            active = find_active_project(projects, wanted)
            with STATE.lock:
                STATE.project = dict(active) if active else None
                STATE.project_ts = _now()
                STATE.project_error = ""

        _projects_thread = threading.Thread(
            target=worker, name="anycubic-project", daemon=True)
        _projects_thread.start()


# ============================================================================
# MQTT service
# ============================================================================

def _skip_wildcard_bind(client):
    """Connect without binding to ('', 0).

    paho-mqtt always passes ``source_address=(bind_address, bind_port)`` to
    ``socket.create_connection``, so an unconfigured client binds to
    ``('', 0)``. That bind does nothing useful, but OrcaSlicer audits it as a
    network request to an empty host, which no saved grant can ever match:
    the permission prompt then came back on every start (Maker Vita fix).
    """
    import socket as _socket
    original = getattr(client, "_create_socket_connection", None)
    if original is None:
        return

    def create_connection():
        try:
            if client._get_proxy() or getattr(client, "_bind_address", "") or getattr(client, "_bind_port", 0):
                return original()
            return _socket.create_connection(
                (client._host, client._port), timeout=client._connect_timeout)
        except AttributeError:
            return original()

    client._create_socket_connection = create_connection


# ---- one live connection per account on this computer (Maker Vita) ----------
#
# The broker accepts a single session per token (client id = pcf_md5(token);
# any other id is refused), so two OrcaSlicer windows -- or Anycubic Slicer
# Next -- kick each other off every second or two. Only the window that holds
# LEADER_LOCK_PATH connects; it mirrors what it receives into LIVE_PATH and the
# other windows show that instead of opening a second session.

LEADER_LOCK_PATH = os.path.join(PLUGIN_DIR, ".conexao.lock")
LIVE_PATH = os.path.join(PLUGIN_DIR, "live.json")
LIVE_FRESH_SECONDS = 8.0
FLAP_WINDOW = 5.0        # a disconnect this soon after connecting counts as a kick
FLAP_LIMIT = 3
_leader_fd = None
_leader_lock = threading.Lock()
_live_written = 0.0


def is_leader():
    """True when this window owns the account's live connection."""
    global _leader_fd
    with _leader_lock:
        if _leader_fd is not None:
            return True
        try:
            fd = os.open(LEADER_LOCK_PATH, os.O_RDWR | os.O_CREAT, 0o600)
        except OSError:
            return True          # cannot coordinate: behave like before
        try:
            try:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except ImportError:  # Windows
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except (OSError, IOError):
            os.close(fd)
            return False
        except Exception:
            os.close(fd)
            return True
        _leader_fd = fd
        return True


def _write_live(force=False):
    """Leader: mirror the live MQTT state for the other windows (≤ 1/s)."""
    global _live_written
    now = _now()
    if not force and now - _live_written < 1.0:
        return
    _live_written = now
    with STATE.lock:
        data = {
            "printer_id": (STATE.printer or {}).get("id"),
            "printer_name": (STATE.printer or {}).get("name"),
            "connected": STATE.mqtt_connected,
            "error": STATE.mqtt_error,
            "last_message_ts": STATE.last_message_ts,
            "status_payload": STATE.status_payload,
            "print_payload": STATE.print_payload,
            "written": now,
        }
    try:
        tmp = LIVE_PATH + ".%d.tmp" % os.getpid()
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        os.replace(tmp, LIVE_PATH)
    except Exception:
        pass


def _read_live_into_state():
    """Follower: copy the leader's live state when it is about our printer."""
    try:
        with open(LIVE_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        data = None
    with STATE.lock:
        mine = (STATE.printer or {}).get("id")
        fresh = isinstance(data, dict) and _now() - float(data.get("written") or 0) <= LIVE_FRESH_SECONDS
        if fresh and _as_int(data.get("printer_id")) == _as_int(mine):
            STATE.status_payload = data.get("status_payload")
            STATE.print_payload = data.get("print_payload")
            STATE.last_message_ts = float(data.get("last_message_ts") or 0.0)
            STATE.mqtt_connected = bool(data.get("connected"))
            STATE.mqtt_error = data.get("error") or ""
            STATE.live_note = "Dados ao vivo pela outra janela do Orca."
        elif fresh:
            STATE.mqtt_connected = False
            STATE.mqtt_error = ""
            STATE.live_note = ("A outra janela do Orca está acompanhando a %s ao vivo; aqui a "
                               "%s é atualizada pela nuvem a cada 2 min." % (
                                   data.get("printer_name") or "outra impressora",
                                   (STATE.printer or {}).get("name") or "impressora"))
        else:
            STATE.mqtt_connected = False
            STATE.live_note = "Aguardando a outra janela do Orca…"


class MqttService:
    def __init__(self):
        self.lock = threading.Lock()
        self.client = None
        self.thread = None
        self.running = False
        self.error = ""

    # ---- auth helpers ------------------------------------------------------

    def _credentials(self, token: str, email: str):
        try:
            with open(BROKER_PUB_PATH, "rb") as fh:
                numbers = _rsa_numbers(fh.read())
        except OSError:
            # Hub-installed single-file plugins have no tls/ directory.
            numbers = _rsa_numbers(BROKER_PUB_PEM.encode("ascii"))
        password = base64.b64encode(_rsa_pkcs1v15_encrypt(
            numbers[0], numbers[1], token.encode("utf-8"))).decode("ascii")

        digest = hashlib.md5(token.encode("utf-8")).hexdigest()
        client_id = "pcf_" + digest
        user_md5 = hashlib.md5(
            ("pcf_" + digest + password + "pcf_" + digest).encode("utf-8")
        ).hexdigest()
        username = "user|pcf|%s|%s" % (email, user_md5)
        return client_id, username, password

    def _topic(self, printer: dict) -> str:
        machine_type = printer.get("machine_type", 20021)
        unionid = printer.get("key") or ""
        if not unionid:
            return ""
        return MQTT_SUB_TEMPLATE.format(machine_type=machine_type, unionid=unionid)

    def publish_video(self, action):
        """Ask the printer to start or stop pushing camera video.

        Returns ``(ok, msgid_or_error)``. This is the only MQTT write the
        plugin performs; everything else is monitoring.
        """
        action = str(action or "")
        if action not in ("startCapture", "stopCapture"):
            return False, "Unknown camera action: %s" % action
        with STATE.lock:
            printer = dict(STATE.printer or {})
            connected = STATE.mqtt_connected
        client = self.client
        if not self.running or not connected or client is None:
            return False, "MQTT is not connected. Start monitoring first."
        key = printer.get("key") or ""
        if not key:
            return False, "Select a printer first."
        topic = MQTT_VIDEO_TEMPLATE.format(
            machine_type=printer.get("machine_type", 20021), unionid=key)
        msgid = str(uuid.uuid4())
        payload = {
            "type": "video",
            "action": action,
            "timestamp": int(_now() * 1000),
            "msgid": msgid,
            "data": None,
        }
        try:
            info = client.publish(topic, json.dumps(payload), qos=1)
        except Exception as exc:
            return False, "Could not publish %s: %s" % (action, exc)
        rc = getattr(info, "rc", 0)
        if rc != 0:
            return False, "Could not publish %s (rc=%s)." % (action, rc)
        return True, msgid

    # ---- lifecycle ---------------------------------------------------------

    def start(self):
        with self.lock:
            if self.running:
                return True, "Monitoring already running."
            self.running = True
            self.error = ""
            self.thread = threading.Thread(target=self._run, name="anycubic-mqtt", daemon=True)
            self.thread.start()
        return True, "Connecting to Anycubic MQTT..."

    def stop(self):
        with self.lock:
            self.running = False
            client = self.client
        if client is not None:
            try:
                client.disconnect()
            except Exception:
                pass
        with STATE.lock:
            STATE.monitoring = False
            STATE.mqtt_connected = False
        return True, "Monitoring stopped."

    def _run(self):
        # Another window owns the live connection: mirror it until it closes.
        tries = 0
        while self.running and not is_leader():
            with STATE.lock:
                STATE.monitoring = True
                STATE.live_follower = True
            _read_live_into_state()
            time.sleep(1.0)
            tries += 1
        with STATE.lock:
            STATE.live_follower = False
            STATE.live_note = ""
        if not self.running:
            return
        self._connected_at = 0.0
        self._quick_drops = []
        try:
            with STATE.lock:
                token = STATE.workbench_token
                email = STATE.email or "user@example.com"
                printer = dict(STATE.printer or {})

            if not token or not printer or not printer.get("key"):
                raise RuntimeError("Sign in and select a printer before monitoring.")

            import paho.mqtt.client as mqtt

            client_id, username, password = self._credentials(token, email)

            try:
                client = mqtt.Client(
                    mqtt.CallbackAPIVersion.VERSION2,
                    client_id=client_id,
                    protocol=mqtt.MQTTv311,
                    clean_session=True,
                )
            except AttributeError:  # paho-mqtt 1.x
                client = mqtt.Client(client_id=client_id, protocol=mqtt.MQTTv311, clean_session=True)

            _skip_wildcard_bind(client)
            client.username_pw_set(username, password)
            client.on_connect = self._on_connect
            client.on_message = self._on_message
            client.on_disconnect = self._on_disconnect

            ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
            try:
                ctx.load_verify_locations(CA_PATH)
            except OSError:
                # Hub-installed single-file plugins have no tls/ directory.
                ctx.load_verify_locations(cadata=CA_PEM)
            # The broker certificate is signed with SHA1 (sha1WithRSAEncryption).
            # OpenSSL >= 1.1.1 omits SHA1 signature algorithms at its default
            # security level and the broker then answers with a fatal
            # handshake_failure alert. Lowering the level restores SHA1 in the
            # ClientHello. (LibreSSL sends SHA1 sigalgs by default, which is why
            # the macOS system Python connects without this.)
            try:
                ctx.set_ciphers("DEFAULT@SECLEVEL=0")
            except ssl.SSLError:
                pass
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            client.tls_set_context(ctx)

            with self.lock:
                self.client = client
            with STATE.lock:
                STATE.monitoring = True

            delay = MQTT_CONNECT_RETRY_MIN
            while self.running:
                try:
                    client.connect(MQTT_HOST, MQTT_PORT, keepalive=30)
                    break
                except OSError as exc:
                    # The host's audit hook reports a pending permission as an
                    # OSError. Keep the worker alive so approving the prompt can
                    # complete the connection without another Start Monitoring.
                    with STATE.lock:
                        STATE.mqtt_error = (
                            "Waiting for network permission from OrcaSlicer: %s" % exc)
                    if not self.running:
                        break
                    time.sleep(delay)
                    delay = min(delay * 2.0, MQTT_CONNECT_RETRY_MAX)
            if not self.running:
                return
            client.loop_forever(retry_first_connection=True)
        except Exception as exc:
            with STATE.lock:
                STATE.mqtt_error = str(exc)
                STATE.monitoring = False
                STATE.mqtt_connected = False
            with self.lock:
                self.running = False
        finally:
            with self.lock:
                self.client = None
            with STATE.lock:
                STATE.monitoring = False
                STATE.mqtt_connected = False

    # ---- paho callbacks ----------------------------------------------------

    def _on_connect(self, client, userdata, flags, reason_code, properties=None):
        try:
            code = int(reason_code) if not isinstance(reason_code, int) else reason_code
        except Exception:
            code = 0
        if code == 0:
            self._connected_at = _now()
            with STATE.lock:
                STATE.mqtt_connected = True
                if not self._flapping():
                    STATE.mqtt_error = ""
                printer = dict(STATE.printer or {})
            _write_live(force=True)
            topic = self._topic(printer)
            if topic:
                client.subscribe(topic, qos=1)
        else:
            with STATE.lock:
                STATE.mqtt_error = "MQTT connection refused (rc=%s)" % code

    def _on_disconnect(self, client, userdata, flags, reason_code, properties=None):
        try:
            code = int(reason_code) if not isinstance(reason_code, int) else reason_code
        except Exception:
            code = 0
        now = _now()
        connected_at = getattr(self, "_connected_at", 0.0)
        drops = getattr(self, "_quick_drops", [])
        if connected_at and now - connected_at < FLAP_WINDOW:
            drops.append(now)
        drops[:] = [t for t in drops if now - t < 60.0]
        self._quick_drops = drops
        with STATE.lock:
            STATE.mqtt_connected = False
            if self._flapping():
                STATE.mqtt_error = (
                    "A conexão ao vivo está sendo derrubada por outro programa com a mesma conta "
                    "Anycubic. Feche o Anycubic Slicer Next (o login do plugin continua valendo) "
                    "ou outro Orca que não use este plugin.")
            elif code != 0 and self.running:
                STATE.mqtt_error = "Conexão caiu (rc=%s), reconectando…" % code
        _write_live(force=True)

    def _flapping(self):
        return len(getattr(self, "_quick_drops", []) or []) >= FLAP_LIMIT

    def _on_message(self, client, userdata, msg):
        try:
            raw = msg.payload.decode("utf-8", "replace")
            try:
                payload = json.loads(raw)
            except Exception:
                payload = raw
            topic = msg.topic or ""
            with STATE.lock:
                STATE.last_message_ts = _now()
                if not self._flapping():
                    STATE.mqtt_error = ""
                STATE.recent_messages.append({
                    "topic": topic,
                    "bytes": len(msg.payload or b""),
                    "ts": round(_now(), 1),
                })
                del STATE.recent_messages[:-10]
                if "status/report" in topic:
                    STATE.status_payload = payload
                elif "print/report" in topic:
                    STATE.print_payload = payload
                elif "video/report" in topic:
                    STATE.video_payload = payload
                    STATE.video_ts = _now()
            _write_live()
        except Exception:
            pass


# ============================================================================
# Status formatting for the dashboard
# ============================================================================

def _walk(obj, depth=0):
    if depth > 8:
        return
    yield obj
    if isinstance(obj, dict):
        for value in obj.values():
            yield from _walk(value, depth + 1)
    elif isinstance(obj, list):
        for value in obj:
            yield from _walk(value, depth + 1)
    elif isinstance(obj, str):
        text = obj.strip()
        if text[:1] in "{[" or text[:1] == '"':
            try:
                decoded = json.loads(text)
            except Exception:
                return
            if decoded is not obj:
                yield from _walk(decoded, depth + 1)


def _find(payloads, keys):
    """Find the first non-empty value for the first matching key, in order."""
    for key in keys:
        for payload in payloads:
            if payload is None:
                continue
            for obj in _walk(payload):
                if isinstance(obj, dict) and key in obj:
                    value = obj.get(key)
                    if value not in (None, "", [], {}):
                        return value
    return None


def _as_float(value):
    try:
        if isinstance(value, bool):
            return None
        if isinstance(value, str):
            value = value.strip().rstrip("%")
        return float(value)
    except Exception:
        return None


def _as_int(value):
    try:
        if isinstance(value, bool):
            return None
        return int(value)
    except Exception:
        return None


def _progress_percent(payloads):
    value = _find(payloads, ["progress", "print_progress", "percent", "percentage", "rate"])
    num = _as_float(value)
    if num is None:
        return None
    if 0 <= num <= 1:
        num *= 100.0
    return round(num, 1)


def _metric_float(value, minimum=0.0):
    """Parse a numeric metric; Anycubic uses -1 for "not reported"."""
    num = _as_float(value)
    if num is None or num < minimum:
        return None
    return num


def _metric_int(value, minimum=0):
    """Parse an integer metric, also accepting float-looking strings."""
    num = _as_float(value)
    if num is None or num < minimum:
        return None
    return int(num)


def _gcode_key(name):
    """Normalise a G-code name so cloud and local records can be matched."""
    base = os.path.basename(str(name or "")).strip().lower()
    for ext in WATCH_EXTENSIONS:
        if base.endswith(ext):
            base = base[:-len(ext)]
            break
    return base


# ============================================================================
# Watch folder (G-code source for upload)
# ============================================================================

_watch_lock = threading.Lock()
_watch_wake = threading.Event()
_watch_stop = threading.Event()
_watch_thread = None
_watch_state = {
    "dir": "",          # configured folder path used for the cached scan
    "resolved": "",     # realpath that was actually scanned
    "items": [],
    "error": "",
    "scanning": False,
    "scan_started": 0.0,
    "last_scan": 0.0,
    "last_ok": 0.0,
    "force": False,
}


def _inside_watch_roots(path):
    try:
        return any(path == root or path.startswith(root + os.sep) for root in WATCH_ROOTS)
    except Exception:
        return False


def _normalize_watch_dir(value):
    """Return ``(path, error)`` for a folder typed into the UI.

    This is pure string manipulation so it is safe on the UI thread. The
    watcher thread still checks that the folder exists and resolves inside the
    allowed roots before reading it.
    """
    raw = str(value if value is not None else "").strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ("'", '"'):
        raw = raw[1:-1].strip()
    if not raw:
        return DEFAULT_WATCH_DIR, ""
    try:
        path = os.path.normpath(os.path.expanduser(raw))
    except Exception:
        return "", "That folder path could not be understood."
    if not os.path.isabs(path):
        return path, ("Enter a full folder path, for example ~/Downloads or "
                      "/Users/you/Desktop/models.")
    if not _inside_watch_roots(path):
        return path, ("The watch folder must be inside Downloads, Desktop or "
                      "Documents, because those are the folders the plugin is "
                      "allowed to read.")
    return path, ""


def watch_dir_status():
    """Return the configured watch folder without touching the filesystem.

    build_status() calls this on the UI thread, so it must stay pure string
    manipulation. The watcher thread verifies that the folder exists and can
    actually be read, and reports those problems through its snapshot.
    """
    with STATE.lock:
        raw = STATE.watch_dir or DEFAULT_WATCH_DIR
    path, error = _normalize_watch_dir(raw)
    if error:
        return {
            "path": path or str(raw),
            "error": error,
            "allowed": list(WATCH_ROOTS),
        }
    return {"path": path, "error": "", "allowed": list(WATCH_ROOTS)}


def _safe_gcode_path(path):
    """Resolve a user-supplied path, refusing anything outside the watch folder."""
    try:
        real = os.path.realpath(os.path.expanduser(str(path or "")))
    except Exception:
        return None
    status = watch_dir_status()
    if status["error"]:
        return None
    try:
        root = os.path.realpath(status["path"])
    except Exception:
        return None
    if not _inside_watch_roots(root):
        return None
    try:
        if os.path.commonpath([real, root]) != root:
            return None
    except ValueError:
        return None
    if not real.lower().endswith(WATCH_EXTENSIONS):
        return None
    if not os.path.isfile(real):
        return None
    return real


def _decorate_file(item, now):
    item = dict(item)
    item["age"] = round(max(0.0, now - item.get("mtime", now)), 1)
    item["size_text"] = _fmt_size(item.get("size", 0))
    return item


# OrcaSlicer, PrusaSlicer and Cura all put the layer total near the start of
# the file. Only this header is read: scanning a 30 MB G-code every five
# seconds just to count layers would make the watcher pointless.
_GCODE_HEADER_BYTES = 131072
_GCODE_LAYER_PATTERNS = (
    re.compile(r"^;\s*total layer number\s*:\s*(\d+)", re.IGNORECASE),
    re.compile(r"^;\s*total_layers?\s*[:=]\s*(\d+)", re.IGNORECASE),
    re.compile(r"^;\s*layer_count\s*[:=]\s*(\d+)", re.IGNORECASE),
    re.compile(r"^;\s*layer num/total_layer_count\s*:\s*\d+\s*/\s*(\d+)",
               re.IGNORECASE),
)
_layer_count_cache = {}
_layer_count_lock = threading.Lock()


def _gcode_total_layers(path, mtime=0.0, size=0):
    """Read a G-code header's total layer count, cached by file identity."""
    try:
        key = (os.path.realpath(path), round(float(mtime or 0), 3),
               int(size or 0))
    except Exception:
        return None
    with _layer_count_lock:
        if key in _layer_count_cache:
            return _layer_count_cache[key]

    count = None
    try:
        with open(path, "rb") as fh:
            head = fh.read(_GCODE_HEADER_BYTES).decode("utf-8", "replace")
        for line in head.splitlines():
            for pattern in _GCODE_LAYER_PATTERNS:
                match = pattern.match(line)
                if not match:
                    continue
                value = int(match.group(1))
                if value > 0:
                    count = value
                    break
            if count is not None:
                break
    except (OSError, ValueError):
        count = None

    with _layer_count_lock:
        if len(_layer_count_cache) > 200:
            _layer_count_cache.clear()
        _layer_count_cache[key] = count
    return count


def _scan_watch_dir(status):
    """Enumerate the watch folder. Runs on the watcher thread only."""
    display = status["path"]
    if status["error"]:
        return display, [], status["error"]
    try:
        real = os.path.realpath(display)
    except Exception as exc:
        return display, [], "Could not resolve the watch folder: %s" % exc
    if not _inside_watch_roots(real):
        return real, [], ("The watch folder resolves outside Downloads, Desktop and "
                          "Documents, so the plugin will not read it.")
    try:
        if not os.path.isdir(real):
            return real, [], "That watch folder does not exist."
        items = []
        with os.scandir(real) as entries:
            for entry in entries:
                try:
                    if entry.name.startswith(".") or not entry.is_file(follow_symlinks=False):
                        continue
                    if not entry.name.lower().endswith(WATCH_EXTENSIONS):
                        continue
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                path = os.path.join(real, entry.name)
                items.append({
                    "name": entry.name,
                    "path": path,
                    "size": int(info.st_size),
                    "mtime": float(info.st_mtime),
                    "layers": _gcode_total_layers(
                        path, info.st_mtime, info.st_size),
                })
    except Exception as exc:
        return real, [], "Could not read the watch folder: %s" % exc

    items.sort(key=lambda item: item["mtime"], reverse=True)
    return real, items[:WATCH_FILE_LIMIT], ""


def _watch_scan_sync(force=False):
    """Synchronous scan used by tests and as a WATCH_BACKGROUND=False fallback."""
    now = _now()
    status = watch_dir_status()
    with _watch_lock:
        cached = (
            not force
            and _watch_state["dir"] == status["path"]
            and not _watch_state["scanning"]
            and (now - _watch_state["last_scan"]) < WATCH_CACHE_SECONDS
        )
        if cached:
            items = [dict(item) for item in _watch_state["items"]]
            error = _watch_state["error"]
            return [_decorate_file(item, now) for item in items], error
        _watch_state["dir"] = status["path"]
        _watch_state["scanning"] = True
        _watch_state["scan_started"] = now
        _watch_state["error"] = ""

    resolved, items, error = _scan_watch_dir(status)
    finished = _now()
    with _watch_lock:
        _watch_state["scanning"] = False
        _watch_state["resolved"] = resolved
        _watch_state["last_scan"] = finished
        _watch_state["items"] = [dict(item) for item in items]
        _watch_state["error"] = error
        if not error:
            _watch_state["last_ok"] = finished
    return [_decorate_file(item, finished) for item in items], error


def _watch_loop():
    """One daemon thread owns all watch-folder filesystem I/O."""
    while not _watch_stop.is_set():
        try:
            status = watch_dir_status()
            now = _now()
            with _watch_lock:
                force = bool(_watch_state["force"])
                last_scan = _watch_state["last_scan"]
                last_dir = _watch_state["dir"]
            changed = status["path"] != last_dir
            due = (
                force
                or changed
                or last_scan <= 0
                or (now - last_scan) >= WATCH_SCAN_INTERVAL
            )
            if not due:
                _watch_wake.wait(1.0)
                _watch_wake.clear()
                continue

            with _watch_lock:
                _watch_state["force"] = False
                _watch_state["dir"] = status["path"]
                _watch_state["scanning"] = True
                _watch_state["scan_started"] = _now()
                _watch_state["error"] = ""

            resolved, items, error = _scan_watch_dir(status)
            finished = _now()
            with _watch_lock:
                _watch_state["scanning"] = False
                _watch_state["resolved"] = resolved
                _watch_state["last_scan"] = finished
                _watch_state["items"] = [dict(item) for item in items]
                _watch_state["error"] = error
                if not error:
                    _watch_state["last_ok"] = finished
        except Exception as exc:
            with _watch_lock:
                _watch_state["scanning"] = False
                _watch_state["error"] = "Watch folder scan failed: %s" % exc
                _watch_state["last_scan"] = _now()

        # A force request arriving during the scan leaves force=True, so the
        # next pass rescans immediately after this wait is woken.
        _watch_wake.wait(WATCH_SCAN_INTERVAL)
        _watch_wake.clear()


def ensure_watch_thread():
    """Start the watcher once; safe to call repeatedly."""
    global _watch_thread
    if not WATCH_BACKGROUND:
        return None
    with _watch_lock:
        thread = _watch_thread
        if thread is not None and thread.is_alive():
            return thread
        _watch_stop.clear()
        thread = threading.Thread(target=_watch_loop, name="anycubic-watch", daemon=True)
        _watch_thread = thread
    thread.start()
    return thread


def stop_watch_thread():
    """Ask the watcher to stop. Never joins: it may be blocked in scandir()."""
    global _watch_thread
    _watch_stop.set()
    _watch_wake.set()
    with _watch_lock:
        _watch_thread = None


def request_watch_refresh(force=True):
    """Ask the watcher to rescan without doing any filesystem I/O here."""
    with _watch_lock:
        if force:
            _watch_state["force"] = True
    _watch_wake.set()
    ensure_watch_thread()


def watch_snapshot():
    """Return the cached watch-folder state. This never touches the filesystem."""
    status = watch_dir_status()
    now = _now()
    with _watch_lock:
        items = [dict(item) for item in _watch_state["items"]]
        state_dir = _watch_state["dir"]
        error = _watch_state["error"]
        scanning = bool(_watch_state["scanning"])
        scan_started = _watch_state["scan_started"]
        last_scan = _watch_state["last_scan"]

    # Never show files from a folder that is no longer configured.
    if state_dir != status["path"]:
        items = []
    if status["error"]:
        error = status["error"]

    stalled = bool(
        scanning and scan_started and (now - scan_started) > WATCH_STALL_SECONDS
    )
    if stalled:
        error = (
            "The watch-folder scan has been stuck for %d seconds. macOS may be "
            "waiting for file-access permission. Approve the prompt, then reopen "
            "the Anycubic Cloud tab; if it stays stuck, restart OrcaSlicer."
            % int(now - scan_started)
        )
    if stalled:
        mode = "stalled"
    elif scanning:
        mode = "scanning"
    elif status["error"] or error:
        mode = "error"
    elif last_scan:
        mode = "ready"
    else:
        mode = "idle"

    return {
        "path": status["path"],
        "error": error,
        "allowed": status["allowed"],
        "files": [_decorate_file(item, now) for item in items],
        "scanning": scanning,
        "stalled": stalled,
        "status": mode,
        "scan_age": round(now - last_scan, 1) if last_scan else None,
        "last_scan": last_scan or None,
    }


def watch_files(force=False):
    """Return ``(items, error)`` for the newest G-code files in the watch folder.

    With WATCH_BACKGROUND enabled this only reads the watcher's cached snapshot
    and (for force=True) wakes the watcher. It never blocks on the filesystem.
    """
    if WATCH_BACKGROUND:
        if force:
            request_watch_refresh(force=True)
        snapshot = watch_snapshot()
        return snapshot["files"], snapshot["error"]
    return _watch_scan_sync(force=force)


# ============================================================================
# Cloud upload (lock -> S3 PUT -> claim -> unlock)
# ============================================================================

class UploadError(RuntimeError):
    pass


class _UploadReader:
    """File wrapper so the S3 PUT can report progress to the dashboard."""

    def __init__(self, handle, size, on_bytes):
        self.handle = handle
        self.size = max(1, int(size))
        self.on_bytes = on_bytes
        self.sent = 0

    def read(self, amount=-1):
        chunk = self.handle.read(amount)
        if chunk:
            self.sent += len(chunk)
            try:
                self.on_bytes(self.sent, self.size)
            except Exception:
                pass
        return chunk

    def close(self):
        try:
            self.handle.close()
        except Exception:
            pass


def _put_presigned(url, path, size, on_progress=None):
    """PUT the file body to the signed S3 URL, reporting 0-100 percent."""
    from urllib import error as urlerror
    from urllib import request as urlrequest

    last = [0.0]

    def on_bytes(sent, total):
        if on_progress is None:
            return
        now = _now()
        if sent < total and (now - last[0]) < 0.4:
            return
        last[0] = now
        on_progress(min(100.0, sent * 100.0 / total))

    try:
        handle = open(path, "rb")
    except OSError as exc:
        raise UploadError("Could not open the file: %s" % exc)
    reader = _UploadReader(handle, size, on_bytes)
    req = urlrequest.Request(url, data=reader, method="PUT")
    req.add_header("Content-Length", str(int(size)))
    req.add_header("Content-Type", "application/octet-stream")
    try:
        with urlrequest.urlopen(req, timeout=600) as resp:
            try:
                resp.read(4096)
            except Exception:
                pass
            if resp.status not in (200, 201):
                raise UploadError("Cloud storage rejected the upload (HTTP %s)." % resp.status)
    except urlerror.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read(300).decode("utf-8", "replace").strip()
        except Exception:
            pass
        raise UploadError("Cloud storage rejected the upload (HTTP %s)%s" % (
            exc.code, ": " + detail if detail else "."))
    except UploadError:
        raise
    except Exception as exc:
        raise UploadError("Upload failed: %s" % exc)
    finally:
        reader.close()

    if on_progress is not None:
        on_progress(100.0)


def _put_presigned_bytes(url, data, on_progress=None):
    """PUT an in-memory G-code body to the signed S3 URL."""
    from urllib import error as urlerror
    from urllib import request as urlrequest

    size = len(data)
    req = urlrequest.Request(url, data=data, method="PUT")
    req.add_header("Content-Length", str(size))
    req.add_header("Content-Type", "application/octet-stream")
    try:
        with urlrequest.urlopen(req, timeout=600) as resp:
            try:
                resp.read(4096)
            except Exception:
                pass
            if resp.status not in (200, 201):
                raise UploadError(
                    "Cloud storage rejected the upload (HTTP %s)." % resp.status)
    except urlerror.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read(300).decode("utf-8", "replace").strip()
        except Exception:
            pass
        raise UploadError("Cloud storage rejected the upload (HTTP %s)%s" % (
            exc.code, ": " + detail if detail else "."))
    except UploadError:
        raise
    except Exception as exc:
        raise UploadError("Upload failed: %s" % exc)

    if on_progress is not None:
        on_progress(100.0)


def _upload_gcode_common(source, name, size, on_progress=None):
    """Upload a path or in-memory body and return ``{file_id, name, size}``.

    ``source`` is either a filesystem path (streamed, used by the folder panel)
    or bytes (used by the localhost bridge). ``on_progress(phase, percent)`` is
    called with phases lock/upload/claim/unlock/done. The cloud lock is always
    released, and a lock without a claimed file is deleted again.
    """
    def report(phase, percent):
        if on_progress is None:
            return
        try:
            on_progress(phase, max(0.0, min(100.0, float(percent))))
        except Exception:
            pass

    with STATE.lock:
        token = STATE.workbench_token
        logged_in = STATE.is_logged_in()
    if not logged_in or not token:
        raise UploadError("Sign in before uploading.")

    report("lock", 1.0)
    try:
        lock = _http_json(
            "POST", UPLOAD_LOCK_PATH,
            {"size": size, "name": name, "is_temp_file": 0},
            token=token, timeout=30,
        )
    except Exception as exc:
        raise UploadError("Could not reserve cloud storage: %s" % exc)
    if lock.get("code") != 1:
        raise UploadError("Could not reserve cloud storage: %s" % (
            lock.get("msg") or "code %s" % lock.get("code")))

    info = lock.get("data") if isinstance(lock.get("data"), dict) else {}
    lock_id = info.get("id")
    presigned = info.get("preSignUrl") or info.get("url")
    if not lock_id or not isinstance(presigned, str) or not presigned.startswith("http"):
        raise UploadError("Cloud storage did not return an upload URL.")

    file_id = None
    try:
        report("upload", 2.0)
        progress = lambda pct: report("upload", 2.0 + pct * 0.9)
        if isinstance(source, (bytes, bytearray, memoryview)):
            _put_presigned_bytes(presigned, bytes(source), progress)
        else:
            _put_presigned(presigned, source, size, progress)
        report("claim", 93.0)
        try:
            claim = _http_json(
                "POST", UPLOAD_CLAIM_PATH,
                {"user_lock_space_id": lock_id},
                token=token, timeout=60,
            )
        except Exception as exc:
            raise UploadError("The upload finished but registering it failed: %s" % exc)
        if claim.get("code") != 1:
            raise UploadError("The upload finished but registering it failed: %s" % (
                claim.get("msg") or "code %s" % claim.get("code")))
        claimed = claim.get("data") if isinstance(claim.get("data"), dict) else {}
        file_id = claimed.get("id")
        if not file_id:
            raise UploadError("The cloud did not return a file id for the upload.")
    finally:
        report("unlock", 98.0)
        try:
            _http_json(
                "POST", UPLOAD_UNLOCK_PATH,
                {"id": lock_id, "is_delete_cos": 0 if file_id else 1},
                token=token, timeout=30,
            )
        except Exception:
            pass

    report("done", 100.0)
    return {"file_id": int(file_id), "name": name, "size": size}


def upload_gcode(path, on_progress=None):
    """Upload one G-code file from the watch folder."""
    real = _safe_gcode_path(path)
    if real is None:
        raise UploadError("Choose a .gcode file inside the watch folder.")
    name = os.path.basename(real)
    try:
        size = int(os.path.getsize(real))
    except OSError as exc:
        raise UploadError("Could not read the file: %s" % exc)
    if size <= 0:
        raise UploadError("That G-code file is empty.")
    return _upload_gcode_common(real, name, size, on_progress)


def upload_gcode_bytes(data, name, on_progress=None):
    """Upload G-code held in memory (used by the localhost bridge)."""
    name = os.path.basename(str(name or "").replace("\\", "/")).strip()
    if not name:
        name = "upload.gcode"
    if not name.lower().endswith(WATCH_EXTENSIONS):
        raise UploadError("Only .gcode files can be sent to the local bridge.")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise UploadError("The bridge upload body was not a file.")
    body = bytes(data)
    if not body:
        raise UploadError("That G-code file is empty.")
    return _upload_gcode_common(body, name, len(body), on_progress)


# ============================================================================
# Start print (order 1, cloud file)
# ============================================================================

def _live_print_running(payloads):
    """True when the live MQTT report shows a job running right now.

    Only the printer's own live stream counts. A report that arrives after the
    job ended keeps ``progress=100`` and often the finished file's name, and
    the slower status heartbeat can still carry the previous job's snapshot, so
    neither a completed percentage nor a stale file name is treated as a running
    job: only a busy state, or a percentage that has started but not finished.
    """
    state = _find(payloads, ["print_status", "state", "status"])
    if state is not None and not isinstance(state, bool):
        if str(state).strip().lower() in BUSY_STATES:
            return True
    progress = _progress_percent(payloads)
    return progress is not None and 0 < progress < 100


def _print_in_progress(printer=None):
    """Is a job running right now, on the best evidence available?

    When MQTT is connected and its report is fresh the printer's own stream is
    authoritative. Otherwise only the cloud's project record counts, and only
    when it shows work that has started and not finished: the cached printer
    snapshot stays ``is_printing=2/busy`` long after a job has ended, so on its
    own it is not evidence of anything.
    """
    with STATE.lock:
        connected = STATE.mqtt_connected
        last_message = STATE.last_message_ts
        payloads = [STATE.print_payload, STATE.status_payload]
        project = dict(STATE.project) if isinstance(STATE.project, dict) else None

    age = round(_now() - last_message, 1) if last_message else None
    if connected and age is not None and age <= STALE_AFTER:
        return _live_print_running(payloads)

    if not project:
        return False
    status = _project_status(project)
    if status is None:
        return False
    progress = _metric_float(project.get("progress"))
    if status == 1:
        # "printing" only counts until it reaches 100%; a finished job keeps it.
        return progress is None or progress < 100
    if status in ACTIVE_PROJECT_STATES:
        # downloading/checking/preheating/slicing with nothing done yet is a job
        # the cloud accepted but the printer never started.
        return progress is not None and 0 < progress < 100
    return False


def print_preflight(refresh=False):
    """Check that a new print may be started. Returns ``(ok, message)``."""
    with STATE.lock:
        printer = dict(STATE.printer or {})
        logged_in = STATE.is_logged_in()
    if not logged_in:
        return False, "Sign in before uploading to print."
    if not printer.get("id"):
        return False, "Select a printer before uploading to print."

    if refresh:
        try:
            fresh = select_printer_by_id(printer["id"])
        except Exception as exc:
            return False, "Could not check the printer: %s" % exc
        if fresh is not None:
            printer = fresh

    if printer.get("device_status") != 1:
        return False, "The printer is offline on Anycubic Cloud. Bring it online before starting a print."

    # The cloud's cached printer snapshot stays busy after a job ends, so a
    # stale "busy" is not allowed to block this plugin's own Print button.
    if _print_in_progress(printer):
        return False, "A print is already in progress. This plugin will not interrupt it."

    return True, ""


def _start_print_body(file_id, printer_id, ams_info=None):
    return {
        "order_id": 1,
        "printer_id": int(printer_id),
        "project_id": 0,
        "data": {
            "filetype": 0,
            "file_key": "",
            "file_name": "",
            "task_settings": {"ai_detect": 0, "camera_timelapse": 0},
            "file_id": int(file_id),
            "hollow_param": None,
            "is_delete_file": 0,
            "matrix": "",
            "project_type": 1,
            "punching_param": None,
            "slice_param": None,
            "slice_size": None,
            "template_id": 0,
        },
        "ams_info": ams_info,
        "settings": None,
    }


def start_print(file_id, printer_id=None, ams_info=None):
    """Start a cloud file with order 1. Returns ``(ok, message)``.

    The printer's current state is re-read first, so a job that started while
    the file was uploading is never interrupted. The cloud occasionally needs
    a moment to index a freshly uploaded file, so only ``No file found`` is
    retried (3 attempts, 3 seconds apart).
    """
    with STATE.lock:
        printer = dict(STATE.printer or {})
        token = STATE.workbench_token
        logged_in = STATE.is_logged_in()
    if not logged_in or not token:
        return False, "Sign in before starting a print."

    wanted = printer_id or printer.get("id")
    if not wanted:
        return False, "Select a printer before starting a print."
    try:
        fresh = select_printer_by_id(wanted)
    except Exception as exc:
        return False, "Could not check the printer: %s" % exc
    if fresh is None:
        return False, "That printer is no longer on this Anycubic account."
    printer = fresh

    if printer.get("device_status") != 1:
        return False, "The printer is offline on Anycubic Cloud."
    if _print_in_progress(printer):
        return False, "A print is already in progress. This plugin will not interrupt it."

    return _send_start_order(file_id, printer, token, ams_info)


def _send_start_order(file_id, printer, token, ams_info=None):
    """POST the start-print order for ``printer`` (no state changes)."""
    name = printer.get("name") or "the printer"
    body = _start_print_body(file_id, printer.get("id"), ams_info)
    last_message = ""
    for attempt in range(START_PRINT_RETRIES):
        try:
            resp = _http_json("POST", SEND_ORDER_PATH, body, token=token, timeout=30)
        except Exception as exc:
            return False, "Start print request failed: %s" % exc

        if resp.get("code") == 1:
            return True, "Print started on %s." % name
        last_message = str(resp.get("msg") or "code %s" % resp.get("code"))
        if last_message.strip() != "No file found" or attempt == START_PRINT_RETRIES - 1:
            break
        time.sleep(START_PRINT_RETRY_DELAY)

    return False, "The printer rejected the print request: %s" % last_message


# ============================================================================
# ACE colour mapping (Maker Vita fork)
# ============================================================================
#
# The cloud print order carries an optional ``ams_info`` block that tells the
# printer which ACE slot feeds each filament of the G-code. Without it the
# firmware falls back to its own default (the plugin used to send ``None``).
# Here the G-code's filament list (colour, type, grams per tool) is read from
# the config block OrcaSlicer appends, a slot is suggested for each filament,
# and the print waits on the dashboard until the user confirms the mapping.
#
# Slot data comes from getPrinters/printer-info ``multi_color_box[].slots[]``:
# ``{index, type, color:[r,g,b], status}``. The order format mirrors the one
# Anycubic Slicer Next sends: ``{"use_ams": true, "ams_box_mapping": [{
# "paint_index", "ams_index", "paint_color", "ams_color", "material_type",
# "filament_used"}]}``.

ACE_TAIL_BYTES = 768 * 1024
ACE_HEAD_BYTES = 64 * 1024
PENDING_MAX_AGE = 6 * 3600.0
EXTERNAL_SLOT = -1

_ACE_CONFIG_KEYS = ("filament_colour", "filament_type", "filament used [g]",
                    "filament_settings_id", "filament: ")


def _hex_to_rgb(value):
    text = str(value or "").strip().strip('"').lstrip("#")
    if len(text) >= 6:
        try:
            return [int(text[0:2], 16), int(text[2:4], 16), int(text[4:6], 16)]
        except ValueError:
            pass
    return None


def _rgb_to_hex(rgb):
    try:
        r, g, b = [max(0, min(255, int(c))) for c in rgb[:3]]
    except Exception:
        return ""
    return "#%02X%02X%02X" % (r, g, b)


def _split_config_list(value, sep=";"):
    items = []
    for part in str(value or "").split(sep):
        part = part.strip().strip('"').strip()
        items.append(part)
    return items


def _gcode_config_lines(data):
    """Yield ``(key, value)`` pairs from the G-code's comment config/header."""
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    chunks = [data[:ACE_HEAD_BYTES]]
    if len(data) > ACE_HEAD_BYTES:
        chunks.append(data[max(ACE_HEAD_BYTES, len(data) - ACE_TAIL_BYTES):])
    for chunk in chunks:
        for raw in chunk.decode("utf-8", "replace").splitlines():
            line = raw.strip()
            if not line.startswith(";"):
                continue
            body = line[1:].strip()
            if "=" in body:
                key, _, value = body.partition("=")
                yield key.strip(), value.strip()
            elif body.startswith("filament:"):
                yield "filament", body.split(":", 1)[1].strip()


_TOOL_RE = re.compile(rb"^T(\d+)\s*$", re.MULTILINE)


def gcode_filaments(data):
    """Filaments the G-code actually uses.

    Returns a list of ``{"paint_index", "hex", "rgb", "type", "grams",
    "name"}`` ordered by tool index. Unused filaments (0 g and never selected)
    are left out. An empty list means the colours could not be read.
    """
    config = {}
    for key, value in _gcode_config_lines(data):
        if key in ("filament_colour", "filament_type", "filament used [g]",
                   "filament_settings_id", "filament"):
            config.setdefault(key, value)

    colours = _split_config_list(config.get("filament_colour"))
    types = _split_config_list(config.get("filament_type"))
    names = _split_config_list(config.get("filament_settings_id"))
    grams = []
    for part in _split_config_list(config.get("filament used [g]"), ","):
        try:
            grams.append(float(part))
        except ValueError:
            grams.append(0.0)

    count = max(len(colours), len(types), len(grams))
    if count == 0 or (len(colours) == 1 and not colours[0]):
        return []

    used = set()
    if isinstance(data, (bytes, bytearray)):
        for match in _TOOL_RE.finditer(bytes(data)):
            try:
                used.add(int(match.group(1)))
            except ValueError:
                pass
    header_ids = config.get("filament")
    if header_ids:
        for part in str(header_ids).split(","):
            part = part.strip()
            if part.isdigit() and int(part) > 0:
                used.add(int(part) - 1)

    out = []
    for index in range(count):
        g = grams[index] if index < len(grams) else 0.0
        if count > 1 and g <= 0.0 and index not in used:
            continue
        rgb = _hex_to_rgb(colours[index] if index < len(colours) else "") or [128, 128, 128]
        out.append({
            "paint_index": index,
            "hex": _rgb_to_hex(rgb),
            "rgb": rgb,
            "type": (types[index] if index < len(types) else "") or "PLA",
            "grams": round(g, 2),
            "name": names[index] if index < len(names) else "",
        })
    return out


def ace_slots(printer=None):
    """ACE slots of the selected (or given) printer as page-safe dicts."""
    if printer is None:
        with STATE.lock:
            printer = dict(STATE.printer or {})
    boxes = printer.get("multi_color_box")
    if isinstance(boxes, dict):
        boxes = [boxes]
    if not isinstance(boxes, list):
        return []
    out = []
    for box_pos, box in enumerate(boxes):
        if not isinstance(box, dict):
            continue
        for slot in box.get("slots") or []:
            if not isinstance(slot, dict):
                continue
            try:
                local = int(slot.get("index"))
            except (TypeError, ValueError):
                continue
            rgb = slot.get("color") if isinstance(slot.get("color"), list) else None
            valid_rgb = bool(rgb) and all(isinstance(c, (int, float)) and c >= 0 for c in rgb[:3])
            mat = str(slot.get("type") or "").strip()
            out.append({
                "index": box_pos * 4 + local,
                "label": str(box_pos * 4 + local + 1),
                "type": mat,
                "rgb": [int(c) for c in rgb[:3]] if valid_rgb else None,
                "hex": _rgb_to_hex(rgb) if valid_rgb else "",
                "loaded": bool(mat) and valid_rgb,
                "percent": slot.get("consumables_percent"),
            })
    out.sort(key=lambda item: item["index"])
    return out


def _material_family(name):
    text = str(name or "").upper().replace("-", " ").replace("+", " PLUS")
    for family in ("PETG", "PLA", "ABS", "ASA", "TPU", "PVA", "PA", "PC", "HIPS"):
        if text.startswith(family):
            return family
    return text.split(" ")[0] if text else ""


def _colour_distance(a, b):
    if not a or not b:
        return 255.0 * 3
    # Weighted RGB distance: close enough to perceived difference for picking.
    dr, dg, db = a[0] - b[0], a[1] - b[1], a[2] - b[2]
    return ((2 * dr * dr) + (4 * dg * dg) + (3 * db * db)) ** 0.5 / 3.0


def _slot_score(filament, slot):
    if not slot.get("loaded"):
        return None
    fil_type = str(filament.get("type") or "").upper()
    slot_type = str(slot.get("type") or "").upper()
    if fil_type == slot_type:
        type_penalty = 0.0
    elif _material_family(fil_type) == _material_family(slot_type):
        type_penalty = 40.0
    else:
        type_penalty = 1000.0
    return type_penalty + _colour_distance(filament.get("rgb"), slot.get("rgb"))


def suggest_mapping(filaments, slots):
    """Best slot index for each filament (``EXTERNAL_SLOT`` when none fits).

    Material type outweighs colour: a PETG filament never lands on a PLA slot
    while a PETG slot exists. Each slot is used once when possible.
    """
    mapping = []
    taken = set()
    for filament in filaments:
        best, best_score = EXTERNAL_SLOT, None
        for slot in slots:
            score = _slot_score(filament, slot)
            if score is None:
                continue
            if slot["index"] in taken:
                score += 500.0
            if best_score is None or score < best_score:
                best, best_score = slot["index"], score
        mapping.append(best)
        if best != EXTERNAL_SLOT:
            taken.add(best)
    return mapping


def mapping_warnings(filaments, slots, mapping):
    """Human-readable problems with a mapping (Portuguese, for the dashboard)."""
    by_index = {slot["index"]: slot for slot in slots}
    warnings = []
    for filament, slot_index in zip(filaments, mapping):
        label = "Cor %d" % (filament["paint_index"] + 1)
        if slot_index == EXTERNAL_SLOT:
            continue
        slot = by_index.get(slot_index)
        if slot is None or not slot.get("loaded"):
            warnings.append("%s: o slot %s está vazio." % (label, slot_index + 1))
            continue
        if _material_family(filament.get("type")) != _material_family(slot.get("type")):
            warnings.append("%s é %s, mas o slot %s tem %s." % (
                label, filament.get("type"), slot["label"], slot.get("type")))
        elif _colour_distance(filament.get("rgb"), slot.get("rgb")) > 60:
            warnings.append("%s (%s) não tem slot com cor parecida: vai sair na cor do slot %s (%s)." % (
                label, filament.get("hex"), slot["label"], slot.get("hex")))
    shared = [s for s in set(m for m in mapping if m != EXTERNAL_SLOT) if mapping.count(s) > 1]
    for slot_index in sorted(shared):
        warnings.append("O slot %d foi escolhido para mais de uma cor." % (slot_index + 1))
    return warnings


def build_ams_info(filaments, mapping, slots):
    """The ``ams_info`` block for the print order, or None for no ACE."""
    by_index = {slot["index"]: slot for slot in slots}
    entries = []
    for filament, slot_index in zip(filaments, mapping):
        if slot_index is None or int(slot_index) == EXTERNAL_SLOT:
            continue
        slot = by_index.get(int(slot_index)) or {}
        slot_rgb = slot.get("rgb") or filament.get("rgb") or [0, 0, 0]
        entries.append({
            "paint_index": int(filament["paint_index"]),
            "ams_index": int(slot_index),
            "paint_color": list(filament.get("rgb") or slot_rgb),
            "ams_color": list(slot_rgb),
            "material_type": str(slot.get("type") or filament.get("type") or ""),
            "filament_used": float(filament.get("grams") or 0.0),
        })
    if not entries:
        return None
    return {"use_ams": True, "ams_box_mapping": entries}


# ---- printer lookups that never change the dashboard's selection -------------

def _find_printer(printer_id):
    wanted = _as_int(printer_id)
    for printer in get_printers():
        if _as_int(printer.get("id")) == wanted:
            return printer
    return None


def _printer_busy(printer, projects=None):
    """Is ``printer`` running a job? Uses MQTT when it is the selected one."""
    with STATE.lock:
        selected = _as_int((STATE.printer or {}).get("id"))
    if selected is not None and selected == _as_int(printer.get("id")):
        if _print_in_progress(printer):
            return True
    if projects is None:
        try:
            projects = get_projects(limit=20)
        except Exception:
            projects = []
    project = find_active_project(projects, printer.get("id"))
    if not project:
        return False
    status = _project_status(project)
    settings = _project_settings(project)
    progress = _metric_float(settings.get("progress"))
    if progress is None:
        progress = _metric_float(project.get("progress"))
    if status == 1:
        return progress is None or progress < 100
    return status in ACTIVE_PROJECT_STATES and progress is not None and 0 < progress < 100


def start_print_on(printer_id, file_id, ams_info=None):
    """Start ``file_id`` on any printer of the account. Returns ``(ok, message)``."""
    with STATE.lock:
        token = STATE.workbench_token
        logged_in = STATE.is_logged_in()
    if not logged_in or not token:
        return False, "Faça login antes de imprimir."
    try:
        printer = _find_printer(printer_id)
    except Exception as exc:
        return False, "Não consegui consultar a impressora: %s" % exc
    if printer is None:
        return False, "Essa impressora não está mais na conta Anycubic."
    if printer.get("device_status") != 1:
        return False, "%s está offline na nuvem." % (printer.get("name") or "A impressora")
    if _printer_busy(printer):
        return False, "%s ainda está imprimindo." % (printer.get("name") or "A impressora")
    return _send_start_order(file_id, printer, token, ams_info)


# ---- pending print (waits for the colour confirmation) -----------------------

def _slots_for_printer(printer_id, printer=None):
    with STATE.lock:
        selected = dict(STATE.printer or {})
    if printer is None and _as_int(selected.get("id")) == _as_int(printer_id):
        printer = selected
    if printer is None:
        try:
            printer = _find_printer(printer_id) or {}
        except Exception:
            printer = {}
    return ace_slots(printer), printer


def mapping_is_valid(filaments, slots, mapping):
    """A saved mapping still fits the ACE: same length, loaded slots, same material."""
    if not filaments or not isinstance(mapping, list) or len(mapping) != len(filaments):
        return False
    by_index = {slot["index"]: slot for slot in slots}
    for filament, slot_index in zip(filaments, mapping):
        if slot_index == EXTERNAL_SLOT:
            continue
        slot = by_index.get(slot_index)
        if not slot or not slot.get("loaded"):
            return False
        if _material_family(filament.get("type")) != _material_family(slot.get("type")):
            return False
    return True


def create_pending(file_id, name, filaments, printer_id=None, saved_mapping=None,
                   queue_id=None, item_id=None, seconds=None):
    """Hold a cloud file until the user confirms the ACE mapping."""
    with STATE.lock:
        selected = dict(STATE.printer or {})
    if printer_id is None:
        printer_id = selected.get("id")
    slots, printer = _slots_for_printer(printer_id)
    filaments = filaments or []
    if filaments and mapping_is_valid(filaments, slots, saved_mapping):
        mapping = list(saved_mapping)
    else:
        mapping = suggest_mapping(filaments, slots) if filaments else []
    pending = {
        "id": uuid.uuid4().hex[:12],
        "file_id": file_id,
        "name": name,
        "printer_id": printer.get("id") or printer_id,
        "printer_name": printer.get("name") or "",
        "filaments": filaments,
        "mapping": mapping,
        "slots": slots,
        "queue_id": queue_id,
        "item_id": item_id,
        "seconds": seconds,
        "created": _now(),
    }
    _pending_write(pending)
    return pending


def queue_pending_print(file_id, name, data):
    """Hold an uploaded file (and file it in the library)."""
    item = library_add(file_id, name, data)
    filaments = item["filaments"] if item else (gcode_filaments(data) if data is not None else [])
    return create_pending(file_id, name, filaments,
                          saved_mapping=item.get("mapping") if item else None,
                          item_id=item.get("id") if item else None,
                          seconds=item.get("seconds") if item else None)


PENDING_PATH = os.path.join(PLUGIN_DIR, "pending.json")


def _pending_write(pending):
    """Share the held print with every OrcaSlicer window (atomic write)."""
    with STATE.lock:
        STATE.pending = pending
    tmp = PENDING_PATH + ".%d.tmp" % os.getpid()
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(pending, fh)
        os.replace(tmp, PENDING_PATH)
    except Exception:
        try:
            os.remove(tmp)
        except Exception:
            pass


def _pending_read():
    try:
        with open(PENDING_PATH, "r", encoding="utf-8") as fh:
            pending = json.load(fh)
    except Exception:
        pending = None
    if not isinstance(pending, dict):
        pending = None
    with STATE.lock:
        STATE.pending = pending
    return dict(pending) if pending else None


def pending_snapshot():
    pending = _pending_read()
    with STATE.lock:
        selected = dict(STATE.printer or {})
    if pending is None:
        return None
    if _now() - pending.get("created", 0) > PENDING_MAX_AGE:
        cancel_pending()
        return None
    if _as_int(pending.get("printer_id")) == _as_int(selected.get("id")):
        live = ace_slots(selected)
        if live:
            pending["slots"] = live
    slots = pending.get("slots") or []
    pending["warnings"] = mapping_warnings(pending["filaments"], slots, pending["mapping"])
    pending["same_printer"] = True
    return pending


def cancel_pending():
    with STATE.lock:
        STATE.pending = None
    try:
        os.remove(PENDING_PATH)
        return True
    except FileNotFoundError:
        return False
    except Exception:
        return False


def _claim_pending(pending_id):
    """Take the held print for this window, so a second click elsewhere can't
    start it twice. Returns ``(pending, claim_path)`` or ``(None, reason)``."""
    claim = PENDING_PATH + ".claim-%d-%s" % (os.getpid(), uuid.uuid4().hex[:6])
    try:
        os.rename(PENDING_PATH, claim)
    except FileNotFoundError:
        return None, "Esse envio já foi confirmado ou cancelado (talvez na outra janela do Orca)."
    except Exception as exc:
        return None, "Não consegui reservar o envio: %s" % exc
    try:
        with open(claim, "r", encoding="utf-8") as fh:
            pending = json.load(fh)
    except Exception:
        pending = None
    if not isinstance(pending, dict) or pending.get("id") != pending_id:
        _release_claim(claim)
        return None, "Esse envio mudou; confira o cartão de cores de novo."
    return pending, claim


def _release_claim(claim):
    """Put a claimed print back (start failed), unless a newer one exists."""
    try:
        if os.path.exists(PENDING_PATH):
            os.remove(claim)
        else:
            os.rename(claim, PENDING_PATH)
    except Exception:
        pass


def confirm_pending(pending_id, mapping):
    """Start the held print with the user's mapping. Returns ``(ok, message)``."""
    pending, claim = _claim_pending(pending_id)
    if pending is None:
        _pending_read()
        return False, claim
    filaments = pending.get("filaments") or []
    clean = []
    for i in range(len(filaments)):
        try:
            clean.append(int(mapping[i]))
        except (IndexError, TypeError, ValueError):
            clean.append(EXTERNAL_SLOT)
    slots, printer = _slots_for_printer(pending.get("printer_id"))
    ams_info = build_ams_info(filaments, clean, slots) if filaments else None
    try:
        ok, message = start_print_on(pending.get("printer_id"), pending["file_id"], ams_info=ams_info)
    except Exception as exc:
        ok, message = False, "Não foi possível iniciar: %s" % exc
    if not ok:
        _release_claim(claim)
        _pending_read()
    if ok:
        try:
            os.remove(claim)
        except Exception:
            pass
        _pending_read()
        if filaments:
            library_remember_mapping(pending.get("item_id"), pending["file_id"], clean)
        library_mark_printed(pending.get("item_id"), pending["file_id"])
        if pending.get("queue_id"):
            queue_consume(pending["queue_id"])
        used = ", ".join(
            "cor %d → %s" % (f["paint_index"] + 1,
                             "externo" if s == EXTERNAL_SLOT else "slot %d" % (s + 1))
            for f, s in zip(filaments, clean))
        message = "Impressão iniciada em %s%s." % (
            pending.get("printer_name") or printer.get("name") or "impressora",
            (" (" + used + ")") if used else "")
    return ok, message


# ============================================================================
# Print library ("banco") and queue (Maker Vita fork)
# ============================================================================
#
# Every G-code the plugin uploads stays in the account's Anycubic cloud
# storage, so the cloud file id is enough to print it again: no re-upload and
# no slicing. The library keeps that id with what the G-code says about itself
# (thumbnail, time, grams, colours) and the last confirmed ACE mapping.
# The queue holds library items for a printer ("auto" = whichever is free) and
# is released by hand, one job at a time, after the bed has been cleared.

LIBRARY_PATH = os.path.join(PLUGIN_DIR, "library.json")
QUEUE_PATH = os.path.join(PLUGIN_DIR, "queue.json")
LIBRARY_MAX = 300
_lib_lock = threading.RLock()
_library = None
_queue = None
_library_version = 0

_THUMB_RE = re.compile(
    r"; thumbnail begin (\d+)x(\d+) \d+\s*\n(.*?)\n; thumbnail end", re.DOTALL)
_TIME_RE = re.compile(r"^;\s*estimated printing time[^=]*=\s*(.+)$", re.MULTILINE)


def _parse_duration(text):
    total = 0
    found = False
    for value, unit in re.findall(r"(\d+)\s*([dhms])", str(text or "")):
        found = True
        total += int(value) * {"d": 86400, "h": 3600, "m": 60, "s": 1}[unit]
    return total if found else None


def gcode_meta(data):
    """Thumbnail (data URI), estimated seconds and filaments of a G-code."""
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    data = data or b""
    head = data[:ACE_HEAD_BYTES * 4].decode("utf-8", "replace")
    tail = data[max(0, len(data) - ACE_TAIL_BYTES):].decode("utf-8", "replace")
    thumb = ""
    best = 0
    for match in _THUMB_RE.finditer(head):
        width, height = int(match.group(1)), int(match.group(2))
        if width * height <= best:
            continue
        b64 = "".join(line.lstrip("; ").strip() for line in match.group(3).splitlines())
        if b64:
            best = width * height
            thumb = "data:image/png;base64," + b64
    seconds = None
    match = _TIME_RE.search(tail) or _TIME_RE.search(head)
    if match:
        seconds = _parse_duration(match.group(1))
    filaments = gcode_filaments(data)
    return {
        "thumb": thumb,
        "seconds": seconds,
        "filaments": filaments,
        "grams": round(sum(f.get("grams") or 0 for f in filaments), 2),
    }


def _read_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            value = json.load(fh)
        return value if isinstance(value, type(default)) else default
    except Exception:
        return default


def _write_json(path, value):
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(value, fh, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception:
        try:
            os.remove(tmp)
        except Exception:
            pass


_file_mtimes = {}


def _mtime(path):
    try:
        return os.stat(path).st_mtime_ns
    except OSError:
        return 0


def _lib_load():
    """Load the library and queue, re-reading them when another OrcaSlicer
    window has written a newer copy."""
    global _library, _queue, _library_version
    with _lib_lock:
        stamp = _mtime(LIBRARY_PATH)
        if _library is None or stamp != _file_mtimes.get(LIBRARY_PATH):
            if _library is not None:
                _library_version += 1
            _library = _read_json(LIBRARY_PATH, [])
            _file_mtimes[LIBRARY_PATH] = stamp
        stamp = _mtime(QUEUE_PATH)
        if _queue is None or stamp != _file_mtimes.get(QUEUE_PATH):
            _queue = _read_json(QUEUE_PATH, [])
            _file_mtimes[QUEUE_PATH] = stamp


def _lib_changed():
    global _library_version
    _library_version += 1
    _write_json(LIBRARY_PATH, _library)
    _file_mtimes[LIBRARY_PATH] = _mtime(LIBRARY_PATH)


def _queue_changed():
    _write_json(QUEUE_PATH, _queue)
    _file_mtimes[QUEUE_PATH] = _mtime(QUEUE_PATH)


def _clean_name(name):
    return re.sub(r"\.gcode$", "", str(name or ""), flags=re.IGNORECASE)


def library_add(file_id, name, data):
    """File an uploaded G-code in the library; returns the item."""
    _lib_load()
    try:
        meta = gcode_meta(data) if data is not None else {"thumb": "", "seconds": None,
                                                          "filaments": [], "grams": 0}
    except Exception:
        meta = {"thumb": "", "seconds": None, "filaments": [], "grams": 0}
    size = len(data) if data is not None else 0
    with _lib_lock:
        item = None
        for existing in _library:
            if existing.get("name") == _clean_name(name) and existing.get("size") == size:
                item = existing
                break
        if item is None:
            item = {"id": uuid.uuid4().hex[:10], "name": _clean_name(name), "size": size,
                    "category": "", "prints": 0, "mapping": None, "created": _now()}
            _library.insert(0, item)
        else:
            _library.remove(item)
            _library.insert(0, item)
        item.update({
            "file_id": file_id,
            "uploaded": _now(),
            "thumb": meta["thumb"] or item.get("thumb") or "",
            "seconds": meta["seconds"],
            "filaments": meta["filaments"],
            "grams": meta["grams"],
            "objects": _safe_objects(data, meta["grams"], meta["seconds"]) if data is not None else [],
        })
        del _library[LIBRARY_MAX:]
        _lib_changed()
        return dict(item)


def library_items(with_thumbs=True):
    _lib_load()
    with _lib_lock:
        items = [dict(item) for item in _library]
    if not with_thumbs:
        for item in items:
            item.pop("thumb", None)
    return items


def library_get(item_id):
    _lib_load()
    with _lib_lock:
        for item in _library:
            if item.get("id") == item_id:
                return dict(item)
    return None


def library_update(item_id, name=None, category=None):
    _lib_load()
    with _lib_lock:
        for item in _library:
            if item.get("id") == item_id:
                if name is not None and str(name).strip():
                    item["name"] = str(name).strip()[:120]
                if category is not None:
                    item["category"] = str(category).strip()[:40]
                _lib_changed()
                return True
    return False


def library_delete(item_id):
    """Forget an item locally (the cloud copy is left alone)."""
    _lib_load()
    with _lib_lock:
        before = len(_library)
        _library[:] = [item for item in _library if item.get("id") != item_id]
        if len(_library) != before:
            _queue[:] = [job for job in _queue if job.get("item_id") != item_id]
            _queue_changed()
            _lib_changed()
            return True
    return False


def _library_find(item_id=None, file_id=None):
    for item in _library:
        if (item_id and item.get("id") == item_id) or (file_id and item.get("file_id") == file_id):
            return item
    return None


def library_remember_mapping(item_id, file_id, mapping):
    _lib_load()
    with _lib_lock:
        item = _library_find(item_id, file_id)
        if item is not None:
            item["mapping"] = list(mapping)
            _lib_changed()


def library_mark_printed(item_id, file_id):
    _lib_load()
    with _lib_lock:
        item = _library_find(item_id, file_id)
        if item is not None:
            item["prints"] = int(item.get("prints") or 0) + 1
            item["last_printed"] = _now()
            _lib_changed()


def library_version():
    _lib_load()
    return _library_version


def library_print(item_id, printer_id=None):
    """Hold a library item for ``printer_id`` behind the colour confirmation."""
    item = library_get(item_id)
    if item is None:
        return False, "Essa peça não está mais no banco."
    create_pending(item["file_id"], item["name"], item.get("filaments") or [],
                   printer_id=printer_id, saved_mapping=item.get("mapping"),
                   item_id=item["id"], seconds=item.get("seconds"))
    return True, "Confira as cores e clique em Imprimir."


# ---- cost settings (calculadora de custos) -----------------------------------
#
# custo bruto = (filamento + energia + depreciação) × (1 + falha%)
# preço sugerido = custo bruto × markup
# Defaults follow Maker Vita's own sheet: R$ 100/kg, 10 % de falha, markup 3×.

COSTS_PATH = os.path.join(PLUGIN_DIR, "costs.json")
COST_DEFAULTS = {
    "currency": "R$",
    "price_per_kg": 100.0,      # filamento, R$/kg
    "failure_pct": 10.0,        # % somado ao custo para cobrir falhas
    "markup": 3.0,              # preço = custo bruto × markup
    "power_w": 0.0,             # potência média da impressora (W); 0 = sem energia
    "kwh_price": 0.0,           # tarifa R$/kWh
    "deprec_per_hour": 0.0,     # depreciação + manutenção, R$/h
}
_costs = None


def cost_settings():
    global _costs
    with _lib_lock:
        stamp = _mtime(COSTS_PATH)
        if _costs is None or stamp != _file_mtimes.get(COSTS_PATH):
            _file_mtimes[COSTS_PATH] = stamp
            saved = _read_json(COSTS_PATH, {})
            _costs = dict(COST_DEFAULTS)
            for key, value in saved.items():
                if key in COST_DEFAULTS:
                    _costs[key] = value
        return dict(_costs)


def cost_update(values):
    """Merge numeric settings (ignores unknown keys and bad numbers)."""
    global _costs
    current = cost_settings()
    for key, value in (values or {}).items():
        if key not in COST_DEFAULTS:
            continue
        if key == "currency":
            current[key] = str(value or "R$")[:4]
            continue
        try:
            number = float(str(value).replace(",", "."))
        except (TypeError, ValueError):
            continue
        if number < 0 or number != number:
            continue
        current[key] = round(number, 4)
    with _lib_lock:
        _costs = current
        _write_json(COSTS_PATH, current)
        _file_mtimes[COSTS_PATH] = _mtime(COSTS_PATH)
    return dict(current)


def cost_of(grams, seconds, settings=None):
    """Cost breakdown for one print (all values rounded to cents)."""
    s = settings or cost_settings()
    grams = float(grams or 0.0)
    hours = float(seconds or 0.0) / 3600.0
    material = grams / 1000.0 * float(s["price_per_kg"])
    energy = hours * float(s["power_w"]) / 1000.0 * float(s["kwh_price"])
    deprec = hours * float(s["deprec_per_hour"])
    base = material + energy + deprec
    failure = base * float(s["failure_pct"]) / 100.0
    gross = base + failure
    price = gross * float(s["markup"])
    r = lambda v: round(v + 1e-9, 2)
    return {"material": r(material), "energy": r(energy), "deprec": r(deprec),
            "failure": r(failure), "gross": r(gross), "price": r(price)}


# ---- last slice (cost as soon as Orca finishes slicing) ----------------------

def _orca_slice_dir():
    """Orca's temp folder for sliced G-code (``<tmp>/orcaslicer_<uid>``)."""
    import tempfile
    try:
        uid = os.getuid()
    except AttributeError:      # Windows has no uid; Orca uses the plain name there
        return os.path.join(tempfile.gettempdir(), "orcaslicer")
    return os.path.join(tempfile.gettempdir(), "orcaslicer_%d" % uid)


_PLATE_RE = re.compile(r"\.(\d+)\.gcode$", re.IGNORECASE)


_OBJ_START = b"; printing object "
_OBJ_STOP = b"; stop printing object"
_OBJ_SUFFIX_RE = re.compile(r"\s+id:\d+\s+copy\s+\d+\s*$")
_E_RE = re.compile(rb"\sE(-?[0-9.]+)")


def gcode_objects(data, total_grams, total_seconds):
    """Split a plate's filament and time among its objects.

    Every extrusion between Orca's ``; printing object`` / ``; stop printing
    object`` markers counts for that object; what lies outside (purge, prime
    tower, skirt) is shared in proportion. Identical objects are grouped:
    ``[{"name", "count", "grams", "seconds", "share"}]`` per single piece.
    """
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    per_instance = {}
    order = []
    current = None
    relative = True
    last_e = 0.0
    for line in data.split(b"\n"):
        if not line:
            continue
        first = line[:1]
        if first == b";":
            if line.startswith(_OBJ_START):
                current = line[len(_OBJ_START):].strip().decode("utf-8", "replace")
                if current not in per_instance:
                    per_instance[current] = 0.0
                    order.append(current)
            elif line.startswith(_OBJ_STOP):
                current = None
            continue
        if first == b"G":
            head = line[:3]
            if head in (b"G1 ", b"G0 ", b"G2 ", b"G3 ") and b"E" in line:
                match = _E_RE.search(line)
                if not match:
                    continue
                try:
                    value = float(match.group(1))
                except ValueError:
                    continue
                amount = value if relative else value - last_e
                if not relative:
                    last_e = value
                # Only real extrusion moves (with X/Y) count: retracts and
                # de-retracts cancel out and belong to no object.
                if amount > 0 and current is not None and (b" X" in line or b" Y" in line):
                    per_instance[current] += amount
            elif line.startswith(b"G92") and b"E" in line:
                match = _E_RE.search(line)
                if match:
                    try:
                        last_e = float(match.group(1))
                    except ValueError:
                        pass
        elif first == b"M":
            if line.startswith(b"M83"):
                relative = True
            elif line.startswith(b"M82"):
                relative = False
    total = sum(per_instance.values())
    if total <= 0:
        return []
    groups = {}
    for instance in order:
        base = _OBJ_SUFFIX_RE.sub("", instance) or instance
        group = groups.setdefault(base, {"name": base, "count": 0, "mm": 0.0})
        group["count"] += 1
        group["mm"] += per_instance[instance]
    out = []
    for group in groups.values():
        share = group["mm"] / total / group["count"]
        out.append({
            "name": re.sub(r"\.(stl|3mf|obj|step|stp)$", "", group["name"], flags=re.IGNORECASE),
            "count": group["count"],
            "share": round(share, 6),
            "grams": round(float(total_grams or 0) * share, 2),
            "seconds": round(float(total_seconds) * share) if total_seconds else None,
        })
    out.sort(key=lambda g: (-g["count"], g["name"]))
    return out


def _safe_objects(data, grams, seconds):
    try:
        return gcode_objects(data, grams, seconds)
    except Exception:
        return []


def record_slice(path, model_name=""):
    """Read a freshly sliced G-code and keep its cost-relevant numbers."""
    with open(path, "rb") as fh:
        data = fh.read()
    meta = gcode_meta(data)
    match = _PLATE_RE.search(os.path.basename(path or ""))
    plate = int(match.group(1)) if match else None
    with STATE.lock:
        previous = STATE.last_slice if isinstance(STATE.last_slice, dict) else {}
    if meta["seconds"] is None and previous.get("path") == path:
        # Orca fires twice: the raw export first, then the processed file with
        # the time estimate. Keep the estimate from whichever has it.
        meta["seconds"] = previous.get("seconds")
    entry = {
        "path": path,
        "name": _clean_name(model_name) or _clean_name(os.path.basename(path)),
        "plate": plate,
        "grams": meta["grams"],
        "seconds": meta["seconds"],
        "filaments": meta["filaments"],
        "thumb": meta["thumb"],
        "objects": _safe_objects(data, meta["grams"], meta["seconds"]),
        "ts": _now(),
        "slicing": False,
    }
    with STATE.lock:
        STATE.last_slice = entry
    return entry


def _live_status():
    with STATE.lock:
        return {"follower": bool(STATE.live_follower), "note": STATE.live_note or ""}


def _last_slice_status():
    with STATE.lock:
        entry = dict(STATE.last_slice) if isinstance(STATE.last_slice, dict) else None
    return entry


# ---- queue -------------------------------------------------------------------

def queue_items():
    _lib_load()
    with _lib_lock:
        out = []
        for job in _queue:
            item = _library_find(job.get("item_id")) or {}
            out.append({
                "id": job.get("id"),
                "item_id": job.get("item_id"),
                "name": item.get("name") or "(peça removida)",
                "seconds": item.get("seconds"),
                "grams": item.get("grams"),
                "target": job.get("target") or "auto",
                "copies": int(job.get("copies") or 1),
                "colors": [f.get("hex") for f in item.get("filaments") or []],
            })
        return out


def queue_add(item_id, target="auto", copies=1):
    if library_get(item_id) is None:
        return False, "Essa peça não está mais no banco."
    try:
        copies = max(1, min(99, int(copies)))
    except (TypeError, ValueError):
        copies = 1
    with _lib_lock:
        _queue.append({"id": uuid.uuid4().hex[:10], "item_id": item_id,
                       "target": target if target not in (None, "") else "auto",
                       "copies": copies, "created": _now()})
        _queue_changed()
    return True, "Adicionado à fila."


def queue_remove(job_id):
    _lib_load()
    with _lib_lock:
        before = len(_queue)
        _queue[:] = [job for job in _queue if job.get("id") != job_id]
        if len(_queue) != before:
            _queue_changed()
            return True
    return False


def queue_move(job_id, delta):
    _lib_load()
    with _lib_lock:
        for index, job in enumerate(_queue):
            if job.get("id") == job_id:
                new = max(0, min(len(_queue) - 1, index + int(delta)))
                if new != index:
                    _queue.insert(new, _queue.pop(index))
                    _queue_changed()
                return True
    return False


def queue_set(job_id, target=None, copies=None):
    _lib_load()
    with _lib_lock:
        for job in _queue:
            if job.get("id") == job_id:
                if target is not None:
                    job["target"] = target or "auto"
                if copies is not None:
                    try:
                        job["copies"] = max(1, min(99, int(copies)))
                    except (TypeError, ValueError):
                        pass
                _queue_changed()
                return True
    return False


def queue_consume(job_id):
    """One copy of ``job_id`` was started: decrement or drop it."""
    _lib_load()
    with _lib_lock:
        for job in list(_queue):
            if job.get("id") == job_id:
                job["copies"] = int(job.get("copies") or 1) - 1
                if job["copies"] <= 0:
                    _queue.remove(job)
                _queue_changed()
                return


def queue_next_for(printer_id):
    _lib_load()
    wanted = str(printer_id)
    with _lib_lock:
        for job in _queue:
            target = str(job.get("target") or "auto")
            if target == "auto" or target == wanted:
                return dict(job)
    return None


def queue_release(printer_id):
    """Start the next queued job on ``printer_id``.

    With a saved mapping that still fits the printer's ACE the job starts
    right away (the click on "Liberar" is the confirmation that the bed is
    clear). Otherwise the colour card opens for that printer first.
    """
    job = queue_next_for(printer_id)
    if job is None:
        return False, "A fila não tem nada para essa impressora."
    item = library_get(job["item_id"])
    if item is None:
        queue_remove(job["id"])
        return False, "A peça dessa fila saiu do banco; removi da fila."
    filaments = item.get("filaments") or []
    slots, printer = _slots_for_printer(printer_id)
    mapping = item.get("mapping")
    if filaments and not mapping_is_valid(filaments, slots, mapping):
        create_pending(item["file_id"], item["name"], filaments, printer_id=printer_id,
                       saved_mapping=mapping, queue_id=job["id"], item_id=item["id"],
                       seconds=item.get("seconds"))
        return True, ("As cores de %s mudaram desde a última vez: confira o mapa "
                      "e clique em Imprimir." % item["name"])
    ams_info = build_ams_info(filaments, mapping, slots) if filaments else None
    ok, message = start_print_on(printer_id, item["file_id"], ams_info=ams_info)
    if ok:
        queue_consume(job["id"])
        library_mark_printed(item["id"], item["file_id"])
        message = "Fila: %s começou em %s." % (item["name"], printer.get("name") or "impressora")
    return ok, message


# ============================================================================
# Local OctoPrint-compatible bridge (direct print from OrcaSlicer)
# ============================================================================

# Only one upload at a time across the dashboard and the bridge: the cloud
# locks storage per file and the UI has a single progress panel.
_upload_lock = threading.Lock()
_upload_in_flight = False


def _begin_upload():
    global _upload_in_flight
    with _upload_lock:
        if _upload_in_flight:
            return False
        _upload_in_flight = True
        return True


def _end_upload():
    global _upload_in_flight
    with _upload_lock:
        _upload_in_flight = False


_BRIDGE_KEY_SALT = "anycubic-cloud-plugin/bridge/v1"


def _derive_bridge_api_key():
    """A stable API key for this machine.

    The key used to be a random value stored in state.json *inside the plugin
    folder*. The folder is replaced when the plugin is updated or reinstalled,
    so that file — and the key with it — could disappear, changing the key the
    user must paste into OrcaSlicer's printer profile. Deriving it from the
    machine's own identity instead means there is nothing to lose: the same key
    is used on every install of this plugin on this computer.
    """
    import getpass
    import platform
    seed = "|".join([
        _BRIDGE_KEY_SALT,
        str(uuid.getnode()),
        platform.node(),
        getpass.getuser(),
    ])
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def _apply_bridge_api_key(key):
    """Update the live bridge's expected key without restarting it.

    The running server captured the key at startup. When a stored key is
    recovered from OrcaSlicer's config, the bridge only has to be told; a
    restart would drop a print in flight.
    """
    with BRIDGE.lock:
        server = BRIDGE.server
        if server is not None:
            try:
                server.api_key = key
            except Exception:
                pass


def bridge_api_key():
    """Return the API key for the local bridge.

    Order of preference: an existing key from this install (or recovered from
    OrcaSlicer's plugin config), otherwise the key derived from this machine.
    The key is never regenerated, so it survives updates and reinstalls.
    """
    with STATE.lock:
        key = STATE.bridge_api_key
    if key:
        return key
    return _derive_bridge_api_key()


def _parse_multipart_form(content_type, body):
    """Parse a multipart/form-data body into ``{name: {filename, data}}``.

    OrcaSlicer/curl sends the G-code as a raw binary part, so this splits on
    the boundary bytes and keeps the payload untouched. The standard-library
    alternatives either normalise line endings (email) or are removed in
    Python 3.13 (cgi).
    """
    match = re.search(r'boundary="?([^";]+)"?', content_type or "", re.I)
    if not match:
        return {}
    marker = b"--" + match.group(1).encode("latin-1", "replace")
    fields = {}
    for part in body.split(marker)[1:]:
        if part.startswith(b"--"):
            break
        if part.startswith(b"\r\n"):
            part = part[2:]
        elif part.startswith(b"\n"):
            part = part[1:]

        head, separator, data = part.partition(b"\r\n\r\n")
        if not separator:
            head, separator, data = part.partition(b"\n\n")
        if not separator:
            continue
        if data.endswith(b"\r\n"):
            data = data[:-2]
        elif data.endswith(b"\n"):
            data = data[:-1]

        headers = {}
        for line in head.replace(b"\r\n", b"\n").split(b"\n"):
            if b":" not in line:
                continue
            name, value = line.split(b":", 1)
            try:
                headers[name.strip().lower().decode("ascii")] = (
                    value.strip().decode("utf-8", "replace"))
            except Exception:
                continue

        disposition = headers.get("content-disposition", "")
        name_match = re.search(r'\bname="([^"]*)"', disposition)
        if not name_match:
            continue
        filename_match = re.search(r'\bfilename="([^"]*)"', disposition)
        fields[name_match.group(1)] = {
            "filename": filename_match.group(1) if filename_match else None,
            "data": data,
        }
    return fields


def _field_value(fields, name):
    item = fields.get(name) or {}
    return (item.get("data") or b"").decode("utf-8", "replace").strip()


def _gcode_from_3mf(data, plateindex=""):
    """Extract the sliced G-code from an Orca ``.gcode.3mf`` bundle."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except Exception as exc:
        raise UploadError("Could not read the .gcode.3mf bundle: %s" % exc)
    with archive:
        names = archive.namelist()
        chosen = ""
        if plateindex:
            try:
                wanted = "Metadata/plate_%d.gcode" % int(plateindex)
            except (TypeError, ValueError):
                wanted = ""
            if wanted and wanted in names:
                chosen = wanted
        if not chosen:
            plates = sorted(
                name for name in names
                if re.match(r"^Metadata/plate_\d+\.gcode$", name))
            if plates:
                chosen = plates[0]
        if not chosen:
            gcodes = sorted(
                name for name in names if name.lower().endswith(".gcode"))
            if gcodes:
                chosen = gcodes[0]
        if not chosen:
            raise UploadError(
                "The .gcode.3mf bundle did not contain a G-code file.")
        info = archive.getinfo(chosen)
        if info.file_size > BRIDGE_MAX_UPLOAD:
            raise UploadError(
                "The G-code inside the .gcode.3mf bundle is larger than the "
                "bridge limit (%d MB)." % (BRIDGE_MAX_UPLOAD // (1024 * 1024)))
        try:
            return archive.read(chosen)
        except Exception as exc:
            raise UploadError(
                "Could not extract the G-code from the .gcode.3mf bundle: %s"
                % exc)


def _bridge_bind_error(exc, port):
    if isinstance(exc, PermissionError) or "permission" in str(exc).lower():
        return (
            "OrcaSlicer blocked the local bridge from opening port %d. "
            "Re-enable the plugin and approve its network permission." % port)
    errno = getattr(exc, "errno", None)
    if errno in (48, 98, 10048):
        return (
            "Port %d is already in use. Close whatever is using it, then "
            "reopen the Anycubic Cloud tab." % port)
    return "The local bridge could not start: %s" % (str(exc) or "unknown error")


class _BridgeHandler(BaseHTTPRequestHandler):
    """Minimal OctoPrint REST surface used by OrcaSlicer's print-host upload."""

    server_version = "AnycubicBridge/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        # The bridge is intentionally quiet; errors reach the dashboard.
        pass

    def _send_json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except Exception:
            pass

    def _error(self, status, message):
        self._send_json(status, {"error": str(message)})

    def _authorized(self):
        expected = str(getattr(self.server, "api_key", "") or "")
        if not expected:
            return True
        provided = str(self.headers.get("X-Api-Key", "") or "").strip()
        try:
            return hmac.compare_digest(provided, expected)
        except TypeError:
            return False

    def _send_text(self, status):
        body = (
            "<!doctype html><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width\">"
            "<title>Anycubic Cloud</title>"
            "<style>"
            "body{margin:0;padding:32px;color-scheme:light dark;"
            "font:15px/1.55 -apple-system,BlinkMacSystemFont,'Segoe UI',"
            "sans-serif;max-width:42rem}"
            "h1{font-size:20px;line-height:1.25;margin:0 0 12px}"
            "p{margin:0 0 10px}"
            ".note{opacity:.68;font-size:13px}"
            "</style>"
            "<h1>Print progress is in Anycubic Cloud</h1>"
            "<p>Open the Anycubic Cloud tab in OrcaSlicer to view status, "
            "temperatures, and the camera.</p>"
            "<p class=\"note\">This local bridge only handles print uploads.</p>"
        ).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except Exception:
            pass

    def _require_auth(self):
        if self._authorized():
            return True
        accept = str(self.headers.get("Accept", "") or "").lower()
        if self.command == "GET" and "text/html" in accept:
            self._send_text(401)
        else:
            self._error(
                401,
                "Invalid API key. Copy the key from the Anycubic Cloud dashboard.")
        return False

    def do_GET(self):
        path = urlparse(self.path).path.rstrip("/") or "/"
        if not self._require_auth():
            return
        if path == "/api/version":
            self._send_json(200, {
                "api": "0.1",
                "server": "1.0",
                "text": "OctoPrint 1.9.0 (Anycubic Cloud bridge)",
            })
            return
        self._error(404, "Not found.")

    def do_POST(self):
        path = urlparse(self.path).path.rstrip("/") or "/"
        if not self._require_auth():
            return
        if path == "/api/files/local":
            self._upload()
            return
        self._error(404, "Not found.")

    def _upload(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            self._error(400, "Invalid Content-Length.")
            return
        if length <= 0:
            self._error(400, "The upload body is empty.")
            return
        if length > BRIDGE_MAX_UPLOAD:
            self._error(413, "The upload is larger than the bridge limit (%d MB)." % (
                BRIDGE_MAX_UPLOAD // (1024 * 1024)))
            return
        try:
            body = self.rfile.read(length)
        except Exception as exc:
            self._error(400, "Could not read the upload: %s" % exc)
            return
        if len(body) != length:
            self._error(400, "The upload was cut short.")
            return

        content_type = self.headers.get("Content-Type") or ""
        if "multipart/form-data" not in content_type.lower():
            self._error(415, "Expected multipart/form-data.")
            return
        fields = _parse_multipart_form(content_type, body)
        item = fields.get("file") or {}
        filename = os.path.basename(
            str(item.get("filename") or "").replace("\\", "/")).strip()
        data = item.get("data") or b""
        if not filename:
            self._error(400, "No file was included in the upload.")
            return
        bundle = filename.lower().endswith(".gcode.3mf")
        if not bundle and not filename.lower().endswith(WATCH_EXTENSIONS):
            self._error(
                400, "The bridge only accepts .gcode files (got %s)." % filename)
            return
        if not data:
            self._error(400, "That G-code file is empty.")
            return
        if bundle:
            try:
                data = _gcode_from_3mf(
                    data, _field_value(fields, "plateindex"))
            except UploadError as exc:
                self._error(400, str(exc))
                return
            filename = filename[:-4]
            if not data:
                self._error(400, "The .gcode.3mf bundle contained an empty G-code file.")
                return

        print_it = _field_value(fields, "print").lower() in (
            "true", "1", "yes", "on")
        if print_it:
            ok, message = print_preflight(refresh=True)
            if not ok:
                self._error(409, message)
                return

        if not _begin_upload():
            self._error(409, "An upload is already in progress.")
            return

        bridge = getattr(self.server, "bridge", None)
        try:
            STATE.set_upload({
                "name": filename, "phase": "upload", "percent": 0,
                "done": False, "ok": None, "message": "", "file_id": None,
            })

            def progress(phase, percent):
                STATE.patch_upload(
                    name=filename, phase=phase, percent=round(percent, 1),
                    done=False, ok=None, message="", file_id=None)
                if bridge is not None and phase in ("upload", "claim"):
                    with bridge.lock:
                        bridge.last_job = filename

            result = upload_gcode_bytes(data, filename, progress)
            message = "%s guardado no banco (arquivo #%s na nuvem)." % (
                result["name"], result["file_id"])
            if not print_it:
                library_add(result["file_id"], result["name"], data)
                STATE.set_notice(message)
            if print_it:
                queue_pending_print(result["file_id"], result["name"], data)
                message = ("%s enviado. Confira as cores do ACE na aba "
                           "Anycubic Cloud e clique em Imprimir." % result["name"])
                STATE.set_notice(message)
            STATE.patch_upload(
                name=result["name"], phase="done", percent=100, done=True,
                ok=True, message=message, file_id=result["file_id"])
            if bridge is not None:
                with bridge.lock:
                    bridge.last_job = result["name"]
                    bridge.last_error = ""
            self._send_json(201, {
                "done": True,
                "files": {"local": {
                    "name": result["name"],
                    "origin": "local",
                    "path": result["name"],
                }},
            })
        except Exception as exc:
            message = str(exc) or "Upload failed."
            STATE.patch_upload(
                name=filename, phase="error", percent=0, done=True,
                ok=False, message=message, file_id=None)
            STATE.set_notice(message, error=True)
            if bridge is not None:
                with bridge.lock:
                    bridge.last_error = message
            self._error(500, message)
        finally:
            _end_upload()


class _BridgeHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def server_bind(self):
        # HTTPServer.server_bind() calls socket.getfqdn(), which performs a
        # reverse-DNS lookup. The bridge is loopback-only, and that lookup can
        # stall or be blocked by the host's socket audit hook.
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port


class BridgeService:
    """Run the loopback OctoPrint-compatible server in a daemon thread."""

    def __init__(self):
        self.lock = threading.Lock()
        self.server = None
        self.thread = None
        self.port = BRIDGE_PORT
        self.error = ""
        self.error_ts = 0.0
        self.stopping = False
        self.last_job = ""
        self.last_error = ""

    def start(self, port=None):
        wanted = BRIDGE_PORT if port is None else int(port)
        with self.lock:
            if self.server is not None:
                return True
            if self.thread is not None and self.thread.is_alive():
                return True
            if self.error and (_now() - self.error_ts) < BRIDGE_RETRY_SECONDS:
                return False
            self.error = ""
            self.stopping = False
            self.port = wanted
            thread = threading.Thread(
                target=self._serve, args=(wanted, bridge_api_key()),
                name="anycubic-bridge", daemon=True)
            self.thread = thread
        thread.start()
        return True

    def _serve(self, port, api_key):
        server = None
        try:
            server = _BridgeHTTPServer((BRIDGE_HOST, port), _BridgeHandler)
            server.api_key = api_key
            server.bridge = self
            with self.lock:
                if self.stopping:
                    server.server_close()
                    self.thread = None
                    return
                self.server = server
                self.port = int(server.server_address[1])
                self.error = ""
            server.serve_forever(poll_interval=0.25)
        except Exception as exc:
            with self.lock:
                self.error = _bridge_bind_error(exc, port)
                self.error_ts = _now()
                self.server = None
        finally:
            if server is not None:
                try:
                    server.server_close()
                except Exception:
                    pass
            with self.lock:
                if self.server is server:
                    self.server = None
                self.thread = None

    def stop(self):
        with self.lock:
            self.stopping = True
            server = self.server
            self.server = None
        if server is not None:
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass

    def status(self):
        with self.lock:
            return {
                "running": self.server is not None,
                "host": BRIDGE_HOST,
                "port": self.port,
                "error": self.error,
                "last_job": self.last_job,
                "last_error": self.last_error,
            }


BRIDGE = BridgeService()


def start_bridge():
    """Start the loopback bridge once; safe to call on every poll."""
    try:
        return BRIDGE.start()
    except Exception as exc:
        with BRIDGE.lock:
            BRIDGE.error = "The local bridge could not start: %s" % exc
            BRIDGE.error_ts = _now()
        return False


def stop_bridge():
    try:
        BRIDGE.stop()
    except Exception:
        pass


def bridge_status():
    status = BRIDGE.status()
    with STATE.lock:
        status["api_key"] = STATE.bridge_api_key
    return status


# ============================================================================
# Print controls: pause / resume / stop (orders 2 / 3 / 4)
# ============================================================================

_control_lock = threading.Lock()
_control_in_flight = False


def _control_body(action, project_id, printer_id):
    return {
        "order_id": CONTROL_ORDERS[action],
        "printer_id": int(printer_id),
        "project_id": int(project_id),
        "data": None,
        "ams_info": None,
        "settings": None,
    }


def control_print(action, confirmed=False):
    """Pause, resume or stop the active print task. Returns ``(ok, message)``.

    The active project is re-read immediately before the order is sent, so a
    stale dashboard cannot pause or stop a job that has already finished.
    ``confirmed`` must be true: the caller is expected to have shown the user
    an irreversible-action prompt.
    """
    global _control_in_flight

    action = str(action or "").strip().lower()
    if action not in CONTROL_ORDERS:
        return False, "Unknown print control: %s" % action
    if not confirmed:
        return False, "Print controls require confirmation. Nothing was sent."

    with STATE.lock:
        printer = dict(STATE.printer or {})
        token = STATE.workbench_token
        logged_in = STATE.is_logged_in()
    if not logged_in or not token:
        return False, "Sign in before controlling a print."
    printer_id = printer.get("id")
    if not printer_id:
        return False, "Select a printer before controlling a print."
    device_status = _as_int(printer.get("device_status"))
    if device_status is not None and device_status != 1:
        return False, "The printer is offline on Anycubic Cloud."

    with _control_lock:
        if _control_in_flight:
            return False, "Another print control is already being sent."
        _control_in_flight = True
    try:
        try:
            projects = get_projects()
        except Exception as exc:
            return False, "Could not check the current job: %s" % exc

        project = find_active_project(projects, printer_id)
        if project is None:
            return False, "There is no active print job on this printer."
        project_id = _as_int(project.get("id"))
        if project_id is None:
            return False, "The cloud did not return a project id for the active job."

        status = _project_status(project)
        paused = _project_paused(project)
        if action in ("pause", "resume") and status != PAUSE_RESUME_PROJECT_STATE:
            return False, "Pause and resume are only available while the printer is printing."
        if action == "pause" and paused:
            return False, "The print is already paused."
        if action == "resume" and not paused:
            return False, "The print is not paused."

        body = _control_body(action, project_id, printer_id)
        try:
            resp = _http_json("POST", SEND_ORDER_PATH, body, token=token, timeout=30)
        except Exception as exc:
            return False, "%s request failed: %s" % (CONTROL_VERBS[action], exc)
        if resp.get("code") != 1:
            return False, "The printer rejected the %s request: %s" % (
                action, resp.get("msg") or "code %s" % resp.get("code"))

        # Patch the cache immediately so the dashboard reflects the command
        # without waiting for the next HTTP refresh.
        with STATE.lock:
            current = STATE.project
            if action == "stop":
                STATE.project = None
                STATE.project_ts = _now()
            elif isinstance(current, dict) and _as_int(current.get("id")) == project_id:
                current = dict(current)
                current["pause"] = 1 if action == "pause" else 0
                STATE.project = current
                STATE.project_ts = _now()
            STATE.project_error = ""

        name = printer.get("name") or "the printer"
        messages = {
            "pause": "Pause requested for %s. The printer will pause the job." % name,
            "resume": "Resume requested for %s. The printer will continue the job." % name,
            "stop": "Stop requested for %s. The job will be cancelled." % name,
        }
        return True, messages[action]
    finally:
        with _control_lock:
            _control_in_flight = False


def build_status():
    with STATE.lock:
        printer = dict(STATE.printer or {})
        status_payload = STATE.status_payload
        print_payload = STATE.print_payload
        logged_in = STATE.is_logged_in()
        email = STATE.email
        monitoring = STATE.monitoring
        connected = STATE.mqtt_connected
        mqtt_error = STATE.mqtt_error
        last_message = STATE.last_message_ts
        project = dict(STATE.project) if isinstance(STATE.project, dict) else None
        project_ts = STATE.project_ts
        project_error = STATE.project_error
        camera_state = STATE.camera_state
        camera_error = STATE.camera_error
        camera_started = STATE.camera_started
        video_ts = STATE.video_ts

    payloads = [status_payload, print_payload]
    # print/report is the printer's live job stream. status/report is a slower
    # heartbeat and can still carry the cloud's older project snapshot, which
    # on some firmware contains curr_layer=0, total_layers=-1 and remain_time=-1.
    # Search print/report first for job counters so those sentinels cannot mask
    # the live values; state and temperatures still read from both payloads.
    job_payloads = [print_payload, status_payload]
    # Fall back to the temps the cloud recorded in the printer list, so the
    # dashboard is not empty before the first status/report arrives.
    parameter = printer.get("parameter")
    temp_payloads = payloads + [parameter if isinstance(parameter, dict) else None]
    notice, notice_error = STATE.take_notice()
    watch = watch_snapshot()

    # Whether a job is running is decided in _print_in_progress(): the live MQTT
    # report when it is fresh, otherwise cloud project evidence that shows work
    # that has started and not finished. A stale cached printer snapshot that
    # still says "busy" must not put a job on the dashboard.
    printing = _print_in_progress(printer)
    if printing:
        job_active = True
        job_paused = _project_paused(project)
        job_status = _project_status(project)
        job_settings = _project_settings(project)
    else:
        job_active = False
        job_paused = False
        job_status = None
        job_settings = {}
    with STATE.lock:
        upload = dict(STATE.upload) if isinstance(STATE.upload, dict) else None

    def one(keys, from_=None):
        return _find(from_ if from_ is not None else payloads, keys)

    def job_one(keys):
        # Payload order wins over key order here: a live print/report field
        # must not lose to a differently named stale field in status/report.
        for payload in job_payloads:
            if payload is None:
                continue
            value = _find([payload], keys)
            if value is not None:
                return value
        return None

    nozzle = _as_float(one(["curr_nozzle_temp", "nozzle_temp", "nozzle_temperature"], temp_payloads))
    nozzle_target = _as_float(one(["target_nozzle_temp", "nozzle_target_temp", "target_nozzle"], temp_payloads))
    bed = _as_float(one(["curr_hotbed_temp", "bed_temp", "hotbed_temp"], temp_payloads))
    bed_target = _as_float(one(["target_hotbed_temp", "bed_target_temp", "target_hotbed"], temp_payloads))

    progress = _progress_percent(job_payloads)
    layer = _metric_int(
        job_one(["curr_layer", "current_layer", "layer", "layer_num"]))
    total_layers = _metric_int(
        job_one(["total_layers", "total_layer", "layer_count", "layers_total"]),
        minimum=1)
    print_state = one(["print_status", "state", "status", "device_status"])
    filename = job_one(["filename", "file_name", "gcode_name", "task_name", "model"])
    remaining = _metric_float(
        job_one(["remain_time", "remaining_time", "print_remain_time", "left_time"]))
    elapsed = _metric_float(
        job_one(["print_time", "elapsed_time", "printing_time"]))

    job_file = (project.get("gcode_name") or project.get("name")
                or project.get("file_name") or "") if project else ""
    job_progress = _metric_float(project.get("progress")) if project else None
    job_remaining = _metric_float(project.get("remain_time")) if project else None
    if job_remaining is None:
        job_remaining = _metric_float(job_settings.get("remain_time"))
    job_layer = _metric_int(job_settings.get("curr_layer"))
    job_total = _metric_int(job_settings.get("total_layers"), minimum=1)
    job_elapsed = _metric_float(job_settings.get("print_time"))

    # The HTTP project record fills gaps in the MQTT snapshot.
    if progress is None and job_progress is not None:
        progress = round(job_progress, 1)
    if not filename and job_file:
        filename = job_file
    if remaining is None:
        remaining = job_remaining
    if layer is None:
        layer = job_layer
    if total_layers is None:
        total_layers = job_total
    if elapsed is None:
        elapsed = job_elapsed

    # The cloud project omits total_layers on firmware that does not report it.
    # The file being printed usually sits in the watch folder, and its header
    # carries the layer count, so recover it there without any UI-thread I/O.
    if total_layers is None:
        wanted = {_gcode_key(filename), _gcode_key(job_file)}
        wanted.discard("")
        if wanted:
            for item in watch.get("files") or []:
                if (_gcode_key(item.get("name")) in wanted
                        and item.get("layers")):
                    total_layers = int(item["layers"])
                    break

    # A printer that reports curr_layer=0 for the whole job still has a usable
    # progress percentage. Estimate the layer from the confirmed layer count
    # and mark it so the dashboard can show the value as approximate.
    layer_estimated = False
    if (total_layers and progress is not None and progress > 0
            and (layer is None or layer <= 0)):
        layer = max(1, min(total_layers, int(round(
            total_layers * min(progress, 100.0) / 100.0))))
        layer_estimated = True

    # Firmware that reports remain_time=-1 still reports elapsed print_time and
    # progress. Extrapolating from those two gives a usable countdown.
    remaining_estimated = False
    if (remaining is None and elapsed is not None and progress is not None
            and printing):
        if progress >= 100:
            remaining = 0.0
        elif progress > 0:
            remaining = round(max(
                0.0, elapsed * (100.0 - progress) / progress), 1)
        if remaining is not None:
            remaining_estimated = True

    if job_paused:
        print_state = "paused"
    elif print_state is None and job_status is not None:
        print_state = {
            1: "printing", 4: "downloading", 5: "checking",
            6: "preheating", 7: "slicing",
        }.get(job_status, job_status)

    age = round(_now() - last_message, 1) if last_message else None
    # status/report is a ~5 minute heartbeat, not a stream; anything older than
    # two intervals is stale and must not be presented as live (design §3.5).
    stale = age is None or age > STALE_AFTER

    last_seen = printer.get("last_update_time")
    last_seen = round(last_seen / 1000.0, 0) if isinstance(last_seen, (int, float)) and last_seen else None

    online = printer.get("device_status") == 1
    control_busy = bool(_control_in_flight)
    can_control = bool(logged_in and online and job_active and not control_busy)
    project_age = round(_now() - project_ts, 1) if project_ts else None
    camera_age = round(_now() - camera_started, 1) if camera_started else None
    video_age = round(_now() - video_ts, 1) if video_ts else None

    raw = {}
    for name, payload in (("status", status_payload), ("print", print_payload)):
        if payload is None:
            continue
        try:
            text = json.dumps(payload, ensure_ascii=False)
        except Exception:
            text = str(payload)
        raw[name] = text[:3000]

    return {
        "type": "status",
        "login": logged_in,
        "email": email or "",
        "monitoring": monitoring,
        "printer": {
            "name": printer.get("name") or "",
            "model": printer.get("model") or "",
            "online": printer.get("device_status") == 1,
            "reason": printer.get("reason") or "",
            "last_seen": last_seen,
        },
        "mqtt": {
            "connected": connected,
            "error": mqtt_error,
            "last_message": age,
            "stale": stale,
        },
        "temps": {
            "nozzle": nozzle,
            "nozzle_target": nozzle_target,
            "bed": bed,
            "bed_target": bed_target,
        },
        "print": {
            "state": print_state,
            "progress": progress,
            "layer": layer,
            "total_layers": total_layers,
            "layer_estimated": layer_estimated,
            "file": filename,
            "remaining": remaining,
            "remaining_estimated": remaining_estimated,
            "elapsed": elapsed,
        },
        "printing": printing,
        "job": {
            "known": project is not None,
            "id": project.get("id") if project else None,
            "file": job_file,
            "active": job_active,
            "paused": job_paused,
            "status": job_status,
            "progress": job_progress,
            "remaining": remaining if remaining is not None else job_remaining,
            "age": project_age,
            "error": project_error,
            "busy": control_busy,
            "can_pause": can_control and job_status == PAUSE_RESUME_PROJECT_STATE and not job_paused,
            "can_resume": can_control and job_paused,
            "can_stop": can_control,
        },
        "watch": {
            "dir": watch["path"],
            "error": watch["error"],
            "allowed": watch["allowed"],
            "files": watch["files"],
            "scanning": watch["scanning"],
            "stalled": watch["stalled"],
            "status": watch["status"],
            "scan_age": watch["scan_age"],
        },
        "camera": {
            "state": camera_state,
            "error": camera_error,
            "available": bool(logged_in and online and monitoring),
            "age": camera_age,
            "last_report": video_age,
        },
        "upload": upload,
        "ace": ace_slots(printer),
        "pending": pending_snapshot(),
        "queue": queue_items(),
        "library_version": library_version(),
        "costs": cost_settings(),
        "live": _live_status(),
        "last_slice": _last_slice_status(),
        "bridge": bridge_status(),
        "notice": notice,
        "notice_error": notice_error,
        "raw": raw,
    }


def start_monitoring():
    with STATE.lock:
        if not STATE.is_logged_in():
            return False, "Sign in first: run the 'Anycubic Login' script or paste a token in the Config tab."
        if not STATE.printer:
            return False, "Select a printer first: run the 'Select Printer' script or use the dashboard button."
        existing = STATE.mqtt_service
    if existing is not None and existing.running:
        return True, "Monitoring already running."
    service = MqttService()
    with STATE.lock:
        STATE.mqtt_service = service
    return service.start()


def stop_monitoring():
    with STATE.lock:
        service = STATE.mqtt_service
    if service is None:
        return True, "Monitoring is not running."
    return service.stop()


# ============================================================================
# Camera: order 1001 / Agora or KVS WebRTC viewer
# ============================================================================

_webcam_lock = threading.RLock()
_webcam_session = None
_webcam_in_flight = False
_webcam_stops = 0
_webcam_generation = 0


def camera_open(printer_id=None):
    """Open the printer camera and return its stream credentials.

    Returns ``(session, error)``. ``session["mode"]`` is ``"agora"`` for the
    new shengwang service or ``"kvs"`` for the legacy AWS path. The order is
    read-only with respect to the print: it only makes the camera available
    to a viewer.
    """
    with STATE.lock:
        token = STATE.workbench_token
        printer = dict(STATE.printer or {})
    if not token:
        return None, "Sign in first: the camera needs a cloud session."
    try:
        pid = int(printer_id or printer.get("id") or 0)
    except Exception:
        pid = 0
    if not pid:
        return None, "Select a printer first."
    try:
        # Both details are load-bearing and fail only as the misleading
        # "Video service upgraded. Update the slicer to enable." message:
        # order_id is a string, and shengwang_rtc_support is top-level.
        response = _http_json(
            "POST", SEND_ORDER_PATH,
            {
                "order_id": str(CAMERA_OPEN_ORDER),
                "printer_id": pid,
                "shengwang_rtc_support": True,
            },
            token=token, timeout=30,
        )
    except Exception as exc:
        return None, "Camera request failed: %s" % exc
    if response.get("code") != 1:
        return None, "The printer rejected the camera request: %s" % (
            response.get("msg") or "unknown error")
    data = response.get("data") or {}
    try:
        agora = _agora_credentials(data, pid)
    except Exception as exc:
        return None, str(exc)
    if agora is not None:
        return {
            "printer_id": pid,
            "msgid": data.get("msgid") or agora.msgid,
            "mode": "agora",
            "credentials": agora,
        }, ""
    if not data.get("token"):
        # The cloud says "Operation successful" but omits the credential
        # block when another session (the slicer or the phone app) already
        # holds the printer's camera.
        detail = response.get("msg") or ""
        if detail and "upgraded" in detail.lower():
            return None, detail
        return None, (
            "The printer returned no camera credentials. If Anycubic "
            "Slicer Next or the phone app is showing this camera, close it "
            "and try again; otherwise the printer may not have a camera.")
    try:
        creds = _camera_credentials(data.get("token") or {})
    except Exception as exc:
        detail = response.get("msg") or ""
        if detail and "upgraded" in detail.lower():
            return None, detail
        return None, str(exc)
    return {
        "printer_id": pid,
        "msgid": data.get("msgid") or "",
        "mode": "kvs",
        "credentials": creds,
    }, ""


def camera_close(printer_id=None, timeout=20):
    """Close the printer camera session (order 1002). Best effort."""
    with STATE.lock:
        token = STATE.workbench_token
        printer = dict(STATE.printer or {})
    try:
        pid = int(printer_id or printer.get("id") or 0)
    except Exception:
        pid = 0
    if not token or not pid:
        return False, "No camera session to close."
    try:
        response = _http_json(
            "POST", SEND_ORDER_PATH,
            {"order_id": CAMERA_CLOSE_ORDER, "printer_id": pid},
            token=token, timeout=timeout,
        )
    except Exception as exc:
        return False, "Could not close the camera: %s" % exc
    if response.get("code") != 1:
        return False, "Could not close the camera: %s" % (
            response.get("msg") or "unknown error")
    return True, "Camera closed."


def webcam_start(page=None):
    """Open the camera and return the viewer configuration for its service.

    Returns ``(ok, message, config)``. ``config["mode"]`` selects the
    dashboard player: ``"kvs"`` uses the legacy AWS signaling URL, ``"agora"``
    asks the page for an SDP offer and lets the plugin broker the Agora join.
    ``page`` is kept so the Agora session can post frames back to the
    dashboard that asked for the stream.
    """
    global _webcam_in_flight, _webcam_session, _webcam_generation

    with _webcam_lock:
        if _webcam_in_flight:
            return False, "The camera is already starting.", None
        _webcam_in_flight = True

    generation = None
    try:
        # A stop releases the printer camera with order 1002. Do not open a
        # new session until that request has finished, or the old close could
        # arrive after the new open and kill the new stream.
        deadline = time.monotonic() + 15.0
        while True:
            with _webcam_lock:
                stopping = _webcam_stops > 0
            if not stopping:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    "The camera is still stopping. Try again in a moment.")
            time.sleep(0.1)

        with _webcam_lock:
            _webcam_generation += 1
            generation = _webcam_generation
            previous = _webcam_session
            _webcam_session = None

        with STATE.lock:
            logged_in = STATE.is_logged_in()
            printer = dict(STATE.printer or {})
            service = STATE.mqtt_service
            mqtt_connected = STATE.mqtt_connected
            state = STATE.camera_state
        if not logged_in:
            raise RuntimeError(
                "Sign in first: the camera needs a cloud session.")
        if not printer.get("id") or not printer.get("key"):
            raise RuntimeError("Select a printer first.")
        if service is None or not service.running:
            raise RuntimeError(
                "Start monitoring first. The camera uses the cloud "
                "session that monitoring keeps alive.")

        with STATE.lock:
            STATE.camera_state = "starting"
            STATE.camera_error = ""
            STATE.camera_started = 0.0

        # Reconnecting replaces any previous camera session cleanly. Only the
        # legacy KVS path uses the MQTT start/stopCapture handshake.
        if previous is not None or state in ("starting", "connecting", "live"):
            previous_mode = (previous or {}).get("mode", "kvs")
            previous_worker = (previous or {}).get("agora")
            if previous_worker is not None:
                try:
                    previous_worker.stop()
                except Exception:
                    pass
            if previous_mode == "kvs":
                try:
                    service.publish_video("stopCapture")
                except Exception:
                    pass
            try:
                camera_close(printer.get("id"), timeout=10)
            except Exception:
                pass

        opened, error = camera_open(printer.get("id"))
        if not opened:
            raise RuntimeError(error)
        mode = opened.get("mode") or "kvs"
        creds = opened["credentials"]

        if mode == "agora":
            # The camera order itself makes the printer join the Agora
            # channel. No MQTT startCapture is involved.
            with _webcam_lock:
                cancelled = generation != _webcam_generation
                if not cancelled:
                    _webcam_session = {
                        "printer_id": opened["printer_id"],
                        "order_msgid": opened["msgid"],
                        "started": _now(),
                        "mode": "agora",
                        "credentials": creds,
                        "agora": None,
                        "page": page,
                    }
                    with STATE.lock:
                        STATE.camera_state = "connecting"
                        STATE.camera_started = _now()
                        STATE.camera_error = ""
            if cancelled:
                try:
                    camera_close(printer.get("id"))
                except Exception:
                    pass
                raise RuntimeError("Camera start was cancelled.")
            return True, "Camera opened. Waiting for the first frame…", {
                "mode": "agora",
                # The join can wait up to 20 s for the gateway and another
                # 10 s for the printer to announce its stream.
                "first_frame_timeout": 45000,
            }

        if not mqtt_connected:
            try:
                camera_close(printer.get("id"))
            except Exception:
                pass
            raise RuntimeError(
                "MQTT is not connected yet. Wait for the dashboard to go "
                "live, then start the camera.")

        try:
            channel_arn = _kvs_channel_arn(printer.get("key"), creds)
            endpoint = _kvs_wss_endpoint(channel_arn, creds)
            client_id = "viewer-" + uuid.uuid4().hex
            wss_url = _aws_presign_url(
                endpoint,
                {"X-Amz-ChannelARN": channel_arn,
                 "X-Amz-ClientId": client_id},
                creds["region"], KVS_SERVICE, creds,
            )
        except Exception:
            try:
                camera_close(printer.get("id"))
            except Exception:
                pass
            raise

        with _webcam_lock:
            cancelled = generation != _webcam_generation
        if cancelled:
            try:
                camera_close(printer.get("id"))
            except Exception:
                pass
            raise RuntimeError("Camera start was cancelled.")

        ok, message = service.publish_video("startCapture")
        if not ok:
            try:
                camera_close(printer.get("id"))
            except Exception:
                pass
            raise RuntimeError(
                "Could not ask the printer to start streaming: %s" % message)

        with _webcam_lock:
            cancelled = generation != _webcam_generation
            if not cancelled:
                _webcam_session = {
                    "printer_id": opened["printer_id"],
                    "order_msgid": opened["msgid"],
                    "started": _now(),
                    "mode": "kvs",
                    "channel_arn": channel_arn,
                    "client_id": client_id,
                }
                # Publish "connecting" while still holding the start lock so
                # a concurrent webcam_stop() cannot leave a stale state behind.
                with STATE.lock:
                    STATE.camera_state = "connecting"
                    STATE.camera_started = _now()
                    STATE.camera_error = ""
        if cancelled:
            try:
                service.publish_video("stopCapture")
            except Exception:
                pass
            try:
                camera_close(printer.get("id"))
            except Exception:
                pass
            raise RuntimeError("Camera start was cancelled.")

        return True, "Camera opened. Waiting for the first frame…", {
            "mode": "kvs",
            "wss_url": wss_url,
            "ice_servers": [dict(item) for item in KVS_STUN_SERVERS],
            "expires_in": KVS_WSS_EXPIRES,
            "first_frame_timeout": int(CAMERA_FIRST_FRAME_TIMEOUT * 1000),
            "client_id": client_id,
        }
    except Exception as exc:
        with _webcam_lock:
            current = generation is None or generation == _webcam_generation
            if current:
                _webcam_session = None
        if current:
            with STATE.lock:
                STATE.camera_state = "error"
                STATE.camera_error = str(exc)
                STATE.camera_started = 0.0
        return False, str(exc), None
    finally:
        with _webcam_lock:
            _webcam_in_flight = False


def webcam_agora_offer(sdp):
    """Start an Agora session for the browser's SDP offer."""
    with _webcam_lock:
        session = _webcam_session
        generation = _webcam_generation
        if not session or session.get("mode") != "agora":
            return False, "The camera is not waiting for an Agora offer."
        page = session.get("page")
        if page is None:
            return False, "The camera dashboard is no longer available."
        credentials = session.get("credentials")
        previous = session.get("agora")
        if previous is not None:
            try:
                previous.stop()
            except Exception:
                pass
        worker = AgoraSession(page, credentials, sdp, generation)
        session["agora"] = worker

    worker.start()
    return True, "Agora session started."


def webcam_agora_feed(data):
    """Route one gateway frame from the dashboard to the active session."""
    with _webcam_lock:
        session = _webcam_session
        worker = session.get("agora") if session else None
    if worker is not None:
        worker.feed(data)


def webcam_stop():
    """Stop the video push and close the camera session. Idempotent."""
    global _webcam_session, _webcam_generation, _webcam_stops

    with _webcam_lock:
        _webcam_generation += 1
        generation = _webcam_generation
        _webcam_stops += 1
        session = _webcam_session
        _webcam_session = None
    try:
        with STATE.lock:
            printer = dict(STATE.printer or {})
            service = STATE.mqtt_service
            active = STATE.camera_state in ("starting", "connecting", "live")

        if not active and session is None:
            # Nothing to stop, but still make sure no stale camera error is
            # left behind after a failed start.
            with _webcam_lock:
                current = generation == _webcam_generation
            if current:
                with STATE.lock:
                    STATE.camera_state = "idle"
                    STATE.camera_error = ""
                    STATE.camera_started = 0.0
            return True, "The camera is not running."

        mode = (session or {}).get("mode", "kvs")
        worker = (session or {}).get("agora")
        if worker is not None:
            try:
                worker.stop()
            except Exception:
                pass
        if mode == "kvs" and service is not None and service.running:
            try:
                service.publish_video("stopCapture")
            except Exception:
                pass
        if printer.get("id"):
            try:
                camera_close(printer.get("id"), timeout=10)
            except Exception:
                pass

        with _webcam_lock:
            current = generation == _webcam_generation
        if current:
            with STATE.lock:
                STATE.camera_state = "idle"
                STATE.camera_error = ""
                STATE.camera_started = 0.0
        return True, "Camera stopped."
    finally:
        with _webcam_lock:
            _webcam_stops -= 1


def webcam_mark_viewing():
    """The dashboard decoded the first video frame."""
    with STATE.lock:
        if STATE.camera_state in ("starting", "connecting", "live"):
            STATE.camera_state = "live"
            STATE.camera_error = ""
            if not STATE.camera_started:
                STATE.camera_started = _now()


def webcam_active():
    with STATE.lock:
        return STATE.camera_state in ("starting", "connecting", "live")


# ============================================================================
# HTML pages
# ============================================================================

DASHBOARD_HTML = """<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<style>
  :root {
    --bg:#0E1519; --surface:#151F24; --surface-2:#1B272D; --surface-3:#213038;
    --ink:#E9EFF1; --ink-2:#9BAAB2; --ink-3:#6C7C84;
    --line:#243138; --line-2:#2C3A42;
    --accent:#1FC6B6; --accent-2:#17A99B; --on-accent:#04231F;
    --heat:#F4A64A; --good:#35C08D; --warn:#E7A63E; --crit:#E85D60; --idle:#77858D;
    --shadow:0 1px 2px rgba(0,0,0,.4), 0 10px 30px rgba(0,0,0,.28);
    --r:16px; --r-sm:11px;
  }
  @media (prefers-color-scheme: light) {
    :root {
      --bg:#F4F6F7; --surface:#FFFFFF; --surface-2:#EFF3F4; --surface-3:#E7ECEE;
      --ink:#111A1E; --ink-2:#586970; --ink-3:#84949B;
      --line:#E1E7E9; --line-2:#D3DBDE;
      --accent:#0FA99B; --accent-2:#0C8A7F; --on-accent:#FFFFFF;
      --heat:#E0902C; --good:#2FA980; --warn:#E0982F; --crit:#DE4A4E; --idle:#8A97A0;
      --shadow:0 1px 2px rgba(16,30,35,.06), 0 8px 24px rgba(16,30,35,.07);
    }
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--ink); font-family: var(--orca-font, system-ui), system-ui, sans-serif;
         font-size: 13px; -webkit-font-smoothing: antialiased; }
  .mono, code { font-family: ui-monospace, "SF Mono", Menlo, monospace; font-variant-numeric: tabular-nums; }
  .wrap { max-width: 1040px; margin: 0 auto; padding: 18px 18px 40px; display: flex; flex-direction: column; gap: 16px; }
  .grid2 { display: grid; grid-template-columns: minmax(0,1.25fr) minmax(0,1fr); gap: 16px; align-items: start; }
  .col { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
  @media (max-width: 860px) { .grid2 { grid-template-columns: 1fr; } }
  .row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .spacer { flex: 1; }
  .muted { color: var(--ink-2); font-size: 12px; }
  .eyebrow { font-size: 11px; text-transform: uppercase; letter-spacing: .12em; color: var(--ink-3); font-weight: 600; margin: 0 0 10px 2px; }
  .card { background: var(--surface); border: 1px solid var(--line); border-radius: var(--r); box-shadow: var(--shadow); padding: 15px; min-width: 0; }
  .card.flat { box-shadow: none; }
  h1 { font-size: 19px; margin: 0; font-weight: 650; letter-spacing: -.01em; }

  /* top bar */
  .topbar { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
  .logo { width: 38px; height: 38px; border-radius: 11px; display: grid; place-items: center; flex: none;
          background: linear-gradient(150deg, var(--accent), var(--accent-2)); color: var(--on-accent); font-weight: 750; font-size: 16px; }
  .who { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
  .pill { display: inline-flex; align-items: center; gap: 7px; font-size: 11.5px; color: var(--ink-2);
          background: var(--surface); border: 1px solid var(--line); padding: 6px 11px; border-radius: 999px; }

  /* status chips (used by JS as "badge ok|off|err") */
  .badge { display: inline-flex; align-items: center; gap: 6px; font-size: 11px; font-weight: 650; padding: 4px 10px; border-radius: 999px; }
  .badge::before { content: ""; width: 6px; height: 6px; border-radius: 50%; background: currentColor; }
  .badge.ok { color: var(--good); background: color-mix(in srgb, var(--good) 15%, transparent); }
  .badge.off { color: var(--ink-2); background: var(--surface-3); }
  .badge.err { color: var(--crit); background: color-mix(in srgb, var(--crit) 15%, transparent); }
  .badge.heat { color: var(--heat); background: color-mix(in srgb, var(--heat) 15%, transparent); }
  .badge.heat::before { animation: pulse 1.6s ease-in-out infinite; }
  @keyframes pulse { 50% { opacity: .3; } }

  /* buttons */
  button { font-family: inherit; font-size: 12.5px; font-weight: 600; padding: 8px 13px; border-radius: 10px; cursor: pointer;
           border: 1px solid var(--line); background: var(--surface-2); color: var(--ink); }
  button:hover:not(:disabled) { border-color: var(--line-2); }
  button.primary { background: linear-gradient(150deg, var(--accent), var(--accent-2)); color: var(--on-accent); border: none; }
  button.danger { color: var(--crit); border-color: color-mix(in srgb, var(--crit) 35%, transparent); background: transparent; }
  button.danger-solid { background: var(--crit); border: none; color: #fff; }
  button.big { padding: 11px 18px; font-size: 13.5px; }
  button:disabled { opacity: .45; cursor: not-allowed; }
  input[type=text] { flex: 1 1 260px; min-width: 200px; padding: 8px 11px; border-radius: 10px; border: 1px solid var(--line);
                     background: var(--surface-2); color: var(--ink); font-family: ui-monospace, monospace; font-size: 12px; }
  select { padding: 7px 10px; border-radius: 9px; border: 1px solid var(--line); background: var(--surface-2); color: var(--ink); font: inherit; }
  code { font-size: 11.5px; padding: 2px 7px; border-radius: 6px; background: var(--surface-3); color: var(--ink); }
  #bridgeKey { cursor: pointer; word-break: break-all; }

  /* printer hero */
  .hero { display: flex; gap: 18px; align-items: center; }
  .ring { position: relative; width: 112px; height: 112px; flex: none; }
  .ring svg { transform: rotate(-90deg); }
  .ring .pct { position: absolute; inset: 0; display: grid; place-content: center; text-align: center; }
  .ring .pct b { font-size: 25px; font-weight: 650; letter-spacing: -.02em; }
  .ring .pct small { font-size: 10px; color: var(--ink-2); display: block; margin-top: 1px; text-transform: uppercase; letter-spacing: .08em; }
  .hero-meta { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 10px; }
  .jobfile { font-size: 13.5px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .metrics { display: grid; grid-template-columns: repeat(4, minmax(0,1fr)); gap: 8px; }
  .metric { background: var(--surface-2); border: 1px solid var(--line); border-radius: 10px; padding: 8px 10px; min-width: 0; }
  .metric label { display: block; font-size: 9.5px; color: var(--ink-3); text-transform: uppercase; letter-spacing: .08em; }
  .metric .v { font-size: 16px; font-weight: 650; white-space: nowrap; }
  .metric .v .u { font-size: 11px; color: var(--ink-3); font-weight: 500; }
  .metric .t { font-size: 10.5px; color: var(--ink-2); }
  .bar { height: 6px; border-radius: 4px; background: var(--surface-3); overflow: hidden; }
  .bar > div { height: 100%; width: 0%; background: linear-gradient(90deg, var(--accent-2), var(--accent)); transition: width .3s ease; }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-top: 12px; }

  /* ACE strip */
  .ace { display: grid; grid-template-columns: repeat(4, minmax(0,1fr)); gap: 8px; }
  .slot { display: flex; align-items: center; gap: 9px; background: var(--surface-2); border: 1px solid var(--line); border-radius: 11px; padding: 8px 10px; min-width: 0; }
  .slot.empty { opacity: .5; }
  .slot.hot { border-color: var(--accent); background: color-mix(in srgb, var(--accent) 10%, var(--surface-2)); }
  .sw { width: 24px; height: 24px; border-radius: 7px; flex: none; box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--ink) 28%, transparent); background: var(--surface-3); }
  .sw.sm { width: 16px; height: 16px; border-radius: 5px; }
  .slot b { display: block; font-size: 12px; }
  .slot span { display: block; font-size: 10.5px; color: var(--ink-2); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

  /* pending colour mapping */
  #pendingCard { border: 1px solid color-mix(in srgb, var(--heat) 55%, var(--line)); background: color-mix(in srgb, var(--heat) 6%, var(--surface)); }
  .maprow { display: grid; grid-template-columns: auto minmax(0,1fr) auto minmax(0,2.2fr); align-items: center; gap: 10px;
            padding: 10px 0; border-bottom: 1px dashed var(--line-2); }
  .maprow:last-child { border-bottom: none; }
  .mapfil b { display: block; font-size: 12.5px; }
  .mapfil span { font-size: 11px; color: var(--ink-2); }
  .arrow { color: var(--ink-3); font-size: 16px; }
  .slotpick { display: flex; gap: 6px; flex-wrap: wrap; justify-content: flex-end; }
  .slotbtn { display: inline-flex; align-items: center; gap: 6px; padding: 6px 9px; border-radius: 9px; font-size: 11.5px; }
  .slotbtn.sel { border-color: var(--accent); background: color-mix(in srgb, var(--accent) 16%, transparent); color: var(--accent); }
  .slotbtn.bad:not(.sel) { opacity: .55; }
  .warnbox { margin-top: 10px; padding: 9px 11px; border-radius: 10px; font-size: 12px; line-height: 1.45;
             background: color-mix(in srgb, var(--warn) 12%, transparent); color: var(--ink); border: 1px solid color-mix(in srgb, var(--warn) 35%, transparent); }

  /* finish time */
  .finish { display: flex; align-items: baseline; gap: 8px; padding: 8px 12px; border-radius: 10px; font-size: 12.5px; color: var(--ink-2);
            background: color-mix(in srgb, var(--heat) 12%, transparent); border: 1px solid color-mix(in srgb, var(--heat) 30%, transparent); }
  .finish b { color: var(--heat); font-size: 22px; font-weight: 700; letter-spacing: -.01em; font-variant-numeric: tabular-nums; }
  .finish .rem { margin-left: auto; color: var(--ink-2); font-size: 11.5px; }
  .pcard .job { display: flex; flex-direction: column; gap: 6px; }
  .pcard .jf { font-size: 11.5px; color: var(--ink-2); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .pcard .end { display: flex; align-items: baseline; gap: 6px; font-size: 11.5px; color: var(--ink-2); }
  .pcard .end b { color: var(--heat); font-size: 17px; font-weight: 700; font-variant-numeric: tabular-nums; }
  .pcard .end .pc { margin-left: auto; font-weight: 650; color: var(--ink); }
  .pcard .idle { font-size: 11.5px; color: var(--ink-3); }
  /* printer picker */
  .pgrid { display: grid; grid-template-columns: repeat(auto-fill, minmax(240px, 1fr)); gap: 10px; }
  .pcard { box-shadow: var(--shadow); background: var(--surface); cursor: pointer; }
  .pcard { text-align: left; display: flex; flex-direction: column; gap: 10px; padding: 13px; border-radius: 13px;
           background: var(--surface-2); border: 1px solid var(--line); color: var(--ink); font-weight: 500; }
  .pcard:hover:not(:disabled) { border-color: var(--accent); }
  .pcard.current { border-color: var(--accent); box-shadow: 0 0 0 1px var(--accent) inset; }
  .pcard .top { display: flex; align-items: center; gap: 10px; }
  .pcard .ic { width: 34px; height: 34px; border-radius: 10px; display: grid; place-items: center; background: var(--surface-3); font-size: 16px; flex: none; }
  .pcard .nm { font-size: 14px; font-weight: 650; }
  .pcard .md { font-size: 11px; color: var(--ink-2); }
  .pcard .dots { display: flex; gap: 5px; }
  .pcard .dots i { width: 18px; height: 18px; border-radius: 5px; display: inline-block; box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--ink) 28%, transparent); background: var(--surface-3); }

  /* misc */
  .confirm { margin-top: 12px; padding: 12px; border-radius: 11px; font-size: 12.5px; line-height: 1.45;
             border: 1px solid color-mix(in srgb, var(--warn) 45%, transparent); background: color-mix(in srgb, var(--warn) 9%, transparent); }
  .confirm.stop { border-color: color-mix(in srgb, var(--crit) 45%, transparent); background: color-mix(in srgb, var(--crit) 9%, transparent); }
  #notice { padding: 10px 13px; border-radius: 11px; font-size: 12.5px; display: none; line-height: 1.45; }
  #notice.info { display: block; background: color-mix(in srgb, var(--accent) 12%, transparent); color: var(--ink); border: 1px solid color-mix(in srgb, var(--accent) 35%, transparent); }
  #notice.error { display: block; background: color-mix(in srgb, var(--crit) 12%, transparent); color: var(--ink); border: 1px solid color-mix(in srgb, var(--crit) 40%, transparent); }
  .file { display: flex; align-items: center; gap: 10px; padding: 9px 0; border-bottom: 1px solid var(--line); }
  .file:last-child { border-bottom: 0; }
  .file-name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-weight: 500; }
  .file-meta { color: var(--ink-2); font-size: 11.5px; white-space: nowrap; }
  .file button { padding: 5px 10px; font-size: 11.5px; }
  .cam-wrap { position: relative; background: #000; border-radius: 12px; overflow: hidden; aspect-ratio: 4 / 3; display: flex; align-items: center; justify-content: center; margin-top: 10px; }
  #camVideo { width: 100%; height: 100%; object-fit: contain; display: block; }
  .cam-placeholder { position: absolute; inset: 0; display: flex; align-items: center; justify-content: center; text-align: center; padding: 20px; color: #9aa; font-size: 12.5px; line-height: 1.45; }
  #camError, #bridgeError, #watchEditError { margin-top: 8px; padding: 9px 11px; border-radius: 9px; font-size: 12px;
             background: color-mix(in srgb, var(--crit) 12%, transparent); color: var(--crit); display: none; line-height: 1.4; }
  details { margin-top: 4px; }
  summary { cursor: pointer; }
  pre { font-size: 11px; max-height: 220px; overflow: auto; background: var(--surface-2); padding: 10px; border-radius: 10px; text-align: left; }
  .kv { display: grid; grid-template-columns: auto 1fr; gap: 6px 12px; margin-top: 10px; font-size: 12px; align-items: center; }
  .kv .k { color: var(--ink-2); }
  /* library + queue */
  .chips { display: flex; gap: 7px; flex-wrap: wrap; }
  .chip-btn { padding: 6px 12px; border-radius: 999px; font-size: 11.5px; background: var(--surface-2); color: var(--ink-2); }
  .chip-btn.sel { background: color-mix(in srgb, var(--accent) 16%, transparent); color: var(--accent); border-color: color-mix(in srgb, var(--accent) 45%, var(--line)); }
  .libgrid { display: grid; grid-template-columns: repeat(auto-fill, minmax(210px, 1fr)); gap: 12px; }
  .lcard { background: var(--surface-2); border: 1px solid var(--line); border-radius: 13px; overflow: hidden; display: flex; flex-direction: column; min-width: 0; }
  .lthumb { height: 118px; background: var(--surface-3); display: grid; place-items: center; color: var(--ink-3); font-size: 26px; }
  .lthumb img { width: 100%; height: 100%; object-fit: contain; }
  .lbody { padding: 10px 11px 11px; display: flex; flex-direction: column; gap: 6px; min-width: 0; }
  .lname { font-size: 12.5px; font-weight: 650; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .lmeta { font-size: 11px; color: var(--ink-2); display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  .ldots { display: inline-flex; gap: 3px; }
  .ldots i { width: 11px; height: 11px; border-radius: 3px; display: inline-block; box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--ink) 28%, transparent); }
  .lactions { display: flex; gap: 6px; flex-wrap: wrap; }
  .lactions button { padding: 6px 9px; font-size: 11.5px; }
  .ltag { font-size: 10px; font-weight: 650; padding: 2px 7px; border-radius: 6px; background: var(--surface-3); color: var(--ink); }
  .lform { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; padding: 8px; border-radius: 10px; background: var(--surface); border: 1px dashed var(--line-2); }
  .lform input[type=number] { width: 54px; padding: 6px 7px; border-radius: 8px; border: 1px solid var(--line); background: var(--surface-2); color: var(--ink); font: inherit; }
  .lform input[type=text] { min-width: 0; flex: 1 1 110px; font-family: inherit; padding: 6px 8px; }
  .qrow { display: grid; grid-template-columns: 22px 44px minmax(0,1fr) auto auto auto; align-items: center; gap: 10px; padding: 8px 0; border-bottom: 1px solid var(--line); }
  .qrow:last-child { border-bottom: none; }
  .qpos { font-size: 12px; color: var(--ink-3); font-weight: 650; text-align: center; }
  .qthumb { width: 44px; height: 44px; border-radius: 9px; background: var(--surface-3); overflow: hidden; display: grid; place-items: center; color: var(--ink-3); }
  .qthumb img { width: 100%; height: 100%; object-fit: contain; }
  .qname { font-size: 12.5px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .qsub { font-size: 11px; color: var(--ink-2); display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-top: 2px; }
  .qsub b { color: var(--heat); }
  .qcopies { display: inline-flex; align-items: center; gap: 4px; }
  .qcopies button, .qbtns button { padding: 4px 8px; font-size: 11.5px; }
  .qbtns { display: inline-flex; gap: 4px; }
  .pcard .release { margin-top: 2px; }
  .pcard .release button { width: 100%; }
  .pcard .nextq { font-size: 11px; color: var(--ink-2); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  /* costs */
  .costgrid { display: grid; grid-template-columns: repeat(2, minmax(0,1fr)); gap: 10px; }
  .costgrid label { display: flex; flex-direction: column; gap: 4px; font-size: 12px; font-weight: 600; }
  .costgrid input { padding: 8px 10px; border-radius: 9px; border: 1px solid var(--line); background: var(--surface-2); color: var(--ink); font: inherit; font-weight: 500; }
  .money { color: var(--good); font-weight: 650; }
  .money.price { color: var(--accent); }
  .costline { display: flex; gap: 12px; flex-wrap: wrap; align-items: baseline; font-size: 12px; margin-top: 8px; padding: 8px 11px; border-radius: 10px; background: var(--surface-2); border: 1px solid var(--line); }
  .costline b { font-size: 15px; }
  .slicegrid { display: grid; grid-template-columns: 96px minmax(0,1fr) auto; gap: 14px; align-items: center; }
  .slthumb { width: 96px; height: 72px; border-radius: 11px; background: var(--surface-3); overflow: hidden; display: grid; place-items: center; font-size: 24px; color: var(--ink-3); }
  .slthumb img { width: 100%; height: 100%; object-fit: contain; }
  .slmoney { display: flex; gap: 18px; text-align: right; }
  .slmoney label { display: block; font-size: 10px; text-transform: uppercase; letter-spacing: .08em; color: var(--ink-3); }
  .slmoney b { font-size: 24px; font-weight: 700; letter-spacing: -.01em; font-variant-numeric: tabular-nums; }
  @media (max-width: 700px) { .slicegrid { grid-template-columns: 72px minmax(0,1fr); } .slmoney { grid-column: 1 / -1; justify-content: flex-start; text-align: left; } }
  .objtable { width: 100%; border-collapse: collapse; font-size: 12px; }
  .objtable th { text-align: right; font-size: 10px; text-transform: uppercase; letter-spacing: .06em; color: var(--ink-3); font-weight: 600; padding: 6px 8px; border-bottom: 1px solid var(--line); }
  .objtable th:first-child, .objtable td:first-child { text-align: left; }
  .objtable td { text-align: right; padding: 7px 8px; border-bottom: 1px dashed var(--line-2); font-variant-numeric: tabular-nums; }
  .objtable tr:last-child td { border-bottom: none; }
  .objtable td.nm { max-width: 320px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; font-weight: 600; }
  .perpiece { display: flex; gap: 14px; align-items: baseline; flex-wrap: wrap; padding: 9px 12px; border-radius: 11px;
              background: color-mix(in srgb, var(--accent) 9%, var(--surface-2)); border: 1px solid color-mix(in srgb, var(--accent) 30%, var(--line)); }
  .perpiece b { font-size: 18px; }
</style>
</head>
<body>
<div class="wrap">

  <div class="topbar">
    <div class="logo">MV</div>
    <div class="who">
      <h1 id="printerName">Nenhuma impressora</h1>
      <div class="muted" id="printerModel"></div>
    </div>
    <span id="conn" class="badge off">Offline</span>
    <div class="spacer"></div>
    <span class="pill" id="loginState">Verificando login…</span>
  </div>

  <div class="muted" id="autoNote" style="display:none">
    O monitoramento começa sozinho com a impressora selecionada.
  </div>

  <div id="notice"></div>

  <div id="picker">
    <div class="row" style="margin-bottom:8px">
      <div class="eyebrow" style="margin:0">Impressoras</div>
      <span class="muted" id="pickerAge"></span>
      <div class="spacer"></div>
      <button id="btnSelect">Atualizar</button>
      <button id="pickerClose" style="display:none"></button>
    </div>
    <div id="pickerList" class="pgrid"><div class="muted">Carregando impressoras…</div></div>
  </div>

  <div id="pendingCard" class="card" style="display:none">
    <div class="row">
      <span class="badge heat">Aguardando você</span>
      <b style="font-size:14px">Confirme as cores do ACE</b>
      <div class="spacer"></div>
      <span class="muted" id="pendingWhere"></span>
    </div>
    <div class="muted" style="margin-top:6px">
      <span id="pendingName"></span> já está na nuvem. Escolha de qual slot sai cada cor e clique em Imprimir.
    </div>
    <div id="pendingRows" style="margin-top:8px"></div>
    <div id="pendingCost" class="costline" style="display:none"></div>
    <div id="pendingWarn" class="warnbox" style="display:none"></div>
    <div class="actions" style="justify-content:flex-end">
      <button id="pendingCancel">Cancelar envio</button>
      <button id="pendingGo" class="primary big">Imprimir</button>
    </div>
  </div>

  <div id="sliceCard" class="card" style="display:none">
    <div class="slicegrid">
      <div class="slthumb" id="slThumb">🧩</div>
      <div style="min-width:0">
        <div class="row">
          <div class="eyebrow" style="margin:0">Último fatiamento</div>
          <span class="badge heat" id="slBusy" style="display:none">Fatiando…</span>
        </div>
        <div class="jobfile" id="slName" style="margin-top:4px">—</div>
        <div class="lmeta" id="slMeta" style="margin-top:4px"></div>
      </div>
      <div class="slmoney">
        <div><label>Custo bruto</label><b class="money" id="slGross">—</b></div>
        <div><label>Preço sugerido</label><b class="money price" id="slPrice">—</b></div>
      </div>
    </div>
    <div class="muted" id="slBreak" style="margin-top:8px"></div>
    <div id="slObjects" style="display:none; margin-top:10px"></div>
  </div>

  <div class="grid2">
    <div class="col">

      <div class="card">
        <div class="eyebrow">Impressão atual</div>
        <div class="hero">
          <div class="ring">
            <svg width="112" height="112" viewBox="0 0 112 112">
              <circle cx="56" cy="56" r="48" fill="none" stroke="var(--surface-3)" stroke-width="10"></circle>
              <circle id="ringArc" cx="56" cy="56" r="48" fill="none" stroke="var(--accent)" stroke-width="10"
                      stroke-linecap="round" stroke-dasharray="301.6" stroke-dashoffset="301.6"></circle>
            </svg>
            <div class="pct"><b><span id="progress">—</span>%</b><small id="printState">—</small></div>
          </div>
          <div class="hero-meta">
            <div class="jobfile" id="file">—</div>
            <div class="finish" id="finishBox" style="display:none">
              <span>Termina às</span><b id="finishAt">—</b><span class="rem" id="finishIn"></span>
            </div>
            <div class="bar"><div id="bar"></div></div>
            <div class="metrics">
              <div class="metric"><label>Bico</label><div class="v"><span id="nozzle">—</span><span class="u">°C</span></div><div class="t">alvo <span id="nozzleTarget">—</span>°</div></div>
              <div class="metric"><label>Mesa</label><div class="v"><span id="bed">—</span><span class="u">°C</span></div><div class="t">alvo <span id="bedTarget">—</span>°</div></div>
              <div class="metric"><label>Camada</label><div class="v" id="layer">—</div><div class="t">&nbsp;</div></div>
              <div class="metric"><label>Restante</label><div class="v" id="remaining">—</div><div class="t">dados há <span id="lastMsg">—</span></div></div>
            </div>
          </div>
        </div>
        <div class="actions">
          <button id="btnPause">Pausar</button>
          <button id="btnResume">Continuar</button>
          <button id="btnStopPrint" class="danger">Parar</button>
          <span class="muted" id="jobHint">Os controles ativam durante uma impressão.</span>
        </div>
        <div id="controlConfirm" class="confirm" style="display:none">
          <div id="controlConfirmText"></div>
          <div class="row" style="margin-top:10px">
            <div class="spacer"></div>
            <button id="controlConfirmCancel">Cancelar</button>
            <button id="controlConfirmGo" class="danger-solid">Parar impressão</button>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="row" style="margin-bottom:10px">
          <div class="eyebrow" style="margin:0">ACE · slots carregados</div>
          <div class="spacer"></div>
          <span class="muted" id="aceHint"></span>
        </div>
        <div id="aceStrip" class="ace"><div class="muted">Sem dados do ACE.</div></div>
      </div>

      <div class="card">
        <div class="row">
          <div class="eyebrow" style="margin:0">Imprimir de uma pasta</div>
          <div class="spacer"></div>
          <button id="btnWatchEdit">Trocar pasta</button>
          <button id="btnRefreshFiles">Atualizar</button>
        </div>
        <div style="margin-top:6px"><b id="watchDir" class="mono">—</b></div>
        <div class="muted" id="watchHint">G-codes mais recentes da pasta.</div>
        <div id="watchEdit" style="display:none; margin-top:10px">
          <div class="row">
            <input id="watchPath" type="text" spellcheck="false" placeholder="~/Downloads">
            <button id="watchSave" class="primary">Salvar</button>
            <button id="watchCancel">Cancelar</button>
          </div>
          <div class="row" id="watchRoots" style="margin-top:8px"></div>
          <div class="muted" style="margin-top:8px">Use uma pasta dentro de Downloads, Mesa (Desktop) ou Documentos. Vazio = pasta padrão.</div>
          <div id="watchEditError"></div>
        </div>
        <div id="fileList" style="margin-top:8px"><div class="muted">Carregando arquivos…</div></div>

        <div id="uploadBox" style="display:none; margin-top:12px">
          <div class="row">
            <span class="muted" id="uploadPhase">Enviando…</span>
            <div class="spacer"></div>
            <span class="muted" id="uploadPct">0%</span>
          </div>
          <div class="bar" style="margin-top:6px"><div id="uploadBar"></div></div>
        </div>

        <div id="confirmBox" class="confirm" style="display:none">
          <div id="confirmText"></div>
          <div class="row" style="margin-top:10px">
            <div class="spacer"></div>
            <button id="confirmCancel">Cancelar</button>
            <button id="confirmGo" class="primary">Enviar e escolher cores</button>
          </div>
        </div>
      </div>

    </div>
    <div class="col">

      <div class="card">
        <div class="row">
          <div class="eyebrow" style="margin:0">Câmera</div>
          <span id="camBadge" class="badge off">Desligada</span>
          <div class="spacer"></div>
          <button id="btnCamStart" class="primary">Ligar</button>
          <button id="btnCamReconnect">Reconectar</button>
          <button id="btnCamStop">Desligar</button>
        </div>
        <div class="cam-wrap">
          <video id="camVideo" autoplay muted playsinline></video>
          <div id="camPlaceholder" class="cam-placeholder">Câmera desligada.</div>
        </div>
        <div class="row" style="margin-top:8px">
          <span class="muted" id="camStats"></span>
          <div class="spacer"></div>
          <span class="muted" id="camHint"></span>
        </div>
        <div id="camError"></div>
      </div>

      <div class="card" id="costCard">
        <div class="row">
          <div class="eyebrow" style="margin:0">Custos</div>
          <span class="muted" id="costExample"></span>
          <div class="spacer"></div>
          <button id="costToggle">Ajustar</button>
        </div>
        <div class="kv" id="costSummary" style="margin-top:8px"></div>
        <div id="costForm" style="display:none; margin-top:10px">
          <div class="costgrid">
            <label>Filamento <span class="muted">R$/kg</span><input type="number" step="0.01" min="0" id="c_price_per_kg"></label>
            <label>Falha <span class="muted">%</span><input type="number" step="0.5" min="0" id="c_failure_pct"></label>
            <label>Markup <span class="muted">× custo bruto</span><input type="number" step="0.1" min="0" id="c_markup"></label>
            <label>Depreciação <span class="muted">R$/h</span><input type="number" step="0.01" min="0" id="c_deprec_per_hour"></label>
            <label>Potência média <span class="muted">W</span><input type="number" step="1" min="0" id="c_power_w"></label>
            <label>Energia <span class="muted">R$/kWh</span><input type="number" step="0.01" min="0" id="c_kwh_price"></label>
          </div>
          <div class="muted" style="margin-top:8px; line-height:1.5">
            Custo bruto = (filamento + energia + depreciação) × (1 + falha). Preço = custo bruto × markup.
            Deixe potência ou depreciação em 0 para não contar.
          </div>
          <div class="actions" style="justify-content:flex-end">
            <button id="costCancel">Cancelar</button>
            <button id="costSave" class="primary">Salvar</button>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="row">
          <div class="eyebrow" style="margin:0">Imprimir direto do Orca</div>
          <span id="bridgeBadge" class="badge off">Iniciando…</span>
          <div class="spacer"></div>
          <button id="btnBridgeCopy">Copiar chave</button>
        </div>
        <div class="kv">
          <span class="k">Host</span><span><code id="bridgeHost">127.0.0.1:5766</code> <span class="muted">porta <span id="bridgePort">5766</span></span></span>
          <span class="k">Chave</span><code id="bridgeKey" title="Clique para selecionar">—</code>
        </div>
        <div class="muted" style="margin-top:10px; line-height:1.5">
          Impressora física <b>Octo/Klipper</b> com esse host e chave. Em <b>Imprimir → Upload and Print</b>,
          o arquivo sobe para a nuvem e espera aqui você confirmar as cores do ACE.
        </div>
        <div id="bridgeError"></div>
        <div class="muted" id="bridgeLast" style="margin-top:8px"></div>
      </div>

      <div id="signinBlock" class="card">
        <div class="eyebrow">Login</div>
        <div class="muted" style="line-height:1.5">
          Cole o token RS256 do Anycubic Slicer Next na aba <b>Configuração</b> deste plugin
          (Arquivo › Plugins) e clique em <b>Save &amp; sign in</b>.
        </div>
      </div>

      <details>
        <summary class="muted">Dados brutos (MQTT)</summary>
        <pre id="raw">—</pre>
      </details>

    </div>
  </div>

  <div class="card" id="queueCard">
    <div class="row">
      <div class="eyebrow" style="margin:0">Fila de impressão</div>
      <span class="muted" id="queueSummary"></span>
      <div class="spacer"></div>
      <span class="muted">Libere pelo botão no cartão de cada impressora.</span>
    </div>
    <div id="queueList" style="margin-top:10px"><div class="muted">Fila vazia. Use “+ Fila” numa peça do banco.</div></div>
  </div>

  <div class="card" id="libCard">
    <div class="row">
      <div class="eyebrow" style="margin:0">Banco de impressões</div>
      <span class="muted" id="libCount"></span>
      <div class="spacer"></div>
      <input id="libSearch" type="text" spellcheck="false" placeholder="Buscar peça…" style="flex:0 1 240px;min-width:160px;font-family:inherit">
    </div>
    <div class="chips" id="libCats" style="margin-top:10px"></div>
    <div id="libGrid" class="libgrid" style="margin-top:10px">
      <div class="muted">O banco enche sozinho: no Orca, use <b>Upload</b> (ou Upload and Print) na impressora física. Cada arquivo fica guardado na nuvem e pode ser impresso de novo daqui, sem abrir o projeto.</div>
    </div>
  </div>
</div>
<script>
(function () {
  var B = window.orca;
  var lastStatus = null;
  var fileRows = [];
  var filesSig = null;
  var watchAllowed = [];
  var pending = null;
  var pendingControl = null;
  var currentUpload = null;
  var bridgeKey = "";
  var camPC = null;
  var camWS = null;
  var camTimer = null;
  var camState = "idle";
  var camPendingCandidates = [];
  var camAG = null;

  function $(id) { return document.getElementById(id); }
  function set(id, value) {
    var el = $(id);
    if (!el) return;
    el.textContent = (value === null || value === undefined || value === "") ? "—" : value;
  }
  function showNotice(text, isError) {
    var el = $("notice");
    if (!text) { el.style.display = "none"; el.className = ""; el.textContent = ""; return; }
    el.textContent = text;
    el.className = isError ? "error" : "info";
    el.style.display = "block";
  }
  function age(sec) {
    if (sec === null || sec === undefined) return "—";
    if (sec < 90) return Math.round(sec) + "s";
    if (sec < 5400) return Math.round(sec / 60) + " min";
    return Math.round(sec / 3600) + " h";
  }
  function duration(minutes) {
    if (minutes === null || minutes === undefined) return null;
    var sec = Math.max(0, Math.round(minutes * 60));
    if (sec <= 0) return "0 min";
    if (sec < 60) return "<1 min";
    var h = Math.floor(sec / 3600);
    var m = Math.round((sec % 3600) / 60);
    if (m === 60) { h += 1; m = 0; }
    if (h) return h + "h" + (m ? " " + m + "m" : "");
    return Math.max(1, m) + " min";
  }
  function uploadActive() {
    return !!(currentUpload && !currentUpload.done);
  }
  function updateFileButtons() {
    var d = lastStatus || {};
    var hasPrinter = !!(d.printer && d.printer.name);
    var online = !!(d.printer && d.printer.online);
    var busy = !!(d.printing || uploadActive());
    var canUpload = !!d.login && !uploadActive();
    var canPrint = !!(d.login && hasPrinter && online && !d.printing) && !uploadActive();
    fileRows.forEach(function (row) {
      row.upload.disabled = !canUpload;
      row.print.disabled = !canPrint;
      row.print.title = !d.login ? "Faça login antes"
        : !hasPrinter ? "Selecione uma impressora antes"
        : !online ? "A impressora está offline na nuvem"
        : d.printing ? "Já tem uma impressão rodando"
        : uploadActive() ? "Já tem um envio em andamento" : "";
      row.upload.title = !d.login ? "Faça login antes"
        : uploadActive() ? "Já tem um envio em andamento" : "";
    });
    $("confirmGo").disabled = !canPrint || !pending;
    if (busy && pending && d.printing) {
      $("confirmGo").title = "Já tem uma impressão rodando";
    } else {
      $("confirmGo").title = "";
    }
    updateJobControls();
  }
  function updateJobControls() {
    var d = lastStatus || {};
    var job = d.job || {};
    var busy = !!job.busy;
    $("btnPause").disabled = !(job.can_pause && !busy);
    $("btnResume").disabled = !(job.can_resume && !busy);
    $("btnStopPrint").disabled = !(job.can_stop && !busy);
    var hint;
    if (!d.login) {
      hint = "Faça login para usar os controles.";
    } else if (!d.printer || !d.printer.name) {
      hint = "Selecione uma impressora.";
    } else if (!d.printer.online) {
      hint = "A impressora está offline na nuvem.";
    } else if (busy) {
      hint = "Enviando comando…";
    } else if (job.active) {
      hint = job.paused ? "A impressora informa que está pausada."
        : "Impressão #" + (job.id === null || job.id === undefined ? "—" : job.id);
      if (job.error) hint += " · " + job.error;
    } else if (job.error) {
      hint = "Status indisponível: " + job.error;
    } else {
      hint = "Os controles ativam durante uma impressão.";
    }
    $("jobHint").textContent = hint;
    if (pendingControl) {
      var stillAllowed = pendingControl === "pause" ? job.can_pause
        : pendingControl === "resume" ? job.can_resume : job.can_stop;
      if (!job.active || busy || !stillAllowed) hideControlConfirm();
    }
  }
  function showControlConfirm(action) {
    var d = lastStatus || {};
    var job = d.job || {};
    var allowed = action === "pause" ? job.can_pause
      : action === "resume" ? job.can_resume : job.can_stop;
    if (!job.active || job.busy || !allowed) return;
    pendingControl = action;
    var file = job.file || (d.print && d.print.file) || "the current job";
    var printer = (d.printer && d.printer.name) || "the printer";
    var text, label;
    if (action === "stop") {
      text = "Parar “" + file + "” na " + printer + " agora? " +
        "A impressão é cancelada e não dá para continuar depois.";
      label = "Parar impressão";
    } else if (action === "pause") {
      text = "Pausar “" + file + "” na " + printer + "? " +
        "A impressora fica parada até você continuar.";
      label = "Pausar";
    } else {
      text = "Continuar “" + file + "” na " + printer + "?";
      label = "Continuar";
    }
    $("controlConfirmText").textContent = text;
    var go = $("controlConfirmGo");
    go.textContent = label;
    go.className = action === "stop" ? "danger-solid" : "primary";
    var box = $("controlConfirm");
    box.className = action === "stop" ? "confirm stop" : "confirm";
    box.style.display = "block";
  }
  function hideControlConfirm() {
    pendingControl = null;
    $("controlConfirm").style.display = "none";
  }
  function watchRootName(path) {
    var parts = String(path || "").split(/[\\\\/]/).filter(Boolean);
    return parts.length ? parts[parts.length - 1] : String(path || "");
  }
  function showWatchEditor() {
    var d = lastStatus || {};
    var watch = d.watch || {};
    $("watchEdit").style.display = "block";
    $("watchPath").value = watch.dir || "";
    $("watchEditError").style.display = "none";
    $("watchEditError").textContent = "";
    $("watchSave").disabled = false;
    var roots = $("watchRoots");
    roots.innerHTML = "";
    watchAllowed.forEach(function (path) {
      var button = document.createElement("button");
      button.textContent = watchRootName(path);
      button.title = path;
      button.onclick = function () {
        $("watchPath").value = path;
        $("watchPath").focus();
      };
      roots.appendChild(button);
    });
    $("watchPath").focus();
  }
  function hideWatchEditor() {
    $("watchEdit").style.display = "none";
    $("watchEditError").style.display = "none";
    $("watchEditError").textContent = "";
    $("watchSave").disabled = false;
  }
  function saveWatchDir() {
    var path = ($("watchPath").value || "").trim();
    $("watchEditError").style.display = "none";
    $("watchEditError").textContent = "";
    $("watchSave").disabled = true;
    B.postMessage({ type: "set_watch_dir", path: path });
  }
  function renderFiles(watch) {
    watch = watch || {};
    if (watch.allowed && watch.allowed.length) {
      watchAllowed = watch.allowed.slice();
    }
    var dir = watch.dir || "";
    var scanning = !!watch.scanning;
    var stalled = !!watch.stalled;
    $("watchDir").textContent = dir || "—";
    $("watchDir").title = dir || "";
    var hint = $("watchHint");
    if (stalled) {
      hint.textContent = watch.error ||
        "A leitura da pasta travou. O macOS pode estar esperando permissão de acesso.";
      hint.style.color = "#c62828";
    } else if (watch.error) {
      hint.textContent = watch.error;
      hint.style.color = "#c62828";
    } else if (scanning) {
      hint.textContent = "Lendo a pasta…";
      hint.style.color = "";
    } else if (watch.status === "idle") {
      hint.textContent = "Aguardando a primeira leitura da pasta…";
      hint.style.color = "";
    } else if (dir) {
      var updated = (watch.scan_age === null || watch.scan_age === undefined)
        ? "" : " Updated " + age(watch.scan_age) + ".";
      hint.textContent = "G-codes mais recentes da pasta." + updated;
      hint.style.color = "";
    }
    $("btnRefreshFiles").disabled = scanning;

    var items = watch.files || [];
    var sig = items.map(function (f) {
      return f.name + "|" + f.size + "|" + f.mtime;
    }).join("\\n");
    sig += "|s=" + (scanning ? 1 : 0);
    if (sig === filesSig) {
      updateFileButtons();
      return;
    }
    // While a scan is running keep the last good rows visible instead of
    // flashing "no files" every time the watcher starts a pass.
    if (scanning && !items.length && fileRows.length) {
      filesSig = sig;
      updateFileButtons();
      return;
    }
    filesSig = sig;
    var list = $("fileList");
    list.innerHTML = "";
    fileRows = [];
    if (!items.length) {
      list.innerHTML = scanning
        ? '<div class="muted">Scanning the watch folder…</div>'
        : watch.status === "idle"
          ? '<div class="muted">Waiting for the first watch-folder scan…</div>'
          : '<div class="muted">No .gcode files in this folder yet.</div>';
      return;
    }
    items.forEach(function (f) {
      var row = document.createElement("div");
      row.className = "file";

      var name = document.createElement("div");
      name.className = "file-name";
      name.textContent = f.name;
      name.title = f.path || f.name;

      var meta = document.createElement("div");
      meta.className = "file-meta";
      meta.textContent = (f.size_text || "") + " · " + age(f.age);

      var upload = document.createElement("button");
      upload.textContent = "Só enviar";
      upload.onclick = function () {
        B.postMessage({ type: "upload", path: f.path, start: false });
      };

      var print = document.createElement("button");
      print.className = "primary";
      print.textContent = "Enviar e imprimir";
      print.onclick = function () { showConfirm(f); };

      row.appendChild(name);
      row.appendChild(meta);
      row.appendChild(upload);
      row.appendChild(print);
      list.appendChild(row);
      fileRows.push({ item: f, upload: upload, print: print });
    });
    updateFileButtons();
  }
  function renderBridge(b) {
    b = b || {};
    bridgeKey = b.api_key || "";
    var badge = $("bridgeBadge");
    if (b.running) {
      badge.textContent = "Pronta";
      badge.className = "badge ok";
    } else if (b.error) {
      badge.textContent = "Parada";
      badge.className = "badge err";
    } else {
      badge.textContent = "Iniciando…";
      badge.className = "badge off";
    }
    $("bridgePort").textContent = b.port || 5766;
    if ($("bridgeHost")) {
      $("bridgeHost").textContent = (b.host || "127.0.0.1") + ":" + (b.port || 5766);
    }
    $("bridgeKey").textContent = bridgeKey || "starting…";
    var err = $("bridgeError");
    if (b.error) {
      err.textContent = b.error;
      err.style.display = "block";
    } else {
      err.textContent = "";
      err.style.display = "none";
    }
    var last = [];
    if (b.last_job) last.push("Último envio: " + b.last_job);
    if (b.last_error) last.push(b.last_error);
    $("bridgeLast").textContent = last.join(" · ");
  }
  function copyBridgeKey() {
    if (!bridgeKey) {
      showNotice("A ponte local ainda está iniciando.", true);
      return;
    }
    function done(ok) {
      showNotice(ok
        ? "Chave copiada. Cole no campo de chave da impressora física."
        : "Selecione a chave no painel e copie manualmente.", !ok);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(bridgeKey).then(
        function () { done(true); },
        function () { done(false); });
      return;
    }
    var area = document.createElement("textarea");
    area.value = bridgeKey;
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    var ok = false;
    try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
    document.body.removeChild(area);
    done(ok);
  }
  function renderUpload(up) {
    currentUpload = up || null;
    var box = $("uploadBox");
    if (!up || (!up.phase && !up.done)) {
      box.style.display = "none";
      updateFileButtons();
      return;
    }    box.style.display = "block";
    var pct = (up.percent === null || up.percent === undefined) ? 0 : up.percent;
    pct = Math.max(0, Math.min(100, pct));
    $("uploadBar").style.width = (up.done && up.ok !== false ? 100 : pct) + "%";
    $("uploadBar").style.background = up.phase === "error" ? "#e53935" : "";
    $("uploadPct").textContent = Math.round(up.done && up.ok !== false ? 100 : pct) + "%";
    var labels = {
      lock: "Reservando espaço na nuvem",
      upload: "Enviando G-code",
      claim: "Registrando o arquivo",
      unlock: "Finalizando envio",
      start: "Iniciando impressão",
      done: "Envio concluído",
      error: "Falha no envio"
    };
    var text = labels[up.phase] || "Trabalhando";
    if (up.name) text += " — " + up.name;
    $("uploadPhase").textContent = text;
    updateFileButtons();
  }
  function showConfirm(item) {
    var d = lastStatus || {};
    if (!item || !d.login) return;
    pending = item;
    var name = (d.printer && d.printer.name) || "the selected printer";
    $("confirmText").textContent =
      "Enviar “" + item.name + "” para " + name + "? Depois do envio você escolhe as cores do ACE " +
      "e só então a impressão começa.";
    $("confirmBox").style.display = "block";
    updateFileButtons();
  }
  function hideConfirm() {
    pending = null;
    $("confirmBox").style.display = "none";
  }
  function camSetBadge(text, cls) {
    var badge = $("camBadge");
    badge.textContent = text;
    badge.className = "badge " + (cls || "off");
  }
  function camCleanup() {
    if (camTimer) { clearTimeout(camTimer); camTimer = null; }
    var pc = camPC;
    camPC = null;
    if (pc) { try { pc.close(); } catch (e) {} }
    var ws = camWS;
    camWS = null;
    if (ws) { try { ws.close(); } catch (e) {} }
    var ag = camAG;
    camAG = null;
    if (ag) {
      if (ag.ping) { clearInterval(ag.ping); ag.ping = null; }
      if (ag.ws) { try { ag.ws.close(); } catch (e) {} }
    }
    camPendingCandidates = [];
    var video = $("camVideo");
    try { video.pause(); } catch (e) {}
    try { video.srcObject = null; } catch (e) {}
  }
  function camIdle(text) {
    camState = "idle";
    camSetBadge("Desligada", "off");
    $("camPlaceholder").textContent =
      text || "Câmera desligada.";
    $("camPlaceholder").style.display = "flex";
    $("camStats").textContent = "";
    updateCameraControls();
  }
  function camFail(message) {
    var wasError = camState === "error";
    camCleanup();
    camState = "error";
    camSetBadge("Erro", "err");
    $("camPlaceholder").textContent = "Câmera indisponível.";
    $("camPlaceholder").style.display = "flex";
    $("camError").textContent = message || "The camera stream could not be opened.";
    $("camError").style.display = "block";
    updateCameraControls();
    if (!wasError) B.postMessage({ type: "webcam_failed" });
  }
  function camStart() {
    if (camState === "starting" || camState === "connecting") return;
    camCleanup();
    camState = "starting";
    camSetBadge("Abrindo…", "off");
    $("camPlaceholder").textContent = "Abrindo a câmera da impressora…";
    $("camPlaceholder").style.display = "flex";
    $("camError").style.display = "none";
    $("camStats").textContent = "";
    updateCameraControls();
    B.postMessage({ type: "webcam_start" });
  }
  function camStop(silent) {
    var wasActive = camState !== "idle";
    camCleanup();
    camIdle("Câmera desligada.");
    $("camError").style.display = "none";
    if (!silent && wasActive) B.postMessage({ type: "webcam_stop" });
  }
  function camSendIce(candidate) {
    if (!camWS || camWS.readyState !== 1) return;
    try {
      camWS.send(JSON.stringify({
        action: "ICE_CANDIDATE",
        messagePayload: btoa(JSON.stringify(candidate))
      }));
    } catch (e) {}
  }
  async function camConnect(cfg) {
    camCleanup();
    camState = "connecting";
    camSetBadge("Connecting…", "off");
    $("camPlaceholder").textContent = "Conectando à câmera…";
    $("camPlaceholder").style.display = "flex";
    $("camError").style.display = "none";
    $("camStats").textContent = "";
    updateCameraControls();

    var pc = new RTCPeerConnection({
      iceServers: (cfg && cfg.ice_servers) || [],
      bundlePolicy: "max-bundle"
    });
    camPC = pc;
    var video = $("camVideo");
    video.onloadeddata = function () {
      if (camPC !== pc) return;
      if (camTimer) { clearTimeout(camTimer); camTimer = null; }
      camState = "live";
      camSetBadge("Live", "ok");
      $("camPlaceholder").style.display = "none";
      $("camStats").textContent = video.videoWidth + "×" + video.videoHeight;
      updateCameraControls();
      B.postMessage({ type: "webcam_viewing" });
    };
    pc.ontrack = function (ev) {
      if (camPC !== pc) return;
      var stream = null;
      if (ev.streams && ev.streams.length) stream = ev.streams[0];
      else {
        try { stream = new MediaStream([ev.track]); } catch (e) {}
      }
      if (!stream) return;
      video.srcObject = stream;
      var playing = video.play();
      if (playing && playing.catch) playing.catch(function () {});
    };
    pc.onconnectionstatechange = function () {
      if (camPC !== pc) return;
      if (pc.connectionState === "failed") {
        camFail("The camera connection failed. Check that the printer is online, then press Reconnect.");
      }
    };

    // KVS rejects the default multi-codec Chromium offer with an empty answer.
    // Restrict the transceiver to H.264, which is what the printer streams.
    try {
      var caps = RTCRtpReceiver.getCapabilities("video");
      var codecs = (caps && caps.codecs) ? caps.codecs : [];
      var h264 = codecs.filter(function (c) {
        return (c.mimeType || "").toLowerCase() === "video/h264";
      });
      var transceiver = pc.addTransceiver("video", { direction: "recvonly" });
      if (h264.length && transceiver.setCodecPreferences) {
        transceiver.setCodecPreferences(h264);
      }
    } catch (e) {
      try { pc.addTransceiver("video", { direction: "recvonly" }); } catch (e2) {}
    }

    var ws = new WebSocket(cfg.wss_url);
    camWS = ws;
    var offerSent = false;

    ws.onmessage = async function (ev) {
      if (camWS !== ws) return;
      var msg;
      try { msg = JSON.parse(ev.data); } catch (e) { return; }
      var kind = msg.messageType || msg.action;
      if (kind === "SDP_ANSWER") {
        try {
          var body = JSON.parse(atob(msg.messagePayload));
          await pc.setRemoteDescription({
            type: body.type || "answer",
            sdp: body.sdp
          });
        } catch (e) {
          camFail("Could not apply the camera answer: " + e.message);
        }
      } else if (kind === "ICE_CANDIDATE") {
        try {
          var candidate = JSON.parse(atob(msg.messagePayload));
          if (candidate && candidate.candidate) {
            await pc.addIceCandidate(candidate);
          }
        } catch (e) {}
      }
    };
    ws.onclose = function () {
      if (camWS !== ws) return;
      if (camState === "connecting") {
        camFail("The camera signaling connection closed. Press Reconnect.");
      }
    };
    ws.onerror = function () {
      if (camWS !== ws) return;
      if (camState === "connecting") {
        camFail("Could not reach the camera signaling service. Check the printer and this network.");
      }
    };

    try {
      await new Promise(function (resolve, reject) {
        var timer = setTimeout(function () {
          reject(new Error("signaling connection timed out"));
        }, 12000);
        ws.onopen = function () {
          clearTimeout(timer);
          resolve();
        };
      });
    } catch (e) {
      camFail("Could not open the camera signaling connection: " + e.message);
      return;
    }
    if (camWS !== ws) return;

    pc.onicecandidate = function (ev) {
      if (!ev.candidate) return;
      var candidate = ev.candidate.toJSON();
      if (offerSent) camSendIce(candidate);
      else camPendingCandidates.push(candidate);
    };

    var offer;
    try {
      offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
    } catch (e) {
      camFail("Could not create the camera offer: " + e.message);
      return;
    }
    await new Promise(function (resolve) {
      if (pc.iceGatheringState === "complete") return resolve();
      var done = false;
      function finish() {
        if (done) return;
        done = true;
        resolve();
      }
      pc.onicegatheringstatechange = function () {
        if (pc.iceGatheringState === "complete") finish();
      };
      setTimeout(finish, 8000);
    });
    if (camPC !== pc) return;

    try {
      offerSent = true;
      ws.send(JSON.stringify({
        action: "SDP_OFFER",
        messagePayload: btoa(unescape(encodeURIComponent(JSON.stringify({
          type: "offer",
          sdp: pc.localDescription.sdp
        }))))
      }));
    } catch (e) {
      camFail("Could not send the camera offer: " + e.message);
      return;
    }
    camPendingCandidates.forEach(camSendIce);
    camPendingCandidates = [];
    camTimer = setTimeout(function () {
      if (camPC === pc && camState !== "live") {
        camFail("No video arrived. The printer may be busy, the camera may be disconnected, or UDP may be blocked on this network.");
      }
    }, (cfg && cfg.first_frame_timeout) || 20000);
  }
  async function camConnectAgora(cfg) {
    camCleanup();
    camState = "connecting";
    camSetBadge("Connecting…", "off");
    $("camPlaceholder").textContent = "Joining the printer's Agora camera channel…";
    $("camPlaceholder").style.display = "flex";
    $("camError").style.display = "none";
    $("camStats").textContent = "";
    updateCameraControls();

    var pc = new RTCPeerConnection({
      iceServers: [],
      bundlePolicy: "max-bundle"
    });
    camPC = pc;
    var video = $("camVideo");
    video.onloadeddata = function () {
      if (camPC !== pc) return;
      if (camTimer) { clearTimeout(camTimer); camTimer = null; }
      camState = "live";
      camSetBadge("Live", "ok");
      $("camPlaceholder").style.display = "none";
      $("camStats").textContent = video.videoWidth + "×" + video.videoHeight;
      updateCameraControls();
      B.postMessage({ type: "webcam_viewing" });
    };
    pc.ontrack = function (ev) {
      if (camPC !== pc) return;
      var stream = null;
      if (ev.streams && ev.streams.length) stream = ev.streams[0];
      else {
        try { stream = new MediaStream([ev.track]); } catch (e) {}
      }
      if (!stream) return;
      video.srcObject = stream;
      var playing = video.play();
      if (playing && playing.catch) playing.catch(function () {});
    };
    pc.onconnectionstatechange = function () {
      if (camPC !== pc) return;
      if (pc.connectionState === "failed") {
        camFail("The camera connection failed. Check that the printer is online, then press Reconnect.");
      }
    };

    // Only H.264 is published. Keep its RTX codec in the offer too, because
    // the gateway may answer with a retransmission stream.
    try {
      var caps = RTCRtpReceiver.getCapabilities("video");
      var codecs = (caps && caps.codecs) ? caps.codecs : [];
      var h264 = codecs.filter(function (c) {
        var mime = (c.mimeType || "").toLowerCase();
        return mime === "video/h264" || mime === "video/rtx";
      });
      var transceiver = pc.addTransceiver("video", { direction: "recvonly" });
      if (h264.length && transceiver.setCodecPreferences) {
        transceiver.setCodecPreferences(h264);
      }
    } catch (e) {
      try { pc.addTransceiver("video", { direction: "recvonly" }); } catch (e2) {}
    }

    var offer;
    try {
      offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
    } catch (e) {
      camFail("Could not create the camera offer: " + e.message);
      return;
    }
    // The plugin needs the browser's ICE credentials and candidates in the
    // first—and only—join message, so wait for gathering to finish.
    await new Promise(function (resolve) {
      if (pc.iceGatheringState === "complete") return resolve();
      var done = false;
      function finish() {
        if (done) return;
        done = true;
        resolve();
      }
      pc.onicegatheringstatechange = function () {
        if (pc.iceGatheringState === "complete") finish();
      };
      setTimeout(finish, 8000);
    });
    if (camPC !== pc) return;

    B.postMessage({ type: "webcam_agora_offer", sdp: pc.localDescription.sdp });
    camTimer = setTimeout(function () {
      if (camPC === pc && camState !== "live") {
        camFail("No video arrived from the Agora camera. The printer may be busy or the camera may be disconnected.");
      }
    }, (cfg && cfg.first_frame_timeout) || 45000);
  }
  function camAgoraJoin(d) {
    if (!camPC) return;
    if (camAG) {
      var old = camAG;
      camAG = null;
      if (old.ping) { clearInterval(old.ping); old.ping = null; }
      if (old.ws) { try { old.ws.close(); } catch (e) {} }
    }
    var ws;
    try {
      ws = new WebSocket(d.ws_url);
    } catch (e) {
      camFail("Could not open the Agora signaling connection: " + e.message);
      return;
    }
    var ag = { ws: ws, ping: null, session: d.session };
    camAG = ag;
    ws.onopen = function () {
      if (camAG !== ag) return;
      try {
        ws.send(d.join);
      } catch (e) {
        camFail("Could not send the Agora join request: " + e.message);
        return;
      }
      ag.ping = setInterval(function () {
        if (camAG !== ag || ws.readyState !== 1) return;
        try {
          ws.send(JSON.stringify({
            _id: Math.random().toString(16).slice(2, 8),
            _type: "ping"
          }));
        } catch (e) {}
      }, 3000);
    };
    ws.onmessage = function (ev) {
      if (camAG !== ag) return;
      B.postMessage({ type: "webcam_agora_frame", data: ev.data });
    };
    ws.onclose = function () {
      if (camAG !== ag) return;
      camFail("The Agora camera connection closed. Press Reconnect.");
    };
  }
  function camAgoraSend(d) {
    if (!camAG || camAG.ws.readyState !== 1) return;
    try { camAG.ws.send(d.message); } catch (e) {}
  }
  function camAgoraAnswer(d) {
    if (!camPC) return;
    if (camAG && d.session !== undefined && camAG.session !== d.session) return;
    var pc = camPC;
    pc.setRemoteDescription({ type: "answer", sdp: d.sdp }).catch(function (e) {
      if (camPC !== pc) return;
      camFail("Could not apply the camera answer: " + (e && e.message ? e.message : e));
    });
  }
  function renderWebcam(d) {
    if (!d) return;
    if (d.state === "ready") {
      var setup = (d.mode === "agora") ? camConnectAgora : camConnect;
      setup(d).catch(function (e) {
        camFail("Camera setup failed: " + (e && e.message ? e.message : e));
      });
      return;
    }
    if (d.state === "error") {
      camFail(d.error || "The camera could not be started.");
      return;
    }
    if (d.state === "idle") {
      if (camState !== "idle") camIdle();
      return;
    }
    if (d.state === "starting" && camState === "idle") {
      camState = "starting";
      camSetBadge("Abrindo…", "off");
      $("camPlaceholder").textContent = "Abrindo a câmera da impressora…";
      $("camPlaceholder").style.display = "flex";
      updateCameraControls();
    }
  }
  function updateCameraControls() {
    var d = lastStatus || {};
    var hasPrinter = !!(d.printer && d.printer.name);
    var online = !!(d.printer && d.printer.online);
    var monitoring = !!d.monitoring;
    var active = camState === "starting" || camState === "connecting" || camState === "live";
    $("btnCamStart").disabled = !(d.login && hasPrinter && online && monitoring) || active;
    $("btnCamReconnect").disabled = !active && camState !== "error";
    $("btnCamStop").disabled = !active && camState !== "error";
    var hint;
    if (!d.login) hint = "Faça login para usar a câmera.";
    else if (!hasPrinter) hint = "Selecione uma impressora.";
    else if (!online) hint = "A impressora está offline na nuvem.";
    else if (!monitoring) hint = "Connecting to the printer's cloud session…";
    else if (camState === "live") hint = "Ao vivo. A câmera não interfere na impressão.";
    else if (camState === "starting" || camState === "connecting") hint = "Abrindo a câmera…";
    else if (camState === "error") hint = "Câmera indisponível. Confira a impressora e tente de novo.";
    else hint = "Ligue a câmera para ver a impressora.";
    $("camHint").textContent = hint;
  }
  // ---- Maker Vita: ACE slots, colour confirmation, printer cards -------------
  function esc(text) {
    return String(text === null || text === undefined ? "" : text)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }
  function family(t) {
    var s = String(t || "").toUpperCase().replace(/-/g, " ");
    var fams = ["PETG", "PLA", "ABS", "ASA", "TPU", "PVA", "PA", "PC", "HIPS"];
    for (var i = 0; i < fams.length; i++) { if (s.indexOf(fams[i]) === 0) return fams[i]; }
    return s.split(" ")[0];
  }
  var pendId = null, pendMap = [], pendSending = false;

  function renderAce(slots, pend) {
    var box = $("aceStrip");
    slots = Array.isArray(slots) ? slots : [];
    if (!slots.length) {
      box.innerHTML = '<div class="muted">Sem dados do ACE para esta impressora.</div>';
      $("aceHint").textContent = "";
      return;
    }
    var hot = {};
    if (pend && Array.isArray(pend.mapping)) {
      (pendId === pend.id ? pendMap : pend.mapping).forEach(function (s) { hot[s] = true; });
    }
    var sig = JSON.stringify(slots) + JSON.stringify(hot);
    if (box.getAttribute("data-sig") === sig) return;
    box.setAttribute("data-sig", sig);
    box.innerHTML = slots.map(function (s) {
      var cls = "slot" + (s.loaded ? "" : " empty") + (hot[s.index] ? " hot" : "");
      var pct = (s.percent !== null && s.percent !== undefined && s.loaded) ? " · " + s.percent + "%" : "";
      return '<div class="' + cls + '"><i class="sw" style="background:' + (s.hex || "transparent") + '"></i>' +
             '<div style="min-width:0"><b>Slot ' + esc(s.label) + '</b><span>' +
             (s.loaded ? esc(s.type) + pct : "vazio") + '</span></div></div>';
    }).join("");
    var loaded = slots.filter(function (s) { return s.loaded; }).length;
    $("aceHint").textContent = loaded + " de " + slots.length + " carregados";
  }

  function pendWarnings(pend) {
    var bySlot = {};
    (pend.slots || []).forEach(function (s) { bySlot[s.index] = s; });
    var out = [], count = {};
    (pend.filaments || []).forEach(function (f, i) {
      var slot = pendMap[i];
      if (slot === -1 || slot === undefined) return;
      count[slot] = (count[slot] || 0) + 1;
      var s = bySlot[slot];
      if (!s || !s.loaded) { out.push("Cor " + (f.paint_index + 1) + ": o slot " + (slot + 1) + " está vazio."); return; }
      if (family(f.type) !== family(s.type)) {
        out.push("Cor " + (f.paint_index + 1) + " é " + f.type + ", mas o slot " + s.label + " tem " + s.type + ".");
      } else if (f.rgb && s.rgb) {
        var dr = f.rgb[0] - s.rgb[0], dg = f.rgb[1] - s.rgb[1], db = f.rgb[2] - s.rgb[2];
        if (Math.sqrt(2 * dr * dr + 4 * dg * dg + 3 * db * db) / 3 > 60) {
          out.push("Cor " + (f.paint_index + 1) + " (" + f.hex + ") vai sair na cor do slot " + s.label + " (" + s.hex + ").");
        }
      }
    });
    Object.keys(count).forEach(function (k) {
      if (count[k] > 1) out.push("O slot " + (Number(k) + 1) + " foi escolhido para mais de uma cor.");
    });
    return out;
  }

  function renderPending(pend) {
    var card = $("pendingCard");
    if (!pend) { card.style.display = "none"; pendId = null; pendSending = false; return; }
    card.style.display = "block";
    if (pendId !== pend.id) {
      pendId = pend.id;
      pendMap = (pend.mapping || []).slice();
      pendSending = false;
    }
    $("pendingName").textContent = pend.name || "O arquivo";
    $("pendingWhere").textContent = pend.printer_name ? "para " + pend.printer_name : "";
    var slots = pend.slots || [];
    var fils = pend.filaments || [];
    var rows = $("pendingRows");
    if (!fils.length) {
      rows.innerHTML = '<div class="muted" style="padding:8px 0">Não consegui ler as cores deste G-code. ' +
        'Ele vai imprimir sem mapa (a impressora decide o slot).</div>';
    } else {
      rows.innerHTML = fils.map(function (f, i) {
        var btns = slots.map(function (s) {
          var bad = !s.loaded || family(s.type) !== family(f.type);
          var sel = pendMap[i] === s.index;
          return '<button type="button" class="slotbtn' + (sel ? " sel" : "") + (bad ? " bad" : "") +
                 '" data-f="' + i + '" data-s="' + s.index + '" title="' + esc(s.loaded ? s.type : "vazio") + '">' +
                 '<i class="sw sm" style="background:' + (s.hex || "transparent") + '"></i>' + esc(s.label) +
                 '<span class="muted" style="font-size:10.5px">' + esc(s.loaded ? s.type : "vazio") + '</span></button>';
        }).join("");
        btns += '<button type="button" class="slotbtn' + (pendMap[i] === -1 ? " sel" : "") + '" data-f="' + i +
                '" data-s="-1" title="Carretel externo, sem ACE">Externo</button>';
        return '<div class="maprow"><i class="sw" style="background:' + esc(f.hex) + '"></i>' +
               '<div class="mapfil"><b>Cor ' + (f.paint_index + 1) + ' · ' + esc(f.type) + '</b>' +
               '<span>' + esc(f.hex) + (f.grams ? ' · ' + f.grams + ' g' : '') + '</span></div>' +
               '<span class="arrow">→</span><div class="slotpick">' + btns + '</div></div>';
      }).join("");
      Array.prototype.forEach.call(rows.querySelectorAll(".slotbtn"), function (b) {
        b.onclick = function () {
          pendMap[Number(b.getAttribute("data-f"))] = Number(b.getAttribute("data-s"));
          renderPending(pend);
          renderAce(slots, pend);
        };
      });
    }
    var pg = fils.reduce(function (a, f) { return a + (f.grams || 0); }, 0);
    var pc = costOf(pg, pend.seconds || null, 1);
    var pl = $("pendingCost");
    if (pc) {
      pl.style.display = "flex";
      pl.innerHTML = '<span>' + (Math.round(pg * 10) / 10) + ' g</span><span>Custo bruto <b class="money">' + money(pc.gross) +
        '</b></span><span>Preço sugerido <b class="money price">' + money(pc.price) + '</b></span><span class="muted" style="margin-left:auto">' +
        esc(costTitle(pc)) + '</span>';
    } else { pl.style.display = "none"; }
    var warns = fils.length ? pendWarnings(pend) : [];
    if (!pend.same_printer) {
      warns.unshift("A impressora selecionada agora não é a que recebeu o arquivo (" + (pend.printer_name || "?") + ").");
    }
    var wb = $("pendingWarn");
    wb.style.display = warns.length ? "block" : "none";
    wb.innerHTML = warns.map(esc).join("<br>");
    var busy = lastStatus && (lastStatus.printing || (lastStatus.job && lastStatus.job.active));
    $("pendingGo").disabled = pendSending || !pend.same_printer || !!busy;
    $("pendingGo").textContent = pendSending ? "Enviando…" : (busy ? "Impressora ocupada" : "Imprimir");
  }

  function fmtEnd(epoch) {
    if (!epoch) return "—";
    var d = new Date(epoch * 1000), now = new Date();
    var hm = (d.getHours() < 10 ? "0" : "") + d.getHours() + ":" + (d.getMinutes() < 10 ? "0" : "") + d.getMinutes();
    var day0 = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
    var diff = Math.floor((d.getTime() - day0) / 86400000);
    if (diff <= 0) return hm;
    if (diff === 1) return "amanhã " + hm;
    var dias = ["dom", "seg", "ter", "qua", "qui", "sex", "sáb"];
    return dias[d.getDay()] + " " + hm;
  }
  var printersCache = [], printersAt = 0, drawnCurrent = null;
  function renderPrinters(d) {
    var list = $("pickerList");
    if (d.error) {
      if (!printersCache.length) list.innerHTML = '<div class="muted">' + esc(d.error) + "</div>";
      return;
    }
    var items = d.items;
    if (typeof items === "string") { try { items = JSON.parse(items); } catch (e) { items = []; } }
    if (!Array.isArray(items)) items = [];
    printersCache = items;
    printersAt = Date.now();
    drawPrinters();
  }
  function drawPrinters() {
    var list = $("pickerList");
    var items = printersCache;
    if (!items.length) { list.innerHTML = '<div class="muted">Nenhuma impressora FDM nesta conta Anycubic.</div>'; return; }
    var currentId = lastStatus && lastStatus.printer ? lastStatus.printer.id : null;
    list.innerHTML = "";
    items.forEach(function (p) {
      var job = p.job || null;
      var card = document.createElement("div");
      card.setAttribute("role", "button");
      card.tabIndex = 0;
      card.className = "pcard" + (currentId && p.id === currentId ? " current" : "");
      var chip = !p.online ? '<span class="badge off">Offline</span>'
        : (job && job.paused ? '<span class="badge heat">Pausada</span>'
        : (job || p.printing ? '<span class="badge heat">Imprimindo</span>' : '<span class="badge ok">Livre</span>'));
      var dots = (p.slots || []).map(function (s) {
        return '<i title="Slot ' + esc(s.label) + ': ' + esc(s.loaded ? s.type : "vazio") + '" style="background:' +
               (s.loaded ? s.hex : "transparent") + '"></i>';
      }).join("");
      var body;
      if (job) {
        var pct = (job.progress === null || job.progress === undefined) ? 0 : Math.max(0, Math.min(100, job.progress));
        body = '<div class="job"><div class="jf" title="' + esc(job.file) + '">' + esc(job.file || "Impressão") + '</div>' +
          '<div class="bar"><div style="width:' + pct + '%"></div></div>' +
          '<div class="end">termina <b>' + fmtEnd(job.ends_at) + '</b><span class="muted">' +
          (job.remaining !== null && job.remaining !== undefined ? "em " + (duration(job.remaining) || "—") : "") +
          '</span><span class="pc">' + Math.round(pct) + '%</span></div></div>';
      } else {
        body = '<div class="idle">' + (p.online ? "Pronta para imprimir" : "Sem conexão com a nuvem") + '</div>';
      }
      card.innerHTML = '<div class="top"><div class="ic">🖨️</div><div style="min-width:0;flex:1">' +
        '<div class="nm">' + esc(p.name || "Impressora") + '</div><div class="md">' + esc(p.model || "") + '</div></div>' +
        chip + '</div>' + body + (dots ? '<div class="dots">' + dots + '</div>' : "");
      var nq = nextQueuedFor(p.id);
      var free = p.online && !job && !p.printing;
      if (nq) {
        var rel = document.createElement("div");
        rel.className = "release";
        rel.innerHTML = '<div class="nextq">Próxima da fila: ' + esc(nq.name) + '</div>';
        var rb = document.createElement("button");
        rb.type = "button";
        rb.className = free ? "primary" : "";
        rb.disabled = !free;
        rb.textContent = free ? "Mesa limpa · liberar próxima" : "Libera quando terminar";
        rb.onclick = function (ev) {
          ev.stopPropagation();
          rb.disabled = true;
          rb.textContent = "Liberando…";
          B.postMessage({ type: "queue_release", printer_id: p.id });
        };
        rel.appendChild(rb);
        card.appendChild(rel);
      }
      card.onclick = function () {
        if (currentId && p.id === currentId) return;
        camStop(true);
        $("camPlaceholder").textContent = "Câmera desligada. Clique em Ligar para ver a " + (p.name || "impressora") + ".";
        showNotice("Trocando para " + (p.name || "a impressora") + "…", false);
        B.postMessage({ type: "pick_printer", id: p.id });
      };
      list.appendChild(card);
    });
  }
  function refreshPrinters() { B.postMessage({ type: "select_printer" }); }

  function renderRing(progress) {
    var arc = $("ringArc");
    if (!arc) return;
    var pct = (progress === null || progress === undefined) ? 0 : Math.max(0, Math.min(100, Number(progress)));
    arc.setAttribute("stroke-dashoffset", String(301.6 * (1 - pct / 100)));
  }

  $("pendingGo").onclick = function () {
    if (!pendId || pendSending) return;
    pendSending = true;
    $("pendingGo").disabled = true;
    $("pendingGo").textContent = "Enviando…";
    showNotice("Iniciando a impressão com as cores escolhidas…", false);
    B.postMessage({ type: "pending_confirm", id: pendId, mapping: pendMap });
  };
  $("pendingCancel").onclick = function () {
    if (!pendId) return;
    B.postMessage({ type: "pending_cancel" });
  };

  // ---- Maker Vita: library ("banco") and queue ------------------------------
  var lastQueueSig = null;
  var libItems = [], libVersion = -1, libCat = "", libOpen = null, libEdit = null, libDel = null;
  var queueCache = [];

  function fmtSecs(sec) {
    if (sec === null || sec === undefined) return "—";
    return duration(sec / 60) || "—";
  }
  function libById(id) {
    for (var i = 0; i < libItems.length; i++) { if (libItems[i].id === id) return libItems[i]; }
    return null;
  }
  function printerName(id) {
    for (var i = 0; i < printersCache.length; i++) { if (String(printersCache[i].id) === String(id)) return printersCache[i].name; }
    return null;
  }
  function targetOptions(sel) {
    var opts = '<option value="auto"' + (sel === "auto" ? " selected" : "") + '>Qualquer livre</option>';
    printersCache.forEach(function (p) {
      opts += '<option value="' + esc(p.id) + '"' + (String(sel) === String(p.id) ? " selected" : "") + '>' + esc(p.name) + '</option>';
    });
    return opts;
  }
  function dotsHtml(colors) {
    return '<span class="ldots">' + (colors || []).map(function (c) { return '<i style="background:' + esc(c) + '"></i>'; }).join("") + '</span>';
  }

  function perPieceHtml(objs) {
    if (!objs || !objs.length) return "";
    var pieces = objs.reduce(function (a, o) { return a + o.count; }, 0);
    if (pieces < 2) return "";
    if (objs.length === 1) {
      var c = costOf(objs[0].grams, objs[0].seconds, 1);
      return c ? '<span title="Por peça">· ' + pieces + ' pç · ' + money(c.price) + ' cada</span>' : "";
    }
    return '<span>· ' + pieces + ' peças</span>';
  }
  function renderLibrary() {
    var grid = $("libGrid");
    var q = ($("libSearch").value || "").toLowerCase().trim();
    var cats = {};
    libItems.forEach(function (it) { if (it.category) cats[it.category] = (cats[it.category] || 0) + 1; });
    var catNames = Object.keys(cats).sort();
    $("libCats").innerHTML = catNames.length ? ['<button type="button" class="chip-btn' + (libCat ? "" : " sel") + '" data-cat="">Todas</button>']
      .concat(catNames.map(function (c) {
        return '<button type="button" class="chip-btn' + (libCat === c ? " sel" : "") + '" data-cat="' + esc(c) + '">' + esc(c) + ' · ' + cats[c] + '</button>';
      })).join("") : "";
    Array.prototype.forEach.call($("libCats").querySelectorAll(".chip-btn"), function (b) {
      b.onclick = function () { libCat = b.getAttribute("data-cat"); renderLibrary(); };
    });
    $("libCount").textContent = libItems.length ? libItems.length + (libItems.length === 1 ? " peça" : " peças") : "";
    var shown = libItems.filter(function (it) {
      if (libCat && it.category !== libCat) return false;
      return !q || String(it.name || "").toLowerCase().indexOf(q) >= 0 || String(it.category || "").toLowerCase().indexOf(q) >= 0;
    });
    if (!libItems.length) return;
    if (!shown.length) { grid.innerHTML = '<div class="muted">Nada encontrado.</div>'; return; }
    var cur = lastStatus && lastStatus.printer ? lastStatus.printer : {};
    grid.innerHTML = shown.map(function (it) {
      var colors = (it.filaments || []).map(function (f) { return f.hex; });
      var html = '<div class="lcard"><div class="lthumb">' + (it.thumb ? '<img src="' + esc(it.thumb) + '" alt="">' : "🧩") + '</div><div class="lbody">';
      if (libEdit === it.id) {
        html += '<div class="lform"><input type="text" id="edName" value="' + esc(it.name) + '" placeholder="Nome">' +
          '<input type="text" id="edCat" value="' + esc(it.category || "") + '" placeholder="Categoria" list="catList">' +
          '<button type="button" class="primary" data-act="save" data-id="' + it.id + '">Salvar</button>' +
          '<button type="button" data-act="cancel">Cancelar</button></div>';
      } else {
        html += '<div class="lname" title="' + esc(it.name) + '">' + esc(it.name) + '</div>';
      }
      html += '<div class="lmeta"><span>⏱ ' + fmtSecs(it.seconds) + '</span><span>' + (it.grams ? it.grams + " g" : "") + '</span>' +
        dotsHtml(colors) + (it.category ? '<span class="ltag">' + esc(it.category) + '</span>' : "") +
        (it.prints ? '<span>' + it.prints + '× impressa</span>' : "") + '</div>' +
        (costOf(it.grams, it.seconds) ? '<div class="lmeta">' + costHtml(it.grams, it.seconds, 1) + perPieceHtml(it.objects) + '</div>' : "");
      if (libOpen === it.id) {
        html += '<div class="lform"><select id="qTarget">' + targetOptions("auto") + '</select>' +
          '<input type="number" id="qCopies" min="1" max="99" value="1" title="Cópias">' +
          '<button type="button" class="primary" data-act="queue-add" data-id="' + it.id + '">Adicionar</button>' +
          '<button type="button" data-act="cancel">✕</button></div>';
      } else if (libDel === it.id) {
        html += '<div class="lform"><span class="muted">Tirar do banco? (fica na nuvem)</span>' +
          '<button type="button" class="danger" data-act="del-yes" data-id="' + it.id + '">Remover</button>' +
          '<button type="button" data-act="cancel">Não</button></div>';
      } else {
        html += '<div class="lactions"><button type="button" class="primary" data-act="print" data-id="' + it.id + '" title="Imprimir em ' + esc(cur.name || "") + '">Imprimir' + (cur.name ? " na " + esc(cur.name) : "") + '</button>' +
          '<button type="button" data-act="queue" data-id="' + it.id + '">+ Fila</button>' +
          '<button type="button" data-act="edit" data-id="' + it.id + '" title="Renomear / categoria">✎</button>' +
          '<button type="button" data-act="del" data-id="' + it.id + '" title="Remover do banco">🗑</button></div>';
      }
      return html + '</div></div>';
    }).join("") + '<datalist id="catList">' + catNames.map(function (c) { return '<option value="' + esc(c) + '">'; }).join("") + '</datalist>';
    Array.prototype.forEach.call(grid.querySelectorAll("button[data-act]"), function (b) {
      b.onclick = function () {
        var act = b.getAttribute("data-act"), id = b.getAttribute("data-id");
        if (act === "print") {
          B.postMessage({ type: "lib_print", id: id, printer_id: cur.id || null });
          showNotice("Preparando a impressão…", false);
        } else if (act === "queue") { libOpen = id; libEdit = libDel = null; renderLibrary(); }
        else if (act === "queue-add") {
          B.postMessage({ type: "lib_queue", id: id, target: $("qTarget").value, copies: Number($("qCopies").value) || 1 });
          libOpen = null; renderLibrary();
        } else if (act === "edit") { libEdit = id; libOpen = libDel = null; renderLibrary(); }
        else if (act === "save") {
          B.postMessage({ type: "lib_update", id: id, name: $("edName").value, category: $("edCat").value });
          libEdit = null;
        } else if (act === "del") { libDel = id; libOpen = libEdit = null; renderLibrary(); }
        else if (act === "del-yes") { B.postMessage({ type: "lib_delete", id: id }); libDel = null; }
        else { libOpen = libEdit = libDel = null; renderLibrary(); }
      };
    });
  }

  function queueEta() {
    // Simulate the queue on the known printers: each job starts when its
    // printer frees up (or the earliest free one for "auto").
    var avail = {}, now = Date.now() / 1000, out = [];
    printersCache.forEach(function (p) {
      if (!p.online) return;
      avail[p.id] = (p.job && p.job.ends_at) ? Math.max(now, p.job.ends_at) : now;
    });
    queueCache.forEach(function (job) {
      var target = job.target, pid = null;
      if (target === "auto") {
        Object.keys(avail).forEach(function (k) { if (pid === null || avail[k] < avail[pid]) pid = k; });
      } else if (avail[target] !== undefined) { pid = target; }
      if (pid === null || !job.seconds) { out.push(null); return; }
      var end = avail[pid] + job.seconds * (job.copies || 1);
      avail[pid] = end;
      out.push({ end: end, printer: pid });
    });
    return out;
  }

  function renderQueue() {
    var list = $("queueList");
    var etas = queueEta();
    var total = queueCache.reduce(function (a, j) { return a + (j.seconds || 0) * (j.copies || 1); }, 0);
    $("queueSummary").textContent = queueCache.length
      ? queueCache.length + (queueCache.length === 1 ? " item" : " itens") + (total ? " · " + fmtSecs(total) + " de impressão" : "") + queueMoney()
      : "";
    if (!queueCache.length) { list.innerHTML = '<div class="muted">Fila vazia. Use “+ Fila” numa peça do banco.</div>'; return; }
    list.innerHTML = queueCache.map(function (job, i) {
      var it = libById(job.item_id) || {};
      var eta = etas[i];
      return '<div class="qrow"><span class="qpos">' + (i + 1) + '</span>' +
        '<div class="qthumb">' + (it.thumb ? '<img src="' + esc(it.thumb) + '" alt="">' : "🧩") + '</div>' +
        '<div style="min-width:0"><div class="qname" title="' + esc(job.name) + '">' + esc(job.name) + '</div>' +
        '<div class="qsub"><span>⏱ ' + fmtSecs(job.seconds) + '</span>' + dotsHtml(job.colors) +
        (eta ? '<span>termina ≈ <b>' + fmtEnd(eta.end) + '</b>' + (job.target === "auto" && printerName(eta.printer) ? " na " + esc(printerName(eta.printer)) : "") + '</span>' : "") +
        costHtml(job.grams, job.seconds, job.copies) +
        '</div></div>' +
        '<select data-q="target" data-id="' + job.id + '">' + targetOptions(job.target) + '</select>' +
        '<span class="qcopies"><button type="button" data-q="minus" data-id="' + job.id + '">−</button><b>' + job.copies + '×</b>' +
        '<button type="button" data-q="plus" data-id="' + job.id + '">+</button></span>' +
        '<span class="qbtns"><button type="button" data-q="up" data-id="' + job.id + '" title="Subir">↑</button>' +
        '<button type="button" data-q="down" data-id="' + job.id + '" title="Descer">↓</button>' +
        '<button type="button" class="danger" data-q="rm" data-id="' + job.id + '" title="Tirar da fila">✕</button></span></div>';
    }).join("");
    Array.prototype.forEach.call(list.querySelectorAll("[data-q]"), function (el) {
      var id = el.getAttribute("data-id"), q = el.getAttribute("data-q");
      var job = null;
      queueCache.forEach(function (j) { if (j.id === id) job = j; });
      if (q === "target") {
        el.onchange = function () { B.postMessage({ type: "queue_set", id: id, target: el.value }); };
        return;
      }
      el.onclick = function () {
        if (q === "minus" && job && job.copies > 1) B.postMessage({ type: "queue_set", id: id, copies: job.copies - 1 });
        else if (q === "plus" && job) B.postMessage({ type: "queue_set", id: id, copies: job.copies + 1 });
        else if (q === "up") B.postMessage({ type: "queue_move", id: id, delta: -1 });
        else if (q === "down") B.postMessage({ type: "queue_move", id: id, delta: 1 });
        else if (q === "rm") B.postMessage({ type: "queue_remove", id: id });
      };
    });
  }

  function queueMoney() {
    var g = 0, p = 0, any = false;
    queueCache.forEach(function (j) {
      var c = costOf(j.grams, j.seconds, j.copies);
      if (c) { any = true; g += c.gross; p += c.price; }
    });
    return any ? " · custo " + money(g) + " · venda " + money(p) : "";
  }
  function nextQueuedFor(pid) {
    for (var i = 0; i < queueCache.length; i++) {
      var t = queueCache[i].target;
      if (t === "auto" || String(t) === String(pid)) return queueCache[i];
    }
    return null;
  }

  $("libSearch").oninput = function () { renderLibrary(); };

  // ---- Maker Vita: calculadora de custos ----------------------------------
  var costCfg = null, costSig = null;
  function money(v) {
    if (v === null || v === undefined || isNaN(v)) return "—";
    var cur = (costCfg && costCfg.currency) || "R$";
    return cur + " " + Number(v).toFixed(2).replace(".", ",");
  }
  function costOf(grams, seconds, copies) {
    if (!costCfg || !grams) return null;
    var n = copies || 1, h = (seconds || 0) / 3600;
    var material = grams / 1000 * costCfg.price_per_kg;
    var energy = h * costCfg.power_w / 1000 * costCfg.kwh_price;
    var deprec = h * costCfg.deprec_per_hour;
    var base = material + energy + deprec;
    var failure = base * costCfg.failure_pct / 100;
    var gross = base + failure;
    return { material: material * n, energy: energy * n, deprec: deprec * n, failure: failure * n,
             gross: gross * n, price: gross * costCfg.markup * n };
  }
  function costTitle(c) {
    return "Filamento " + money(c.material) + " · energia " + money(c.energy) + " · depreciação " + money(c.deprec) +
      " · falha " + money(c.failure) + " = custo " + money(c.gross) + " × " + costCfg.markup + " = " + money(c.price);
  }
  function costHtml(grams, seconds, copies) {
    var c = costOf(grams, seconds, copies);
    if (!c) return "";
    return '<span title="' + esc(costTitle(c)) + '"><span class="money">' + money(c.gross) + '</span> → <span class="money price">' + money(c.price) + '</span></span>';
  }
  var COST_KEYS = ["price_per_kg", "failure_pct", "markup", "deprec_per_hour", "power_w", "kwh_price"];
  function renderCosts() {
    if (!costCfg) return;
    $("costSummary").innerHTML =
      '<span class="k">Filamento</span><span>' + money(costCfg.price_per_kg) + '/kg · falha ' + costCfg.failure_pct + '% · markup ' + costCfg.markup + '×</span>' +
      '<span class="k">Energia</span><span>' + (costCfg.power_w && costCfg.kwh_price ? costCfg.power_w + " W × " + money(costCfg.kwh_price) + "/kWh" : "não conta") + '</span>' +
      '<span class="k">Depreciação</span><span>' + (costCfg.deprec_per_hour ? money(costCfg.deprec_per_hour) + "/h" : "não conta") + '</span>';
    var ex = costOf(100, 3 * 3600, 1);
    $("costExample").textContent = ex ? "100 g / 3 h = custo " + money(ex.gross) + " · preço " + money(ex.price) : "";
  }
  function fillCostForm() {
    COST_KEYS.forEach(function (k) { $("c_" + k).value = costCfg ? costCfg[k] : ""; });
  }
  $("costToggle").onclick = function () {
    var f = $("costForm");
    if (f.style.display === "none") { fillCostForm(); f.style.display = "block"; } else { f.style.display = "none"; }
  };
  $("costCancel").onclick = function () { $("costForm").style.display = "none"; };
  $("costSave").onclick = function () {
    var values = {};
    COST_KEYS.forEach(function (k) { values[k] = $("c_" + k).value; });
    B.postMessage({ type: "cost_set", values: values });
    $("costForm").style.display = "none";
  };

  var slThumbSig = null;
  function renderSlice(sl) {
    var card = $("sliceCard");
    if (!sl || (!sl.path && !sl.slicing)) { card.style.display = "none"; return; }
    card.style.display = "block";
    $("slBusy").style.display = sl.slicing ? "inline-flex" : "none";
    if (!sl.path) { $("slName").textContent = "Fatiando…"; return; }
    $("slName").textContent = (sl.name || "Projeto") + (sl.plate ? " · placa " + sl.plate : "");
    if (sl.thumb !== slThumbSig) {
      slThumbSig = sl.thumb;
      $("slThumb").innerHTML = sl.thumb ? '<img src="' + esc(sl.thumb) + '" alt="">' : "🧩";
    }
    var colors = (sl.filaments || []).map(function (f) { return f.hex; });
    $("slMeta").innerHTML = '<span>⏱ ' + fmtSecs(sl.seconds) + '</span><span>' + (sl.grams ? sl.grams + " g" : "—") + '</span>' +
      dotsHtml(colors) + (sl.filaments && sl.filaments.length > 1 ? '<span>' + sl.filaments.length + ' cores</span>' : "") +
      '<span class="muted">' + (sl.ts ? "às " + fmtEnd(sl.ts) : "") + '</span>';
    var c = costOf(sl.grams, sl.seconds, 1);
    $("slGross").textContent = c ? money(c.gross) : "—";
    $("slPrice").textContent = c ? money(c.price) : "—";
    $("slBreak").textContent = c ? "Mesa inteira: " + costTitle(c) : (costCfg ? "Sem gramas no G-code." : "");
    renderObjects($("slObjects"), sl.objects || []);
  }
  function objectsHtml(objs) {
    if (!objs || !objs.length || !costCfg) return "";
    var pieces = objs.reduce(function (a, o) { return a + o.count; }, 0);
    var html = "";
    if (objs.length === 1 && objs[0].count > 1) {
      var o = objs[0], c = costOf(o.grams, o.seconds, 1);
      html += '<div class="perpiece"><span><b>' + o.count + '</b> peças iguais</span><span>' + o.grams + ' g cada</span>' +
        '<span>Custo por peça <b class="money">' + money(c.gross) + '</b></span><span>Preço por peça <b class="money price">' +
        money(c.price) + '</b></span></div>';
      return html;
    }
    html += '<table class="objtable"><tr><th>Peça (' + pieces + ' na mesa)</th><th>Qtd</th><th>g cada</th><th>Custo cada</th><th>Preço cada</th><th>Preço total</th></tr>';
    objs.forEach(function (o) {
      var c = costOf(o.grams, o.seconds, 1);
      html += '<tr><td class="nm" title="' + esc(o.name) + '">' + esc(o.name) + '</td><td>' + o.count + '×</td><td>' + o.grams +
        '</td><td class="money">' + money(c.gross) + '</td><td class="money price">' + money(c.price) + '</td><td>' + money(c.price * o.count) + '</td></tr>';
    });
    return html + '</table>';
  }
  function renderObjects(box, objs) {
    var html = objectsHtml(objs);
    box.style.display = html ? "block" : "none";
    if (box.getAttribute("data-sig") !== html) { box.setAttribute("data-sig", html); box.innerHTML = html; }
  }

  function render(d) {
    if (typeof d === "string") {
      try { d = JSON.parse(d); } catch (e) { return; }
    }
    if (d && d.type === "library") {
      libItems = Array.isArray(d.items) ? d.items : [];
      libVersion = d.version;
      renderLibrary();
      renderQueue();
      return;
    }
    if (d && d.type === "printers_refresh") { refreshPrinters(); return; }
    if (d && d.type === "printers") {
      if (d.closed) { refreshPrinters(); return; }
      renderPrinters(d);
      return;
    }
    if (d && d.type === "files") {
      renderFiles({
        dir: d.dir, files: d.items, error: d.error, allowed: d.allowed,
        scanning: d.scanning, stalled: d.stalled, scan_age: d.scan_age
      });
      return;
    }
    if (d && d.type === "watch_config") {
      $("watchSave").disabled = false;
      if (d.ok) {
        hideWatchEditor();
      } else {
        $("watchEditError").textContent = d.message || "Could not change the watch folder.";
        $("watchEditError").style.display = "block";
      }
      return;
    }
    if (d && d.type === "upload") {
      renderUpload(d);
      if (d.done) {
        if (d.ok !== false) hideConfirm();
        if (d.message) showNotice(d.message, d.ok === false);
      }
      return;
    }
    if (d && d.type === "webcam") {
      renderWebcam(d);
      return;
    }
    if (d && d.type === "webcam_agora_join") {
      camAgoraJoin(d);
      return;
    }
    if (d && d.type === "webcam_agora_answer") {
      camAgoraAnswer(d);
      return;
    }
    if (d && d.type === "webcam_agora_send") {
      camAgoraSend(d);
      return;
    }
    if (!d || d.type !== "status") {
      if (d && d.type === "notice") showNotice(d.text, !!d.error);
      return;
    }
    lastStatus = d;
    renderFiles(d.watch || {});
    renderBridge(d.bridge || {});
    renderUpload(d.upload || null);
    updateJobControls();
    updateCameraControls();

    var printer = d.printer || {};
    $("printerName").textContent = printer.name || "Nenhuma impressora";
    var modelText = printer.model || "";
    if (printer.name && !printer.online) modelText += (modelText ? " · " : "") + "offline na nuvem";
    set("printerModel", modelText);

    var badge = $("conn");
    var mqtt = d.mqtt || {};
    var hasData = mqtt.last_message !== null && mqtt.last_message !== undefined;
    if (mqtt.error) { badge.textContent = "Erro"; badge.className = "badge err"; }
    else if (mqtt.connected && hasData && !mqtt.stale) { badge.textContent = "Ao vivo"; badge.className = "badge ok"; }
    else if (mqtt.connected && hasData) { badge.textContent = "Desatualizado"; badge.className = "badge off"; }
    else if (mqtt.connected) { badge.textContent = "Aguardando dados"; badge.className = "badge off"; }
    else if (d.monitoring) { badge.textContent = "Conectando…"; badge.className = "badge off"; }
    else { badge.textContent = "Sem monitorar"; badge.className = "badge off"; }

    if (d.login) $("loginState").textContent = d.email || "Conta Anycubic";
    else $("loginState").textContent = "Sem login";
    $("signinBlock").style.display = d.login ? "none" : "block";

    var temps = d.temps || {};
    set("nozzle", temps.nozzle);
    set("nozzleTarget", temps.nozzle_target);
    set("bed", temps.bed);
    set("bedTarget", temps.bed_target);

    var p = d.print || {};
    var stMap = { printing: "imprimindo", paused: "pausada", pausing: "pausando", idle: "livre", free: "livre",
      finished: "concluída", complete: "concluída", stopped: "parada", heating: "aquecendo", preparing: "preparando",
      downloading: "baixando", leveling: "nivelando", busy: "ocupada", resuming: "retomando", error: "erro" };
    set("printState", p.state ? (stMap[String(p.state).toLowerCase()] || p.state) : null);
    var layerText = p.layer;
    if (p.layer !== null && p.layer !== undefined && p.total_layers) {
      layerText = (p.layer_estimated ? "~" : "") + p.layer + " / " + p.total_layers;
    } else if (p.layer === 0 && p.progress > 0) {
      // A zero layer mid-print is the firmware's "unknown", not layer zero.
      layerText = null;
    }
    set("layer", layerText);
    $("layer").title = p.layer_estimated
      ? "Estimated from the print progress and the G-code layer count."
      : "";
    set("progress", p.progress);
    set("file", p.file);
    set("remaining", duration(p.remaining));
    $("remaining").title = p.remaining_estimated
      ? "Estimated from the printer's elapsed print time and progress."
      : "";
    if (d.costs) {
      var cs = JSON.stringify(d.costs);
      if (cs !== costSig) {
        costSig = cs; costCfg = d.costs; renderCosts();
        lastQueueSig = null; renderLibrary();
      }
    }
    renderSlice(d.last_slice);
    queueCache = Array.isArray(d.queue) ? d.queue : [];
    if (d.library_version !== undefined && d.library_version !== libVersion) {
      libVersion = d.library_version;
      B.postMessage({ type: "library_get" });
    }
    var qsig = JSON.stringify(queueCache);
    if (qsig !== lastQueueSig) { lastQueueSig = qsig; renderQueue(); if (printersCache.length) drawPrinters(); }
    renderRing(p.progress);
    var fin = $("finishBox");
    var active = (d.printing || (d.job && d.job.active)) && p.remaining !== null && p.remaining !== undefined;
    if (active) {
      fin.style.display = "flex";
      $("finishAt").textContent = fmtEnd(Date.now() / 1000 + p.remaining * 60);
      $("finishIn").textContent = "em " + (duration(p.remaining) || "—");
    } else {
      fin.style.display = "none";
    }
    var curId = printer.id || null;
    if (curId !== drawnCurrent) {
      if (drawnCurrent !== null && camState !== "idle") {
        camStop(true);
        $("camPlaceholder").textContent = "Câmera desligada. Clique em Ligar para ver a " + (printer.name || "impressora") + ".";
      }
      drawnCurrent = curId; if (printersCache.length) drawPrinters(); renderLibrary(); }
    renderAce(d.ace, d.pending);
    if (d.notice_error && pendSending) pendSending = false;
    renderPending(d.pending);
    $("bar").style.width = (p.progress === null || p.progress === undefined) ? "0%" :
      Math.max(0, Math.min(100, p.progress)) + "%";

    if (hasData) set("lastMsg", age(mqtt.last_message) + (mqtt.stale ? " (stale)" : ""));
    else set("lastMsg", "—");

    if (d.mqtt && d.mqtt.error) showNotice(d.mqtt.error, true);
    else if (d.notice) showNotice(d.notice, !!d.notice_error);
    else showNotice("", false);

    $("raw").textContent = d.raw && Object.keys(d.raw).length
      ? Object.keys(d.raw).map(function (k) { return "// " + k + "\\n" + d.raw[k]; }).join("\\n\\n")
      : "Ainda sem dados MQTT.";

    var autoNote = $("autoNote");
    var live = d.live || {};
    if (live.note) {
      autoNote.textContent = live.note;
      autoNote.style.display = "block";
    } else {
      autoNote.textContent = "O monitoramento começa sozinho com a impressora selecionada.";
      autoNote.style.display = (printer.name && !d.monitoring) ? "block" : "none";
    }
    if (live.follower) {
      $("bridgeBadge").textContent = "Pela outra janela";
      $("bridgeBadge").className = "badge ok";
      $("bridgeError").style.display = "none";
    }
  }
  B.onMessage(render);
  $("btnSelect").onclick = refreshPrinters;
  $("pickerClose").onclick = function () {};

  $("btnBridgeCopy").onclick = copyBridgeKey;
  $("bridgeKey").onclick = function () {
    var range = document.createRange();
    range.selectNodeContents(this);
    var selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
  };

  $("btnRefreshFiles").onclick = function () {
    $("watchHint").textContent = "Lendo a pasta…";
    $("watchHint").style.color = "";
    $("btnRefreshFiles").disabled = true;
    B.postMessage({ type: "refresh_files" });
  };
  $("btnWatchEdit").onclick = showWatchEditor;
  $("watchCancel").onclick = hideWatchEditor;
  $("watchSave").onclick = saveWatchDir;
  $("watchPath").onkeydown = function (ev) {
    if (ev.key === "Enter") saveWatchDir();
    else if (ev.key === "Escape") hideWatchEditor();
  };
  $("confirmCancel").onclick = hideConfirm;
  $("confirmGo").onclick = function () {
    if (!pending) return;
    var path = pending.path;
    var name = pending.name;
    hideConfirm();
    showNotice("Enviando " + name + " para a nuvem…", false);
    B.postMessage({ type: "upload", path: path, start: true });
  };

  $("btnPause").onclick = function () { showControlConfirm("pause"); };
  $("btnResume").onclick = function () { showControlConfirm("resume"); };
  $("btnStopPrint").onclick = function () { showControlConfirm("stop"); };
  $("controlConfirmCancel").onclick = hideControlConfirm;
  $("controlConfirmGo").onclick = function () {
    if (!pendingControl) return;
    var action = pendingControl;
    hideControlConfirm();
    var label = action === "stop" ? "Parando" : action === "pause" ? "Pausando" : "Retomando";
    showNotice(label + " the print…", false);
    B.postMessage({ type: action + "_print", confirm: true });
  };

  $("btnCamStart").onclick = camStart;
  $("btnCamReconnect").onclick = camStart;
  $("btnCamStop").onclick = function () { camStop(false); };

  window.addEventListener("beforeunload", function () {
    if (camState !== "idle") {
      camCleanup();
      B.postMessage({ type: "webcam_stop" });
    }
  });

  function poll() { B.postMessage({ type: "poll" }); }
  poll();
  setInterval(poll, 2000);
  refreshPrinters();
  setInterval(refreshPrinters, 30000);
  setInterval(function () {
    if (printersAt) $("pickerAge").textContent = "atualizado há " + Math.round((Date.now() - printersAt) / 1000) + "s";
  }, 5000);
})();
</script>
</body>
</html>
"""

CONFIG_UI_HTML = """<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<style>
  body { font-family: var(--orca-font, system-ui); margin: 0; padding: 14px; color: var(--orca-fg, #222); background: var(--orca-bg, #fff); }
  h3 { margin: 0 0 4px; font-size: 16px; }
  .muted { color: var(--orca-muted, #777); font-size: 12px; }
  label { display: block; margin-top: 14px; font-size: 12px; font-weight: 600; }
  textarea { width: 100%; box-sizing: border-box; margin-top: 6px; padding: 8px; border-radius: 6px;
             border: 1px solid var(--orca-border, #ccc); background: var(--orca-bg, #fff); color: var(--orca-fg, #222);
             font-family: ui-monospace, monospace; font-size: 11px; }
  input[type=text] { width: 100%; box-sizing: border-box; margin-top: 6px; padding: 8px; border-radius: 6px;
             border: 1px solid var(--orca-border, #ccc); background: var(--orca-bg, #fff); color: var(--orca-fg, #222);
             font-family: ui-monospace, monospace; font-size: 12px; }
  button { margin-top: 10px; padding: 7px 14px; border-radius: 7px; border: 1px solid var(--orca-border, #ccc);
           background: var(--orca-accent, #009688); color: var(--orca-accent-fg, #fff); cursor: pointer; font-size: 13px; }
  #status { margin-top: 12px; padding: 8px 10px; border-radius: 7px; font-size: 12px;
            background: var(--orca-border, #f2f2f2); }
  details { margin-top: 14px; font-size: 12px; }
  code { font-family: ui-monospace, monospace; }
</style>
</head>
<body>
  <h3>Anycubic Cloud</h3>
  <div class="muted">Sign in once. The workbench token is cached in the plugin folder.</div>

  <div id="status">Loading…</div>

  <label for="token">RS256 access token</label>
  <textarea id="token" rows="6" spellcheck="false"
    placeholder="Paste the RS256 JWT (starts with eyJhbGciOiJSUzI1NiIs...)"></textarea>
  <button id="save">Save &amp; sign in</button>

  <label for="watch">G-code watch folder</label>
  <input id="watch" type="text" spellcheck="false" placeholder="~/Downloads">
  <button id="saveFolder">Save folder</button>
  <div class="muted" style="margin-top:6px">
    The plugin can only read files inside <b>Downloads</b>, <b>Desktop</b> or
    <b>Documents</b>. Leave this empty to use <code>~/Downloads</code>.
  </div>

  <details>
    <summary class="muted">Where do I get this token?</summary>
    <div class="muted" style="margin-top:8px; line-height:1.5">
      It is issued by Anycubic when you log in to <b>Anycubic Slicer Next</b>.
      Open the app and sign in, then find the token in
      <code>~/Library/Application Support/AnycubicSlicerNext/log/</code>
      (search for <code>eyJhbGciOiJSUzI1NiIs</code>), or capture it
      from the app's login request with a proxy. The token is valid for about a year.
    </div>
  </details>

<script>
(function () {
  var B = window.orca;
  var statusEl = document.getElementById("status");
  var tokenEl = document.getElementById("token");
  var watchEl = document.getElementById("watch");

  function config() {
    try {
      var value = B.getConfig();
      if (typeof value === "string") return JSON.parse(value || "{}");
      return value || {};
    } catch (e) { return {}; }
  }

  function refresh() {
    var cfg = config();
    watchEl.value = cfg.watch_dir || "";
    watchEl.placeholder = "~/Downloads";
    if (cfg.logged_in && cfg.email) {
      statusEl.textContent = "Signed in as " + cfg.email;
      statusEl.style.color = "#00796b";
      tokenEl.placeholder = "Already signed in — paste a new token to replace it";
    } else if (cfg.email) {
      statusEl.textContent = "Last account: " + cfg.email + " — not currently signed in";
    } else {
      statusEl.textContent = "Not signed in yet.";
    }
  }

  document.getElementById("save").onclick = function () {
    var token = (tokenEl.value || "").trim();
    if (!token) {
      statusEl.textContent = "Paste a token first.";
      return;
    }
    var cfg = config();
    cfg.rs256_token = token;
    cfg.email = cfg.email || "";
    cfg.watch_dir = (watchEl.value || "").trim();
    B.saveConfig(cfg);
    statusEl.textContent = "Saved. Open the Anycubic Cloud tab — sign-in starts automatically.";
  };

  document.getElementById("saveFolder").onclick = function () {
    var cfg = config();
    cfg.watch_dir = (watchEl.value || "").trim();
    B.saveConfig(cfg);
    statusEl.textContent = cfg.watch_dir
      ? "Watch folder saved. The dashboard picks it up within a few seconds."
      : "Watch folder reset to ~/Downloads.";
  };

  refresh();
})();
</script>
</body>
</html>
"""

LOGIN_DIALOG_HTML = """<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<style>
  body { font-family: var(--orca-font, system-ui); margin: 0; padding: 16px; color: var(--orca-fg, #222); background: var(--orca-bg, #fff); }
  h3 { margin: 0 0 6px; font-size: 16px; }
  .muted { color: var(--orca-muted, #777); font-size: 12px; line-height: 1.5; }
  textarea { width: 100%; box-sizing: border-box; margin-top: 10px; padding: 8px; border-radius: 6px;
             border: 1px solid var(--orca-border, #ccc); background: var(--orca-bg, #fff); color: var(--orca-fg, #222);
             font-family: ui-monospace, monospace; font-size: 11px; }
  .row { display: flex; gap: 10px; justify-content: flex-end; margin-top: 12px; }
  button { padding: 7px 14px; border-radius: 7px; border: 1px solid var(--orca-border, #ccc);
           background: var(--orca-bg, #fff); color: var(--orca-fg, #222); cursor: pointer; font-size: 13px; }
  button.primary { background: var(--orca-accent, #009688); border-color: var(--orca-accent, #009688);
                   color: var(--orca-accent-fg, #fff); }
  code { font-family: ui-monospace, monospace; }
  .hint-row { display: flex; gap: 10px; justify-content: flex-start; margin-top: 8px; }
  .hint-row button { font-size: 11px; padding: 4px 10px; }
  #toast { position: fixed; bottom: 16px; left: 50%; transform: translateX(-50%);
           padding: 10px 16px; border-radius: 8px; background: rgba(0,0,0,.85); color: #fff;
           font-size: 12px; display: none; z-index: 100; max-width: 90%; text-align: center; }
</style>
</head>
<body>
  <h3>Sign in to Anycubic Cloud</h3>
  <div class="muted">
    Paste the <b>RS256 access token</b> issued by Anycubic Slicer Next for your account.
    It is the JWT that starts with
    <code>eyJhbGciOiJSUzI1NiIs</code>.
    You can also paste a whole JSON response containing <code>access_token</code>.
  </div>
  <textarea id="token" rows="7" spellcheck="false" placeholder="eyJhbGciOiJSUzI1NiIs..."></textarea>
  <div class="hint-row">
    <button id="btnOpenLogs">Open log folder</button>
  </div>
  <div class="row">
    <button id="cancel">Cancel</button>
    <button id="ok" class="primary">Sign in</button>
  </div>
  <div id="toast"></div>
<script>
(function () {
  var orca = window.orca;
  function submit() {
    var token = (document.getElementById("token").value || "").trim();
    if (!token) { document.getElementById("token").focus(); return; }
    orca.submit({ token: token });
  }
  function showToast(msg) {
    var t = document.getElementById("toast");
    t.textContent = msg;
    t.style.display = "block";
    setTimeout(function () { t.style.display = "none"; }, 5000);
  }
  document.getElementById("ok").onclick = submit;
  document.getElementById("cancel").onclick = function () { orca.submit({ token: "" }); };
  document.getElementById("btnOpenLogs").onclick = function () { orca.submit({ action: "open_logs" }); };
  window.addEventListener("message", function (ev) {
    var data = ev.data;
    if (!data || !data.type) return;
    if (data.type === "fill_token") {
      document.getElementById("token").value = data.token;
      showToast("Token filled from logs.");
    } else if (data.type === "toast") {
      showToast(data.message);
    }
  });
  document.getElementById("token").focus();
})();
</script>
</body>
</html>
"""

# ============================================================================
# Printer selection flow (shared by the dashboard picker and the script)
# ============================================================================

def _printer_job_summary(projects, printer_id):
    """Progress, remaining minutes and finish time of a printer's active job."""
    project = find_active_project(projects, printer_id)
    if not project:
        return None
    settings = _project_settings(project)
    remaining = _as_float(settings.get("remain_time"))
    if remaining is None:
        remaining = _as_float(project.get("remain_time"))
    progress = _as_float(settings.get("progress"))
    if progress is None:
        progress = _as_float(project.get("progress"))
    stamp = _as_float(settings.get("timestamp"))
    base = stamp / 1000.0 if stamp and stamp > 1e12 else _now()
    ends_at = base + remaining * 60.0 if remaining is not None else None
    if ends_at is not None and ends_at < _now():
        ends_at = _now()
    name = project.get("gcode_name") or settings.get("filename") or ""
    return {
        "file": re.sub(r"\.gcode$", "", str(name), flags=re.IGNORECASE),
        "progress": progress,
        "remaining": remaining,
        "ends_at": ends_at,
        "paused": _project_paused(project),
    }


def list_printers():
    """The account's FDM printers as small, page-safe dicts."""
    out = []
    try:
        projects = get_projects(limit=20)
    except Exception:
        projects = []
    for printer in get_printers():
        out.append({
            "id": printer.get("id"),
            "name": printer.get("name") or "Printer",
            "model": printer.get("model") or str(printer.get("machine_type") or ""),
            "online": printer.get("device_status") == 1,
            # getPrinters snapshot: 2 = busy (may lag a little behind MQTT).
            "printing": printer.get("is_printing") == 2,
            "job": _printer_job_summary(projects, printer.get("id")),
            "slots": [
                {"label": slot["label"], "hex": slot["hex"], "type": slot["type"],
                 "loaded": slot["loaded"]}
                for slot in ace_slots(printer)
            ],
        })
    return out


def select_printer_by_id(printer_id):
    """Re-fetch the chosen printer and persist it. Returns the full record or None."""
    for printer in get_printers():
        if printer.get("id") == printer_id:
            select_printer(printer)
            return printer
    return None


def start_monitoring_for_selection():
    """Connect, or reconnect, MQTT after a printer selection."""
    with STATE.lock:
        service = STATE.mqtt_service
    if service is not None and service.running:
        service.stop()
    return start_monitoring()


def _auto_setup_once():
    """Select the account's only printer and start monitoring."""
    with STATE.lock:
        if not STATE.is_logged_in():
            return False, ""
        printer = dict(STATE.printer or {})

    try:
        printers = list_printers()
    except Exception as exc:
        if not printer.get("id"):
            return False, "Could not load printers: %s" % exc
        printers = None

    if printers is not None:
        ids = [item.get("id") for item in printers]
        if len(printers) == 1 and printer.get("id") != ids[0]:
            chosen = select_printer_by_id(ids[0])
            if chosen is None:
                return False, "That printer is no longer on this account."
            printer = chosen
            STATE.set_notice("Selected %s." % (chosen.get("name") or "printer"))
        elif printer.get("id") not in ids:
            select_printer({})
            printer = {}
            if len(printers) > 1:
                return False, ""

    if not printer.get("id"):
        return False, ""
    return start_monitoring()


_auto_setup_lock = threading.Lock()
_auto_setup_thread = None


def auto_setup_async():
    """Run auto-setup on a worker thread so page callbacks stay responsive."""
    global _auto_setup_thread
    with STATE.lock:
        if not STATE.is_logged_in():
            return False
    with _auto_setup_lock:
        if _auto_setup_thread is not None and _auto_setup_thread.is_alive():
            return False

        def worker():
            global _auto_setup_thread
            try:
                ok, message = _auto_setup_once()
                if message:
                    STATE.set_notice(message, error=not ok)
            except Exception as exc:
                STATE.set_notice("Auto-connect failed: %s" % exc, error=True)
            finally:
                with _auto_setup_lock:
                    _auto_setup_thread = None

        _auto_setup_thread = threading.Thread(
            target=worker, name="anycubic-auto-setup", daemon=True)
        _auto_setup_thread.start()
    return True


# ============================================================================
# Async login (never block the UI thread)
# ============================================================================

_login_lock = threading.Lock()
_login_in_flight = False


def login_async(token: str) -> bool:
    """Exchange the token on a worker thread; result lands in STATE.notice."""
    global _login_in_flight
    with _login_lock:
        if _login_in_flight:
            return False
        _login_in_flight = True

    def worker():
        global _login_in_flight
        try:
            ok, message = login_with_rs256(token)
            STATE.set_notice(message, error=not ok)
            if ok:
                auto_setup_async()
        except Exception as exc:
            STATE.set_notice("Login failed: %s" % exc, error=True)
        finally:
            with _login_lock:
                _login_in_flight = False

    threading.Thread(target=worker, name="anycubic-login", daemon=True).start()
    return True


# Only one upload at a time: the cloud locks storage per file and the UI has a
# single progress panel.
# (Defined with the bridge, before build_status, so both paths share the lock.)


# ============================================================================
# Capabilities
# ============================================================================

class AnycubicCloudPage(orca.pages.PagesPluginCapabilityBase):
    """Main-window 'Anycubic Cloud' tab: live printer dashboard."""

    _config_synced = False

    def get_name(self):
        return "KobraDeck"

    def get_ui(self):
        return DASHBOARD_HTML

    # ---- configuration (Config tab) ---------------------------------------

    def get_default_config(self):
        return {
            "rs256_token": "",
            "email": "",
            "logged_in": False,
            "watch_dir": "",
        }

    def has_config_ui(self):
        return True

    def get_config_ui(self):
        return CONFIG_UI_HTML

    # ---- page messages -----------------------------------------------------

    def on_message(self, data):
        if isinstance(data, str):
            try:
                data = json.loads(data)
            except Exception:
                return
        if not isinstance(data, dict):
            return

        kind = data.get("type")

        if kind == "poll":
            self._sync_config_token()
            try:
                self._sync_bridge_key()
            except Exception:
                pass
            try:
                start_bridge()
            except Exception:
                pass
            if WATCH_BACKGROUND:
                try:
                    ensure_watch_thread()
                except Exception:
                    pass
            refresh_printer()
            refresh_project()
            self._post_status()
            return

        if kind == "select_printer":
            self._list_printers_async()
            return

        if kind == "pick_printer":
            printer_id = data.get("id")
            if printer_id is not None:
                self._pick_printer_async(printer_id)
            return

        if kind == "refresh_files":
            self._post_files(force=True)
            return

        if kind == "set_watch_dir":
            self._set_watch_dir(data.get("path") or "")
            return

        if kind == "upload":
            self._upload_async(data.get("path") or "", bool(data.get("start")))
            return

        if kind in ("pause_print", "resume_print", "stop_print"):
            action = kind.split("_", 1)[0]
            if data.get("confirm") is not True:
                STATE.set_notice(
                    "%s requires confirmation. Nothing was sent." % CONTROL_VERBS[action],
                    error=True,
                )
                self._post_status()
                return
            self._control_async(action)
            return

        if kind == "pending_confirm":
            self._pending_confirm_async(data.get("id") or "", data.get("mapping") or [])
            return

        if kind == "library_get":
            self.post_message({"type": "library", "items": library_items(),
                               "version": library_version()})
            return

        if kind in ("lib_print", "lib_queue", "lib_update", "lib_delete",
                    "queue_remove", "queue_move", "queue_set", "queue_release"):
            self._library_async(kind, data)
            return

        if kind == "cost_set":
            try:
                cost_update(data.get("values") or {})
                STATE.set_notice("Custos salvos.")
            except Exception as exc:
                STATE.set_notice("Não consegui salvar os custos: %s" % exc, error=True)
            self._post_status()
            return

        if kind == "pending_cancel":
            if cancel_pending():
                STATE.set_notice("Envio cancelado. O arquivo continua na nuvem da Anycubic.")
            self._post_status()
            return

        if kind in ("webcam_start", "webcam_reconnect"):
            self._webcam_async()
            return

        if kind in ("webcam_stop", "webcam_failed"):
            self._webcam_stop_async()
            return

        if kind == "webcam_agora_offer":
            sdp = data.get("sdp") or ""
            if not sdp:
                self.post_message({
                    "type": "webcam",
                    "state": "error",
                    "error": "The dashboard did not send a camera offer.",
                })
                return
            ok, message = webcam_agora_offer(sdp)
            if not ok:
                self.post_message({
                    "type": "webcam",
                    "state": "error",
                    "error": message,
                })
            return

        if kind == "webcam_agora_frame":
            webcam_agora_feed(data.get("data") or "")
            return

        if kind == "webcam_viewing":
            webcam_mark_viewing()
            self._post_status()
            return

    # ---- async work (on_message runs on the UI thread: never block it) ------

    def _webcam_async(self):
        """Open the camera on a worker thread, then hand the viewer config to the page."""
        page = self

        def worker():
            try:
                ok, message, config = webcam_start(page)
            except Exception as exc:
                ok, message, config = False, "Camera failed: %s" % exc, None
            if ok and config:
                try:
                    payload = {
                        "type": "webcam",
                        "state": "ready",
                        "mode": config.get("mode", "kvs"),
                        "first_frame_timeout": config.get(
                            "first_frame_timeout",
                            int(CAMERA_FIRST_FRAME_TIMEOUT * 1000)),
                        "message": message,
                    }
                    if payload["mode"] == "kvs":
                        payload["wss_url"] = config["wss_url"]
                        payload["ice_servers"] = config["ice_servers"]
                        payload["expires_in"] = config["expires_in"]
                    page.post_message(payload)
                except Exception:
                    pass
            else:
                STATE.set_notice(message, error=True)
                try:
                    page.post_message({
                        "type": "webcam",
                        "state": "error",
                        "error": message,
                    })
                except Exception:
                    pass
            try:
                page._post_status()
            except Exception:
                pass

        threading.Thread(
            target=worker, name="anycubic-webcam", daemon=True).start()

    def _webcam_stop_async(self):
        page = self

        def worker():
            try:
                webcam_stop()
            except Exception:
                pass
            try:
                page._post_status()
            except Exception:
                pass

        threading.Thread(
            target=worker, name="anycubic-webcam-stop", daemon=True).start()

    def _list_printers_async(self):
        page = self

        def worker():
            try:
                items = list_printers()
                page.post_message({"type": "printers", "items": items})
            except Exception as exc:
                page.post_message({"type": "printers", "items": [],
                                   "error": "Could not load printers: %s" % exc})

        threading.Thread(target=worker, name="anycubic-printers", daemon=True).start()

    def _pick_printer_async(self, printer_id):
        page = self

        def worker():
            # Maker Vita fix: the camera belongs to the printer being left.
            # Close it while STATE.printer still names that printer, so the
            # stop order reaches it; the new printer's camera starts on Ligar.
            try:
                if webcam_active():
                    webcam_stop()
            except Exception:
                pass
            try:
                page.post_message({"type": "webcam", "state": "idle"})
            except Exception:
                pass
            try:
                printer = select_printer_by_id(printer_id)
            except Exception as exc:
                page.post_message({"type": "printers", "items": [],
                                   "error": "Could not load printers: %s" % exc})
                return
            if printer is None:
                page.post_message({"type": "printers", "items": [],
                                   "error": "That printer is no longer on this account."})
                return
            name = printer.get("name") or "printer"
            ok, message = start_monitoring_for_selection()
            STATE.set_notice("Selected %s. %s" % (name, message), error=not ok)
            page.post_message({"type": "printers", "items": [], "closed": True})
            page._post_status()

        threading.Thread(target=worker, name="anycubic-pick", daemon=True).start()

    def _post_files(self, force=False):
        try:
            if WATCH_BACKGROUND:
                if force:
                    request_watch_refresh(force=True)
                watch = watch_snapshot()
                items, error = watch["files"], watch["error"]
            else:
                items, error = watch_files(force=force)
                watch = watch_snapshot()
            self.post_message({
                "type": "files",
                "items": items,
                "dir": watch["path"],
                "error": error,
                "allowed": watch["allowed"],
                "scanning": watch["scanning"],
                "stalled": watch["stalled"],
                "status": watch["status"],
                "scan_age": watch["scan_age"],
            })
        except Exception:
            pass

    def _upload_async(self, path, start):
        """Upload (and optionally print) on a worker thread."""
        global _upload_in_flight

        with _upload_lock:
            if _upload_in_flight:
                STATE.set_notice("An upload is already in progress.", error=True)
                self._post_status()
                return
            _upload_in_flight = True

        page = self
        name = os.path.basename(path or "") or "file"

        def progress(phase, percent):
            upload = STATE.patch_upload(
                name=name, phase=phase, percent=round(percent, 1),
                done=False, ok=None, message="", file_id=None,
            )
            try:
                page.post_message(dict(upload, type="upload"))
            except Exception:
                pass

        def finish(ok, message, phase, file_id=None, percent=100):
            STATE.patch_upload(
                name=name, phase=phase, percent=percent, done=True,
                ok=bool(ok), message=message, file_id=file_id,
            )
            STATE.set_notice(message, error=not ok)
            try:
                page.post_message({
                    "type": "upload", "name": name, "phase": phase,
                    "percent": percent, "done": True, "ok": bool(ok),
                    "message": message, "file_id": file_id,
                })
                page.post_message(build_status())
            except Exception:
                pass

        def worker():
            global _upload_in_flight
            try:
                if start:
                    ok, message = print_preflight(refresh=True)
                    if not ok:
                        finish(False, message, "error", percent=0)
                        return

                result = upload_gcode(path, progress)
                file_id = result["file_id"]
                if not start:
                    try:
                        with open(path, "rb") as fh:
                            library_add(file_id, result["name"], fh.read())
                    except Exception:
                        pass
                    finish(
                        True,
                        "%s guardado no banco (arquivo #%s na nuvem)." % (result["name"], file_id),
                        "done", file_id=file_id,
                    )
                    return

                try:
                    with open(path, "rb") as fh:
                        gcode = fh.read()
                except Exception:
                    gcode = None
                queue_pending_print(file_id, result["name"], gcode)
                finish(
                    True,
                    "%s enviado. Confira as cores do ACE abaixo e clique em Imprimir." % (
                        result["name"]),
                    "done", file_id=file_id,
                )
            except UploadError as exc:
                finish(False, "Could not upload %s: %s" % (name, exc), "error", percent=0)
            except Exception as exc:
                finish(False, "Upload failed: %s" % exc, "error", percent=0)
            finally:
                with _upload_lock:
                    _upload_in_flight = False

        threading.Thread(target=worker, name="anycubic-upload", daemon=True).start()

    def _library_async(self, kind, data):
        """Library and queue actions on a worker thread (some hit the cloud)."""
        page = self

        def worker():
            ok, message = True, ""
            try:
                if kind == "lib_print":
                    ok, message = library_print(data.get("id"), data.get("printer_id"))
                elif kind == "lib_queue":
                    ok, message = queue_add(data.get("id"), data.get("target") or "auto",
                                            data.get("copies") or 1)
                elif kind == "lib_update":
                    library_update(data.get("id"), data.get("name"), data.get("category"))
                elif kind == "lib_delete":
                    if library_delete(data.get("id")):
                        message = "Peça removida do banco (o arquivo continua na nuvem)."
                elif kind == "queue_remove":
                    queue_remove(data.get("id"))
                elif kind == "queue_move":
                    queue_move(data.get("id"), data.get("delta") or 0)
                elif kind == "queue_set":
                    queue_set(data.get("id"), data.get("target"), data.get("copies"))
                elif kind == "queue_release":
                    ok, message = queue_release(data.get("printer_id"))
            except Exception as exc:
                ok, message = False, "Não deu certo: %s" % exc
            if message:
                STATE.set_notice(message, error=not ok)
            try:
                if kind in ("lib_update", "lib_delete"):
                    page.post_message({"type": "library", "items": library_items(),
                                       "version": library_version()})
                page.post_message(build_status())
                if kind == "queue_release" and ok:
                    page.post_message({"type": "printers_refresh"})
            except Exception:
                pass

        threading.Thread(target=worker, name="anycubic-library", daemon=True).start()

    def _pending_confirm_async(self, pending_id, mapping):
        """Start the held print with the chosen ACE slots on a worker thread."""
        page = self

        def worker():
            try:
                ok, message = confirm_pending(pending_id, mapping)
            except Exception as exc:
                ok, message = False, "Não foi possível iniciar: %s" % exc
            STATE.set_notice(message, error=not ok)
            try:
                refresh_project(force=True)
            except Exception:
                pass
            try:
                page.post_message(build_status())
            except Exception:
                pass

        threading.Thread(target=worker, name="anycubic-pending", daemon=True).start()

    def _control_async(self, action):
        """Send a pause/resume/stop order on a worker thread."""
        page = self

        def worker():
            try:
                ok, message = control_print(action, confirmed=True)
            except Exception as exc:
                ok = False
                message = "%s failed: %s" % (CONTROL_VERBS.get(action, "Control"), exc)
            STATE.set_notice(message, error=not ok)
            try:
                page.post_message(build_status())
            except Exception:
                pass

        threading.Thread(
            target=worker, name="anycubic-control", daemon=True).start()

    def _post_status(self):
        try:
            self.post_message(build_status())
        except Exception:
            pass

    def _set_watch_dir(self, value):
        """Validate, persist and activate a folder chosen in the dashboard."""
        path, error = _normalize_watch_dir(value)
        if error:
            ok, message = False, error
        else:
            try:
                raw = self.get_config()
                if isinstance(raw, dict):
                    config = dict(raw)
                else:
                    config = json.loads(raw or "{}")
                    if not isinstance(config, dict):
                        config = {}
            except Exception:
                config = {}
            config["watch_dir"] = path
            try:
                self.save_config(json.dumps(config))
            except Exception as exc:
                ok, message = False, "Could not save the watch folder: %s" % exc
            else:
                with STATE.lock:
                    changed = STATE.watch_dir != path
                    STATE.watch_dir = path
                STATE.save()
                request_watch_refresh(force=True)
                ok = True
                message = (
                    "Watch folder changed to %s." % path if changed
                    else "The watch folder is already %s." % path)

        STATE.set_notice(message, error=not ok)
        try:
            self.post_message({
                "type": "watch_config",
                "ok": ok,
                "message": message,
                "path": path,
            })
        except Exception:
            pass
        self._post_status()

    def _sync_config_token(self):
        """Keep the Config tab in step with the cached session, and exchange a token if signed out."""
        # Another process (or a fresh sign-in) may have rewritten state.json.
        reloaded = False
        try:
            reloaded = STATE.reload_if_changed()
            if reloaded:
                self._config_synced = False
        except Exception:
            pass
        try:
            config = json.loads(self.get_config() or "{}")
        except Exception:
            config = {}

        watch_dir = config.get("watch_dir")
        if isinstance(watch_dir, str):
            wanted = watch_dir.strip() or DEFAULT_WATCH_DIR
            with STATE.lock:
                changed = STATE.watch_dir != wanted
                STATE.watch_dir = wanted
            if changed:
                STATE.save()
                request_watch_refresh(force=True)

        if STATE.is_logged_in():
            if not self._config_synced:
                self._config_synced = True
                self._update_config_after_login()
            if reloaded:
                auto_setup_async()
            return

        self._config_synced = False
        token = (config.get("rs256_token") or "").strip()
        if not token:
            return

        token_sha = _sha256(token)
        with STATE.lock:
            if STATE.failed_token_sha == token_sha:
                return
            # Remember the attempt so the 2-second poll does not hammer the API.
            STATE.failed_token_sha = token_sha
        STATE.save()
        login_async(token)

    def _sync_bridge_key(self):
        """Keep the bridge API key stable across plugin updates.

        The key lives in state.json inside the plugin folder, which is replaced
        on reinstall, so it is mirrored into OrcaSlicer's per-plugin config
        (kept for the whole subscription) and taken from there when the state
        file is gone. The generated value is written back to both places so the
        dashboard, the bridge and the printer profile always agree.
        """
        try:
            raw = self.get_config()
            config = dict(raw) if isinstance(raw, dict) else json.loads(raw or "{}")
            if not isinstance(config, dict):
                config = {}
        except Exception:
            config = {}
        stored = str(config.get("bridge_api_key") or "").strip()
        with STATE.lock:
            current = STATE.bridge_api_key
        key = stored or current or _derive_bridge_api_key()

        if key != current:
            with STATE.lock:
                STATE.bridge_api_key = key
            STATE.save()
        if key != stored:
            config["bridge_api_key"] = key
            try:
                self.save_config(json.dumps(config))
            except Exception:
                pass
        with BRIDGE.lock:
            server = BRIDGE.server
        if server is not None and getattr(server, "api_key", "") != key:
            _apply_bridge_api_key(key)

    def _update_config_after_login(self):
        with STATE.lock:
            email = STATE.email
        try:
            config = json.loads(self.get_config() or "{}")
        except Exception:
            config = {}
        if config.get("email") == email and config.get("logged_in") is True:
            return
        config["email"] = email
        config["logged_in"] = True
        try:
            self.save_config(json.dumps(config))
        except Exception:
            pass

    # ---- lifecycle ---------------------------------------------------------

    def on_lifecycle_event(self, event, ctx):
        """Orca slicing events: recompute the cost card after every slice."""
        lifecycle = getattr(orca, "LifecycleEvent", None)
        if lifecycle is None:
            return
        try:
            if event == lifecycle.SliceStarted:
                with STATE.lock:
                    if isinstance(STATE.last_slice, dict):
                        STATE.last_slice = dict(STATE.last_slice, slicing=True)
                    else:
                        STATE.last_slice = {"slicing": True}
                return
            if event != lifecycle.GCodeExportFinished:
                return
            ok_code = getattr(getattr(orca, "LifecycleEvtCode", None), "Ok", None)
            if ok_code is not None and ctx.code != ok_code:
                return
            path = (ctx.msg or "").strip()
            name = ctx.name or ""
        except Exception:
            return
        if not path.lower().endswith(".gcode"):
            return
        page = self

        def worker():
            try:
                record_slice(path, name)
                page.post_message(build_status())
            except Exception:
                pass

        threading.Thread(target=worker, name="anycubic-slice", daemon=True).start()

    def on_load(self):
        # Re-sync the Config tab with whatever session was cached on disk. Safe here:
        # the signed-out path hands the HTTP call to a worker thread.
        self._config_synced = False
        try:
            self._sync_config_token()
        except Exception:
            pass
        try:
            auto_setup_async()
        except Exception:
            pass
        try:
            request_watch_refresh(force=True)
        except Exception:
            pass
        try:
            self._sync_bridge_key()
        except Exception:
            pass
        try:
            start_bridge()
        except Exception:
            pass
        try:
            self._post_status()
        except Exception:
            pass

    def on_unload(self):
        # Close the camera before disconnecting MQTT: stopCapture needs the
        # broker, and order 1002 needs HTTP. Publish stopCapture synchronously
        # (paho only queues it) so the printer stops pushing even if the
        # interpreter exits before the cleanup thread finishes.
        try:
            with STATE.lock:
                service = STATE.mqtt_service
                camera_on = STATE.camera_state in (
                    "starting", "connecting", "live")
            with _webcam_lock:
                mode = (_webcam_session or {}).get("mode", "kvs")
            if camera_on and mode == "kvs" and service is not None \
                    and service.running:
                service.publish_video("stopCapture")
        except Exception:
            pass

        def worker():
            try:
                webcam_stop()
            except Exception:
                pass
            try:
                stop_monitoring()
            except Exception:
                pass

        threading.Thread(
            target=worker, name="anycubic-unload", daemon=True).start()
        try:
            stop_watch_thread()
        except Exception:
            pass
        try:
            stop_bridge()
        except Exception:
            pass


class AnycubicLoginScript(orca.script.ScriptPluginCapabilityBase):
    """Plugins dialog -> Run -> paste RS256 token."""

    def get_name(self):
        return "KobraDeck: login"

    def execute(self):
        ui = orca.host.ui
        if STATE.is_logged_in():
            ui.message(
                "Already signed in as %s.\n\nPaste a new token in the Config tab to switch accounts." % (STATE.email or "your account"),
                title="Anycubic Cloud",
                buttons="ok",
                icon="info",
            )
            return orca.ExecutionResult.success(message="Already signed in.")

        # Try to auto-detect token from logs BEFORE opening the dialog
        detected_token = _find_anycubic_log_token()

        holder = {}

        def on_submit(data):
            if not isinstance(data, dict):
                return
            token = (data.get("token") or "").strip()
            window = holder.get("window")
            if window is not None:
                try:
                    window.close()
                except Exception:
                    pass
            if token:
                login_async(token)

        try:
            # Pass detected token to dialog (pre-fills textarea if found)
            dialog_html = LOGIN_DIALOG_HTML
            if detected_token:
                # Inject the token into the HTML before the script runs
                inject = 'document.getElementById("token").value = %s; showToast("Token auto-detected from logs.");' % json.dumps(detected_token)
                dialog_html = dialog_html.replace(
                    'document.getElementById("token").focus();',
                    inject + '\n      document.getElementById("token").focus();'
                )

            holder["window"] = ui.create_window(
                html=dialog_html,
                title="Anycubic Cloud Login",
                width=680,
                height=470,
                on_submit=on_submit,
            )
        except Exception as exc:
            return orca.ExecutionResult.failure(
                orca.PluginResult.RecoverableError,
                "Could not open the login window: %s" % exc,
            )

        return orca.ExecutionResult.success(
            message="Paste your RS256 token in the login window that just opened." + (" (Auto-detected from logs)" if detected_token else ""),
        )


class AnycubicSelectPrinterScript(orca.script.ScriptPluginCapabilityBase):
    def get_name(self):
        return "KobraDeck: escolher impressora"

    def execute(self):
        if not STATE.is_logged_in():
            return orca.ExecutionResult.failure(
                orca.PluginResult.RecoverableError,
                "Sign in first: paste your token in the Config tab, then press Save.",
            )
        try:
            printers = list_printers()
        except Exception as exc:
            return orca.ExecutionResult.failure(
                orca.PluginResult.RecoverableError,
                "Could not load printers: %s" % exc,
            )
        if not printers:
            return orca.ExecutionResult.failure(
                orca.PluginResult.RecoverableError,
                "No FDM printers found on this Anycubic account.",
            )
        if len(printers) > 1:
            return orca.ExecutionResult.failure(
                orca.PluginResult.RecoverableError,
                "This account has %d printers. Open the 'Anycubic Cloud' tab and use "
                "'Select printer' to choose one." % len(printers),
            )

        printer = select_printer_by_id(printers[0]["id"])
        if printer is None:
            return orca.ExecutionResult.failure(
                orca.PluginResult.RecoverableError,
                "That printer is no longer on this account.",
            )
        name = printer.get("name") or "printer"
        ok, message = start_monitoring_for_selection()
        text = "Selected %s. %s" % (name, message)
        if not ok:
            return orca.ExecutionResult.failure(orca.PluginResult.RecoverableError, text)
        return orca.ExecutionResult.success(message=text)


# ============================================================================
# Registration
# ============================================================================

@orca.plugin
class AnycubicCloudPlugin(orca.base):
    def register_capabilities(self):
        # Token auto-detect reads Anycubic Slicer Next logs, which live outside
        # the watch folders. Declare them so the host prompts once at load
        # instead of denying the read silently.
        log_dir = _anycubic_log_dir()
        fs_read = list(WATCH_PERMISSIONS)
        if log_dir:
            fs_read.extend([log_dir, os.path.join(log_dir, "*")])
        # The sliced G-code lives in Orca's temp folder; the cost card reads it
        # when a slice finishes (Maker Vita fork).
        slice_dir = _orca_slice_dir()
        if slice_dir:
            fs_read.extend([slice_dir, os.path.join(slice_dir, "*")])
        try:
            orca.request_permissions(
                fs_read=fs_read,
                network_http=[
                    "https://cloud-universe.anycubic.com",
                    "https://workbentch.s3.us-east-2.amazonaws.com",
                    "https://workbench.s3.us-east-2.amazonaws.com",
                ] + KVS_HTTP_PERMISSIONS + AGORA_AP_HTTP_PERMISSIONS,
                # Canonical https://host grants already cover raw sockets to these
                # hosts on every port. The MQTT tuple is kept because earlier
                # releases already persisted it, so upgrading does not ask again.
                network_socket=[
                    "('mqtt-universe.anycubic.com', 8883)",
                    "('127.0.0.1', 5766)",
                ],
                threading=True,
            )
        except TypeError:
            # OrcaSlicer 2.5.0-alpha exposed only fs_read. It does not audit
            # network or thread access, so the filesystem grant is enough to
            # load there; beta and newer use the full declaration above.
            orca.request_permissions(fs_read=fs_read)
        orca.register_capability(AnycubicCloudPage)
        orca.register_capability(AnycubicLoginScript)
        orca.register_capability(AnycubicSelectPrinterScript)
