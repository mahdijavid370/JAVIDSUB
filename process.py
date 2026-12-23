import base64
import hashlib
import json
import os
import re
from collections import OrderedDict
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import requests
import time


# Supported Xray / sing-box subscription URI schemes.
VALID_SCHEMES = {
    "vless", "vmess", "trojan", "ss", "shadowsocks",
    "tuic", "hy2", "hysteria2", "hysteria",
}
REQUEST_TIMEOUT = 30
USER_AGENT = "JAVIDSUB-Subscription-Merger/2.0"


def decode_base64_text(value: str):
    """Decode standard or URL-safe Base64; return None when input is not Base64."""
    candidate = re.sub(r"\s+", "", value)
    if not candidate or re.search(r"[^A-Za-z0-9_+/=-]", candidate):
        return None
    candidate += "=" * (-len(candidate) % 4)
    try:
        raw = base64.b64decode(
            candidate.encode("ascii"), altchars=b"-_", validate=True
        )
        decoded = raw.decode("utf-8-sig").strip()
        # A useful subscription decode should contain URI schemes or JSON.
        if decoded and (
            re.search(r"(?im)^(?:[a-z][a-z0-9+.-]*://)", decoded)
            or decoded.startswith("{")
        ):
            return decoded
    except (ValueError, UnicodeError):
        return None
    return None


def decode_subscription(text: str) -> str:
    """Accept plain-text subscriptions and Base64-encoded subscriptions."""
    text = text.lstrip("\ufeff").strip()
    if not text:
        return ""
    if re.search(r"(?im)^[a-z][a-z0-9+.-]*://", text):
        return text

    decoded = decode_base64_text(text)
    if decoded:
        # Some providers wrap an already encoded subscription in another layer.
        nested = decode_base64_text(decoded)
        return nested if nested else decoded
    return text


def clean_host(host: str) -> str:
    return host.strip().strip("[]").rstrip(".").lower()


def parse_port(value):
    try:
        port = int(value)
        return port if 1 <= port <= 65535 else None
    except (TypeError, ValueError):
        return None


def parse_ss_host_port(config: str):
    """Handle SIP002 and legacy Base64 Shadowsocks links."""
    try:
        body = config.split("://", 1)[1].split("#", 1)[0]
        body = body.split("?", 1)[0]
        if "@" in body:
            host_port = body.rsplit("@", 1)[1]
        else:
            decoded = decode_base64_text(body)
            if not decoded or "@" not in decoded:
                return None
            host_port = decoded.rsplit("@", 1)[1]

        # urlsplit correctly handles bracketed IPv6 addresses.
        parsed = urlsplit("//" + host_port)
        host = clean_host(parsed.hostname or "")
        port = parse_port(parsed.port)
        return (host, port) if host and port else None
    except (ValueError, IndexError):
        return None


def parse_vmess(config: str):
    try:
        payload = decode_base64_text(config[len("vmess://"):])
        if not payload:
            return None
        data = json.loads(payload)
        host = clean_host(str(data.get("add", "")))
        port = parse_port(data.get("port"))
        user_id = str(data.get("id", "")).strip()
        if not host or not port or not user_id:
            return None
        return data
    except (ValueError, TypeError, json.JSONDecodeError):
        return None


def extract_host_port(config: str):
    config = config.strip()
    scheme = config.split("://", 1)[0].lower() if "://" in config else ""
    if scheme not in VALID_SCHEMES:
        return None

    if scheme == "vmess":
        data = parse_vmess(config)
        if not data:
            return None
        return clean_host(str(data.get("add", ""))), parse_port(data.get("port"))

    if scheme in {"ss", "shadowsocks"}:
        return parse_ss_host_port(config)

    try:
        parsed = urlsplit(config)
        host = clean_host(parsed.hostname or "")
        port = parse_port(parsed.port)
        if not host or not port:
            return None

        # URI-based protocols need authentication material.
        if scheme in {"vless", "trojan", "tuic"}:
            if not (parsed.username or parsed.password):
                return None
        elif scheme in {"hy2", "hysteria2", "hysteria"}:
            if not (parsed.username or parsed.password or parsed.query):
                return None

        return host, port
    except ValueError:
        return None


def is_valid_config(line: str) -> bool:
    line = line.strip()
    if not line or "://" not in line:
        return False
    scheme = line.split("://", 1)[0].lower()
    return scheme in VALID_SCHEMES and extract_host_port(line) is not None


def decode_ss_credentials(userinfo: str) -> str:
    """
    Decode SIP002 Shadowsocks user-info independently of subscription decoding.
    SS credentials commonly decode to plain 'method:password', not a URI/JSON.
    """
    value = userinfo.strip()
    if not value:
        return ""
    padded = value + "=" * (-len(value) % 4)
    try:
        raw = base64.b64decode(
            padded.encode("ascii"), altchars=b"-_", validate=True
        )
        decoded = raw.decode("utf-8").strip()
        if ":" in decoded:
            return decoded
    except (ValueError, UnicodeError):
        pass
    return value


def fingerprint(config: str) -> str:
    """
    Build a semantic fingerprint from connection settings, not the display name.
    Fragments and known remark fields are ignored. Authentication, endpoint,
    transport, TLS and plugin parameters remain part of the identity.
    """
    config = config.strip()
    scheme = config.split("://", 1)[0].lower()

    if scheme == "vmess":
        data = parse_vmess(config)
        if data is not None:
            normalized = {}
            for key, value in data.items():
                if str(key).lower() in {"ps", "remark", "remarks", "name"}:
                    continue
                normalized[str(key).lower()] = value
            normalized["add"] = clean_host(str(data.get("add", "")))
            normalized["port"] = parse_port(data.get("port"))
            if "id" in normalized:
                normalized["id"] = str(normalized["id"]).lower()
            canonical = "vmess|" + json.dumps(
                normalized, sort_keys=True, separators=(",", ":"),
                ensure_ascii=False
            )
            return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    if scheme in {"ss", "shadowsocks"}:
        try:
            parsed = urlsplit(config)
            host = clean_host(parsed.hostname or "")
            port = parse_port(parsed.port)
            if host and port:
                credentials = decode_ss_credentials(parsed.username or "")
                if not credentials and parsed.password:
                    credentials = decode_ss_credentials(parsed.password)
                # Legacy SS links may encode the complete method:password@host:port.
                if not credentials:
                    body = config.split("://", 1)[1].split("#", 1)[0]
                    body = body.split("?", 1)[0]
                    decoded = decode_ss_credentials(body)
                    if "@" in decoded:
                        credentials = decoded.rsplit("@", 1)[0]
                # Plugin/transport settings can change how the proxy connects.
                query_items = [
                    (k.lower(), v) for k, v in parse_qsl(
                        parsed.query, keep_blank_values=True
                    )
                    if k.lower() not in {"remarks", "remark", "name", "ps"}
                ]
                canonical = "|".join([
                    "ss", host, str(port), credentials,
                    urlencode(sorted(query_items))
                ])
                return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        except ValueError:
            pass

    try:
        parsed = urlsplit(config)
        host = clean_host(parsed.hostname or "")
        port = parsed.port or ""
        username = parsed.username or ""
        password = parsed.password or ""
        # Normalize UUID-like identities without changing passwords.
        if scheme == "vless":
            username = username.lower()
        query_items = [
            (k.lower(), v) for k, v in parse_qsl(
                parsed.query, keep_blank_values=True
            )
            if k.lower() not in {"remarks", "remark", "name", "ps", "emoji", "flag"}
        ]
        query = urlencode(sorted(query_items))
        canonical = urlunsplit((
            scheme,
            f"{username}:{password}@{host}:{port}" if username or password
            else f"{host}:{port}",
            parsed.path,
            query,
            "",  # fragment is always a display label
        ))
    except ValueError:
        canonical = config.strip()
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def get_subscription_urls():
    raw = os.getenv("MY_SUBS_LIST", "")
    # Support newline, comma, or semicolon separated secrets.
    return [
        item.strip().strip('"').strip("'")
        for item in re.split(r"[\r\n,;]+", raw)
        if item.strip()
    ]


def measure_subscription_fetch(session: requests.Session, url: str):
    """
    Fetch and decode a subscription while measuring actual elapsed wall time.

    response.elapsed is Requests' time-to-response-headers (TTFB-like).
    request_ms includes downloading the response body; decode_ms measures
    local subscription decoding separately. perf_counter_ns is monotonic.
    """
    request_started = time.perf_counter_ns()
    response = session.get(
        url,
        timeout=REQUEST_TIMEOUT,
        headers={"User-Agent": USER_AGENT},
    )
    response.raise_for_status()
    body = response.text
    request_finished = time.perf_counter_ns()

    decode_started = time.perf_counter_ns()
    content = decode_subscription(body)
    decode_finished = time.perf_counter_ns()

    return content, {
        "status_code": response.status_code,
        "bytes": len(response.content),
        "ttfb_ms": response.elapsed.total_seconds() * 1000,
        "request_ms": (request_finished - request_started) / 1_000_000,
        "decode_ms": (decode_finished - decode_started) / 1_000_000,
        "total_ms": (decode_finished - request_started) / 1_000_000,
    }


def fetch_subscription(session: requests.Session, url: str):
    """Backward-compatible fetch helper; return decoded content only."""
    content, _ = measure_subscription_fetch(session, url)
    return content


def fetch_and_process_subs():
    urls = get_subscription_urls()
    if not urls:
        print("ERROR: MY_SUBS_LIST خالی است؛ هیچ لینکی برای دریافت وجود ندارد.")
        raise SystemExit(1)

    print(f"تعداد منابع ورودی: {len(urls)}")
    session = requests.Session()
    all_configs = []
    totals = {
        "downloaded_lines": 0,
        "errors": 0,
    }

    for index, url in enumerate(urls, 1):
        stats = {
            "lines": 0,
            "valid": 0,
            "added": 0,
            "duplicates": 0,
            "invalid": 0,
        }
        try:
            content, latency = measure_subscription_fetch(session, url)
            lines = [line.strip() for line in content.splitlines() if line.strip()]
            stats["lines"] = len(lines)

            for line in lines:
                # Preserve every non-empty line without validating or deduplicating.
                all_configs.append(line)
                stats["added"] += 1

            print(
                f"[{index}/{len(urls)}] OK | "
                f"خطوط دریافت‌شده: {stats['lines']} | "
                f"خطوط نگه‌داشته‌شده: {stats['added']} | "
                f"تاخیر واقعی کل: {latency['total_ms']:.1f} ms | "
                f"TTFB: {latency['ttfb_ms']:.1f} ms | "
                f"دریافت: {latency['request_ms']:.1f} ms | "
                f"رمزگشایی: {latency['decode_ms']:.1f} ms | "
                f"حجم: {latency['bytes']} bytes | منبع: {url[:75]}"
            )
        except requests.RequestException as exc:
            totals["errors"] += 1
            print(f"[{index}/{len(urls)}] ERROR | دریافت منبع ناموفق: {url[:75]} | {exc}")
        except Exception as exc:
            totals["errors"] += 1
            print(f"[{index}/{len(urls)}] ERROR | پردازش منبع ناموفق: {url[:75]} | {exc}")

        totals["downloaded_lines"] += stats["lines"]

    final_configs = all_configs
    print("\n========== گزارش نهایی JAVIDSUB ==========")
    print(f"تعداد منابع: {len(urls)}")
    print(f"مجموع خطوط غیرخالی دریافت‌شده: {totals['downloaded_lines']}")
    print("اعتبارسنجی کانفیگ‌ها: غیرفعال")
    print("حذف موارد تکراری: غیرفعال")
    print(f"خطاهای دریافت/پردازش منبع: {totals['errors']}")
    print(f"تعداد خطوط خروجی (با احتساب همه خطوط ورودی): {len(final_configs)}")
    print("===========================================\n")

    if not final_configs:
        print("ERROR: هیچ خط غیرخالی‌ای دریافت نشد؛ خروجی قبلی حفظ می‌شود.")
        raise SystemExit(1)

    output_path = "JAVIDSUB.txt"
    with open(output_path, "w", encoding="utf-8", newline="\n") as output:
        output.write("\n".join(final_configs) + "\n")

    print(f"فایل {output_path} با {len(final_configs)} خط ذخیره شد؛ اعتبارسنجی و حذف تکراری‌ها انجام نشد.")


if __name__ == "__main__":
    fetch_and_process_subs()
