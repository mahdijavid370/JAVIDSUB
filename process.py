import base64
import hashlib
import json
import os
import re
from collections import OrderedDict
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import requests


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


def fingerprint(config: str) -> str:
    """
    Remove only presentation differences (fragment, host case, query ordering).
    Keep credentials and transport/security parameters so distinct endpoints
    are not accidentally collapsed into one entry.
    """
    config = config.strip()
    scheme = config.split("://", 1)[0].lower()

    if scheme == "vmess":
        data = parse_vmess(config)
        if data is not None:
            data = dict(data)
            data.pop("ps", None)  # display name only
            data["add"] = clean_host(str(data.get("add", "")))
            data["port"] = str(data.get("port", ""))
            canonical = "vmess://" + json.dumps(
                data, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            )
            return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    if scheme in {"ss", "shadowsocks"}:
        # Decode legacy links when possible; otherwise normalize the URI below.
        hp = parse_ss_host_port(config)
        if hp:
            body = config.split("://", 1)[1].split("#", 1)[0]
            method_password = ""
            if "@" in body:
                userinfo = body.rsplit("@", 1)[0]
                method_password = decode_base64_text(userinfo) or userinfo
            else:
                decoded = decode_base64_text(body)
                if decoded and "@" in decoded:
                    method_password = decoded.rsplit("@", 1)[0]
            canonical = f"ss|{hp[0]}|{hp[1]}|{method_password}"
            return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    try:
        parsed = urlsplit(config)
        host = clean_host(parsed.hostname or "")
        port = parsed.port or ""
        username = parsed.username or ""
        password = parsed.password or ""
        query = urlencode(sorted(parse_qsl(parsed.query, keep_blank_values=True)))
        canonical = urlunsplit((
            scheme,
            f"{username}:{password}@{host}:{port}" if username or password
            else f"{host}:{port}",
            parsed.path,
            query,
            "",  # fragment is a display label, not connection data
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


def fetch_subscription(session: requests.Session, url: str):
    response = session.get(
        url,
        timeout=REQUEST_TIMEOUT,
        headers={"User-Agent": USER_AGENT},
    )
    response.raise_for_status()
    return decode_subscription(response.text)


def fetch_and_process_subs():
    urls = get_subscription_urls()
    if not urls:
        print("ERROR: MY_SUBS_LIST خالی است؛ هیچ لینکی برای دریافت وجود ندارد.")
        raise SystemExit(1)

    print(f"تعداد منابع ورودی: {len(urls)}")
    session = requests.Session()
    unique_configs = OrderedDict()
    totals = {
        "downloaded_lines": 0,
        "valid": 0,
        "duplicates": 0,
        "invalid": 0,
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
            content = fetch_subscription(session, url)
            lines = [line.strip() for line in content.splitlines() if line.strip()]
            stats["lines"] = len(lines)

            for line in lines:
                # Ignore common comment/header lines, but count them as invalid.
                if not is_valid_config(line):
                    stats["invalid"] += 1
                    continue

                stats["valid"] += 1
                key = fingerprint(line)
                if key in unique_configs:
                    stats["duplicates"] += 1
                else:
                    unique_configs[key] = line
                    stats["added"] += 1

            print(
                f"[{index}/{len(urls)}] OK | "
                f"خطوط: {stats['lines']} | معتبر: {stats['valid']} | "
                f"جدید: {stats['added']} | تکراری: {stats['duplicates']} | "
                f"نامعتبر/غیرکانفیگ: {stats['invalid']} | منبع: {url[:75]}"
            )
        except requests.RequestException as exc:
            totals["errors"] += 1
            print(f"[{index}/{len(urls)}] ERROR | دریافت منبع ناموفق: {url[:75]} | {exc}")
        except Exception as exc:
            totals["errors"] += 1
            print(f"[{index}/{len(urls)}] ERROR | پردازش منبع ناموفق: {url[:75]} | {exc}")

        totals["downloaded_lines"] += stats["lines"]
        totals["valid"] += stats["valid"]
        totals["duplicates"] += stats["duplicates"]
        totals["invalid"] += stats["invalid"]

    final_configs = list(unique_configs.values())
    print("\n========== گزارش نهایی JAVIDSUB ==========")
    print(f"تعداد منابع: {len(urls)}")
    print(f"مجموع خطوط غیرخالی دریافت‌شده: {totals['downloaded_lines']}")
    print(f"کانفیگ‌های معتبر (با احتساب تکراری): {totals['valid']}")
    print(f"کانفیگ‌های تکراری حذف‌شده: {totals['duplicates']}")
    print(f"خطوط نامعتبر/غیرکانفیگ: {totals['invalid']}")
    print(f"خطاهای دریافت/پردازش منبع: {totals['errors']}")
    print(f"کانفیگ‌های یکتای خروجی: {len(final_configs)}")
    print("===========================================\n")

    if not final_configs:
        print("ERROR: هیچ کانفیگ معتبری استخراج نشد؛ خروجی قبلی حفظ می‌شود.")
        raise SystemExit(1)

    output_path = "JAVIDSUB.txt"
    with open(output_path, "w", encoding="utf-8", newline="\n") as output:
        output.write("\n".join(final_configs) + "\n")

    print(f"فایل {output_path} با {len(final_configs)} کانفیگ یکتا ذخیره شد.")


if __name__ == "__main__":
    fetch_and_process_subs()
