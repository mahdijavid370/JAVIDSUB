import base64
import hashlib
import json
import os
import re
import socket
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import quote
from collections import OrderedDict
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import requests


# Supported Xray / sing-box subscription URI schemes.
VALID_SCHEMES = {
    "vless", "vmess", "trojan", "ss", "shadowsocks",
    "tuic", "hy2", "hysteria2", "hysteria", "wireguard", "socks",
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


# --- Real-delay testing -------------------------------------------------
# Mihomo performs the actual proxy handshake and an HTTPS request through
# each config. TCP connect alone is only a cheap pre-filter, never the result.
OUTPUT_LIMIT = int(os.getenv("OUTPUT_LIMIT", "300"))
REAL_DELAY_TIMEOUT_MS = int(os.getenv("REAL_DELAY_TIMEOUT_MS", "4000"))
REAL_DELAY_CONCURRENCY = int(os.getenv("REAL_DELAY_CONCURRENCY", "128"))
TCP_PREFILTER_TIMEOUT = float(os.getenv("TCP_PREFILTER_TIMEOUT", "1.2"))
MAX_REAL_DELAY_CANDIDATES = int(os.getenv("MAX_REAL_DELAY_CANDIDATES", "6000"))
MIHOMO_BIN = os.getenv("MIHOMO_BIN", "mihomo")
TEST_URL = os.getenv("REAL_DELAY_TEST_URL", "https://www.gstatic.com/generate_204")
UDP_SCHEMES = {"hy2", "hysteria2", "hysteria", "tuic", "wireguard"}


def scheme_of(config):
    return config.split("://", 1)[0].lower() if "://" in config else ""


def tcp_prefilter(configs):
    """Return (config, connect_ms) for reachable TCP endpoints; UDP bypasses."""
    def check(config):
        if scheme_of(config) in UDP_SCHEMES:
            return config, 0.0
        host_port = extract_host_port(config)
        if not host_port:
            return None
        started = time.monotonic()
        try:
            with socket.create_connection(host_port, timeout=TCP_PREFILTER_TIMEOUT):
                return config, (time.monotonic() - started) * 1000
        except OSError:
            return None
    passed = []
    with ThreadPoolExecutor(max_workers=300) as pool:
        for result in pool.map(check, configs):
            if result:
                passed.append(result)
    # Fastest endpoints first, but keep every UDP config for real testing.
    passed.sort(key=lambda item: item[1])
    return [config for config, _ in passed[:MAX_REAL_DELAY_CANDIDATES]]


def to_mihomo_uri(config, name):
    """Rename a config uniquely; convert legacy VMess base64-JSON to URI form."""
    if scheme_of(config) == "vmess" and "@" not in config.split("#", 1)[0]:
        data = parse_vmess(config)
        if data:
            query = {
                "encryption": data.get("scy") or "auto",
                "type": data.get("net") or "tcp",
                "security": data.get("tls") or "none",
            }
            for src, dst in (("sni", "sni"), ("host", "host"), ("path", "path")):
                if data.get(src):
                    query[dst] = data[src]
            if data.get("type") and data["type"] != "none":
                query["headerType"] = data["type"]
            if str(data.get("aid", "0")) != "0":
                query["alterId"] = data["aid"]
            if data.get("alpn"):
                query["alpn"] = data["alpn"]
            if data.get("fp"):
                query["fp"] = data["fp"]
            config = (
                f"vmess://{data['id']}@{data['add']}:{data['port']}"
                f"?{urlencode(query)}"
            )
    return config.split("#", 1)[0] + "#" + name


def _mihomo_batch(batch, batch_no):
    """Real-delay test one batch; return [(delay_ms, original_config)]."""
    with tempfile.TemporaryDirectory(prefix="javidsub-") as tmp:
        root = Path(tmp)
        names = [f"node-{batch_no}-{i}" for i in range(len(batch))]
        (root / "provider.txt").write_text(
            "\n".join(to_mihomo_uri(c, n) for c, n in zip(batch, names)) + "\n",
            encoding="utf-8",
        )
        # Ports vary per batch so a slow shutdown cannot collide with the next.
        controller = 19090 + (batch_no % 100)
        (root / "config.yaml").write_text(f"""mixed-port: {17890 + (batch_no % 100)}
external-controller: 127.0.0.1:{controller}
mode: rule
log-level: warning
proxy-providers:
  batch:
    type: file
    path: ./provider.txt
    health-check:
      enable: true
      url: {TEST_URL}
      interval: 86400
      timeout: {REAL_DELAY_TIMEOUT_MS}
      lazy: false
      expected-status: 204
proxy-groups:
  - name: TEST
    type: select
    use: [batch]
rules:
  - MATCH,TEST
""", encoding="utf-8")
        log = open(root / "mihomo.log", "w", encoding="utf-8")
        proc = subprocess.Popen(
            [MIHOMO_BIN, "-d", str(root), "-f", str(root / "config.yaml")],
            stdout=log, stderr=subprocess.STDOUT,
        )
        base = f"http://127.0.0.1:{controller}"
        session = requests.Session()
        try:
            deadline = time.monotonic() + 15
            while True:
                if proc.poll() is not None:
                    raise RuntimeError("mihomo exited during startup")
                try:
                    if session.get(base + "/version", timeout=1).ok:
                        break
                except requests.RequestException:
                    if time.monotonic() > deadline:
                        raise RuntimeError("mihomo controller did not start")
                    time.sleep(0.1)
            provider = session.get(
                base + "/providers/proxies/batch", timeout=10
            ).json()
            parsed = {p["name"] for p in provider.get("proxies", [])}
            jobs = [(n, c) for n, c in zip(names, batch) if n in parsed]

            def test(job):
                name, config = job
                try:
                    response = session.get(
                        f"{base}/providers/proxies/batch/{quote(name, safe='')}/healthcheck",
                        params={"url": TEST_URL, "timeout": REAL_DELAY_TIMEOUT_MS},
                        timeout=REAL_DELAY_TIMEOUT_MS / 1000 + 3,
                    )
                    if response.ok:
                        delay = response.json().get("delay")
                        if isinstance(delay, (int, float)) and delay > 0:
                            return float(delay), config
                except (requests.RequestException, ValueError):
                    pass
                return None

            results = []
            with ThreadPoolExecutor(max_workers=REAL_DELAY_CONCURRENCY) as pool:
                for future in as_completed(pool.submit(test, job) for job in jobs):
                    result = future.result()
                    if result:
                        results.append(result)
            print(
                f"batch {batch_no}: parsed {len(jobs)}/{len(batch)}, "
                f"real-delay passed {len(results)}"
            )
            return results
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            log.close()


def real_delay_rank(configs):
    """Two real-delay rounds; second round re-checks the fastest finalists."""
    candidates = tcp_prefilter(configs)
    print(f"TCP pre-filter passed / candidates for real delay: {len(candidates)}")
    results = []
    batch_size = 1000
    for start in range(0, len(candidates), batch_size):
        results.extend(_mihomo_batch(
            candidates[start:start + batch_size], start // batch_size
        ))
    results.sort(key=lambda item: item[0])
    print(f"Real-delay round 1 passed: {len(results)}")
    if not results:
        return []
    finalists = [config for _, config in results[:OUTPUT_LIMIT * 2]]
    verified = _mihomo_batch(finalists, 999)
    verified.sort(key=lambda item: item[0])
    print(f"Real-delay round 2 passed: {len(verified)}")
    # If round 2 was unusually harsh, fill from round 1 rather than shrink.
    chosen, seen = [], set()
    for delay, config in verified + results:
        key = fingerprint(config)
        if key not in seen:
            seen.add(key)
            chosen.append((delay, config))
        if len(chosen) >= OUTPUT_LIMIT:
            break
    return chosen


def rename_with_delay(config, rank, delay):
    base = config.split("#", 1)[0]
    return f"{base}#JAVIDSUB-{rank:03d}-{int(round(delay))}ms"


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
    all_configs = []
    seen = set()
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
            content = fetch_subscription(session, url)
            lines = [line.strip() for line in content.splitlines() if line.strip()]
            stats["lines"] = len(lines)

            for line in lines:
                if not is_valid_config(line):
                    stats["invalid"] += 1
                    continue
                stats["valid"] += 1
                key = fingerprint(line)
                if key in seen:
                    stats["duplicates"] += 1
                    continue
                seen.add(key)
                all_configs.append(line)
                stats["added"] += 1

            print(
                f"[{index}/{len(urls)}] OK | "
                f"خطوط دریافت‌شده: {stats['lines']} | "
                f"معتبر: {stats['valid']} | جدید: {stats['added']} | "
                f"تکراری: {stats['duplicates']} | نامعتبر: {stats['invalid']} | "
                f"منبع: {url[:75]}"
            )
        except requests.RequestException as exc:
            totals["errors"] += 1
            print(f"[{index}/{len(urls)}] ERROR | دریافت منبع ناموفق: {url[:75]} | {exc}")
        except Exception as exc:
            totals["errors"] += 1
            print(f"[{index}/{len(urls)}] ERROR | پردازش منبع ناموفق: {url[:75]} | {exc}")

        totals["downloaded_lines"] += stats["lines"]

    ranked = real_delay_rank(all_configs)
    final_configs = [
        rename_with_delay(config, rank, delay)
        for rank, (delay, config) in enumerate(ranked, 1)
    ]
    print("\n========== گزارش نهایی JAVIDSUB ==========")
    print(f"تعداد منابع: {len(urls)}")
    print(f"مجموع خطوط غیرخالی دریافت‌شده: {totals['downloaded_lines']}")
    print("اعتبارسنجی کانفیگ‌ها: فعال")
    print("حذف موارد تکراری: فعال")
    print(f"خطاهای دریافت/پردازش منبع: {totals['errors']}")
    print(f"تعداد کانفیگ‌های سریع خروجی: {len(final_configs)}")
    print("===========================================\n")

    if not final_configs:
        print("ERROR: هیچ کانفیگی تست Real Delay را پاس نکرد؛ خروجی قبلی حفظ می‌شود.")
        raise SystemExit(1)

    output_path = "JAVIDSUB.txt"
    with open(output_path, "w", encoding="utf-8", newline="\n") as output:
        output.write("\n".join(final_configs) + "\n")

    print(f"فایل {output_path} با {len(final_configs)} کانفیگ تست‌شده ذخیره شد.")


if __name__ == "__main__":
    fetch_and_process_subs()
