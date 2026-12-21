import os
import json
import base64
import hashlib
import asyncio
import requests
from urllib.parse import urlparse

# ---------- تنظیمات ----------
MAX_OUTPUT = int(os.getenv("MAX_OUTPUT", "2000"))
TCP_TIMEOUT = float(os.getenv("TCP_TIMEOUT", "5.0"))
TCP_CONCURRENCY = int(os.getenv("TCP_CONCURRENCY", "200"))
VALID_PROTOCOLS = (
    "vless://", "vmess://", "trojan://", "ss://",
    "shadowsocks://", "tuic://", "hy2://",
)

# ---------- توابع کمکی پایه ----------
def decode_base64_if_needed(text: str) -> str:
    stripped = text.strip()
    if stripped.startswith(tuple(VALID_PROTOCOLS)):
        return stripped
    try:
        return _decode_b64_safe(stripped)
    except Exception:
        return text

def _decode_b64_safe(s: str) -> str:
    missing = len(s) % 4
    if missing:
        s += "=" * (4 - missing)
    return base64.b64decode(s).decode("utf-8", errors="ignore")

def _clean_host(host: str) -> str:
    if host and host.startswith("[") and host.endswith("]"):
        return host[1:-1]
    return host

def extract_ss_host_port(config: str):
    try:
        body = config.split("://", 1)[1]
        if "#" in body:
            body = body.split("#", 1)[0]
        if "@" in body:
            _, hostport = body.rsplit("@", 1)
            hostport = hostport.split("/")[0].split("?")[0]
            host, port = hostport.rsplit(":", 1)
            return _clean_host(host), int(port)
        else:
            decoded = _decode_b64_safe(body)
            if "@" in decoded:
                _, hostport = decoded.rsplit("@", 1)
                hostport = hostport.split("/")[0].split("?")[0]
                host, port = hostport.rsplit(":", 1)
                return _clean_host(host), int(port)
    except Exception:
        pass
    return None

def extract_host_port(config: str):
    try:
        if config.startswith("vmess://"):
            data = json.loads(_decode_b64_safe(config[8:].strip()))
            host = str(data.get("add", "")).strip()
            port = int(data.get("port", 0))
            if not host or not port or not data.get("id"):
                return None
            return _clean_host(host), port
        if config.startswith("ss://") or config.startswith("shadowsocks://"):
            return extract_ss_host_port(config)
        parsed = urlparse(config)
        host = parsed.hostname
        port = parsed.port
        if host and port:
            return _clean_host(host), port
    except Exception:
        pass
    return None

def is_valid_config(line: str) -> bool:
    line = line.strip()
    return (
        bool(line)
        and line.startswith(tuple(VALID_PROTOCOLS))
        and extract_host_port(line) is not None
    )

def extract_fingerprint(config: str) -> str:
    hp = extract_host_port(config)
    if not hp:
        return hashlib.md5(config.encode()).hexdigest()
    host, port = hp
    scheme = config.split("://", 1)[0]
    try:
        if config.startswith("vmess://"):
            data = json.loads(_decode_b64_safe(config[8:].strip()))
            auth = data.get("id", "")
            transport = "|".join(
                str(data.get(k, ""))
                for k in ("net", "type", "path", "host", "tls")
            )
        else:
            parsed = urlparse(config)
            auth = parsed.username or parsed.password or ""
            transport = parsed.query
        key = f"{scheme}|{host}|{port}|{auth}|{transport}"
    except Exception:
        key = config
    return hashlib.md5(key.encode()).hexdigest()

# ---------- تست TCP ----------
async def tcp_check(host: str, port: int, sem: asyncio.Semaphore) -> tuple[bool, float]:
    """برقراری اتصال TCP و برگرداندن (موفق؟, تأخیر به میلی‌ثانیه)"""
    async with sem:
        loop = asyncio.get_event_loop()
        start = loop.time()
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=TCP_TIMEOUT,
            )
            elapsed = (loop.time() - start) * 1000.0
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return True, elapsed
        except Exception:
            return False, 99999.0

def tcp_filter(configs: list[str]) -> list[str]:
    """فیلتر کردن کانفیگ‌ها بر اساس باز بودن پورت TCP، مرتب‌شده بر اساس تأخیر"""
    if not configs:
        return []

    print(f"🔌 شروع تست TCP برای {len(configs)} کانفیگ (timeout={TCP_TIMEOUT}s)...")

    async def check_all():
        sem = asyncio.Semaphore(TCP_CONCURRENCY)

        async def check_one(cfg):
            hp = extract_host_port(cfg)
            if not hp:
                return cfg, False, 99999.0
            ok, ping = await tcp_check(hp[0], hp[1], sem)
            return cfg, ok, ping

        tasks = [check_one(c) for c in configs]
        results = await asyncio.gather(*tasks)

        working = [(cfg, ping) for cfg, ok, ping in results if ok]
        working.sort(key=lambda x: x[1])
        return working

    working = asyncio.run(check_all())

    print(f"✅ کانفیگ‌های با پورت باز TCP: {len(working)} از {len(configs)}")
    if working:
        print(f"   ⚡ سریع‌ترین تأخیر: {working[0][1]:.0f} ms")
        print(f"   🐢 کندترین تأخیر:  {working[-1][1]:.0f} ms")

    return [cfg for cfg, _ in working]

# ---------- منطق اصلی ----------
def fetch_and_process_subs():
    raw_subs = os.getenv("MY_SUBS_LIST", "")
    if not raw_subs:
        print("❌ متغیر MY_SUBS_LIST خالی است. هیچ لینکی یافت نشد.")
        return

    sub_urls = [
        u.strip()
        for u in raw_subs.replace(",", "\n").splitlines()
        if u.strip()
    ]

    print(f"📥 تعداد ساب‌های ورودی: {len(sub_urls)}")

    unique_configs = {}

    for idx, url in enumerate(sub_urls, 1):
        try:
            resp = requests.get(url, timeout=25)
            resp.raise_for_status()

            decoded = decode_base64_if_needed(resp.text.strip())
            added = 0

            for line in decoded.splitlines():
                line = line.strip()
                if not is_valid_config(line):
                    continue
                fp = extract_fingerprint(line)
                if fp not in unique_configs:
                    unique_configs[fp] = line
                    added += 1

            print(f"  [{idx}/{len(sub_urls)}] ✅ {added} کانفیگ جدید از {url[:60]}...")
        except Exception as e:
            print(f"  [{idx}/{len(sub_urls)}] ❌ خطا در دریافت {url[:60]}... -> {e}")

    final_list = list(unique_configs.values())
    print(f"\n📊 کل کانفیگ‌های یکتا: {len(final_list)}")

    if not final_list:
        print("⚠️ هیچ کانفیگ معتبری پیدا نشد. فایلی ساخته نمی‌شود.")
        return

    # 🔌 تست TCP: فقط کانفیگ‌هایی که پورت‌شون بازه نگه داشته می‌شن
    tcp_alive = tcp_filter(final_list)

    if tcp_alive:
        final_list = tcp_alive
    else:
        print("⚠️ هیچ کانفیگی تست TCP رو پاس نکرد! خروجی خالی خواهد بود.")

    # محدود کردن به MAX_OUTPUT
    if len(final_list) > MAX_OUTPUT:
        final_list = final_list[:MAX_OUTPUT]

    # فیلتر نهایی
    final_list = [c for c in final_list if isinstance(c, str) and c.strip()]

    # پاک‌سازی فایل‌های قدیمی JAVIDSUB
    for f in os.listdir("."):
        if f.startswith("JAVIDSUB") and f.endswith(".txt"):
            try:
                os.remove(f)
            except Exception:
                pass

    # ذخیره خروجی
    with open("JAVIDSUB.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(final_list))

    print(f"\n🎉 فایل JAVIDSUB.txt با {len(final_list)} کانفیگ ذخیره شد.")


if __name__ == "__main__":
    fetch_and_process_subs()
