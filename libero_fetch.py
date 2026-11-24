#!/usr/bin/env python3
"""
LiberoVPN (com.liberovpn.android) — register → free trial → VLESS URIs.

Critical step (without it UUID is null and nodes reject the client):
  POST /v1/billing/checkout  {"plan_slug":"premium","payment_method":"trial"}

Sources of URIs after trial:
  1) POST /v1/user/devices/happ-link  → base64 subscription (recommended)
  2) GET  /v1/connect?country=XX      → build Reality / CDN URI

Usage:
  python3 libero_fetch.py -o ./libero_out
  python3 libero_fetch.py --email you@mail.com --password secret -o ./libero_out
  python3 libero_fetch.py --country NL -o ./libero_out
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
import uuid
from pathlib import Path
from urllib.parse import quote, urlencode

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

BASES = [
    "https://d.liberovpn.com/api",
    "https://b.liberovpn.com/api",
]
UA = "LiberoVPN/Android"


def headers(token: str | None = None) -> dict:
    h = {
        "User-Agent": UA,
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-Platform": "android",
        "X-App-Version": "1.0.0",
    }
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def pick_base(timeout: int = 15) -> str:
    for b in BASES:
        try:
            r = requests.get(b + "/v1/countries", headers=headers(), timeout=timeout)
            if r.status_code in (200, 401, 403):
                return b
        except Exception:
            continue
    return BASES[0]


def auth(base: str, email: str, password: str, device_id: str, device_name: str) -> str:
    body = {
        "email": email,
        "password": password,
        "device_name": device_name,
        "device_id": device_id,
    }
    r = requests.post(base + "/v1/auth/register", json=body, headers=headers(), timeout=30)
    data = r.json()
    if not data.get("ok"):
        r = requests.post(base + "/v1/auth/login", json=body, headers=headers(), timeout=30)
        data = r.json()
    if not data.get("ok"):
        raise SystemExit(f"auth failed: {data}")
    tok = (data.get("data") or {}).get("token")
    if not tok:
        raise SystemExit(f"no token: {data}")
    return tok


def start_trial(base: str, token: str) -> dict:
    """Activate 1-day free trial. Required — without it vless_uuid stays null."""
    r = requests.post(
        base + "/v1/billing/checkout",
        json={"plan_slug": "premium", "payment_method": "trial"},
        headers=headers(token),
        timeout=30,
    )
    data = r.json()
    return {"http": r.status_code, "body": data}


def user_status(base: str, token: str) -> dict:
    return (requests.get(base + "/v1/user/status", headers=headers(token), timeout=20).json().get("data") or {})


def user_profile(base: str, token: str) -> dict:
    return (requests.get(base + "/v1/user/profile", headers=headers(token), timeout=20).json().get("data") or {})


def fetch_happ_uris(base: str, token: str) -> tuple[str | None, list[str]]:
    r = requests.post(
        base + "/v1/user/devices/happ-link",
        json={},
        headers=headers(token),
        timeout=30,
    )
    url = (r.json().get("data") or {}).get("url")
    if not url:
        return None, []
    sub = requests.get(url, headers={"User-Agent": "Happ/1.0"}, timeout=30).text.strip()
    pad = "=" * ((4 - len(sub) % 4) % 4)
    try:
        text = base64.b64decode(sub + pad).decode("utf-8", "replace")
    except Exception:
        return url, []
    uris = [ln.strip() for ln in text.splitlines() if ln.strip().startswith(("vless://", "vmess://", "trojan://", "ss://", "hysteria"))]
    return url, uris


def build_uri_from_connect(data: dict, port: int = 443) -> list[str]:
    uris: list[str] = []
    country = data.get("country") or "?"
    vless_uuid = data.get("vless_uuid")
    fp = data.get("fingerprint") or "chrome"
    if not vless_uuid:
        return uris
    for s in data.get("servers") or []:
        host = s.get("hostname")
        vc = s.get("vless_config") or {}
        cdn = s.get("cdn") or {}
        pbk = vc.get("public_key")
        sid = vc.get("short_id") or ""
        sni = vc.get("sni") or ""
        if host and pbk:
            # Match XrayConfigBuilder: flow=xtls-rprx-vision, network=tcp, reality
            q = urlencode(
                {
                    "encryption": "none",
                    "flow": "xtls-rprx-vision",
                    "security": "reality",
                    "sni": sni,
                    "fp": fp,
                    "pbk": pbk,
                    "sid": sid,
                    "type": "tcp",
                }
            )
            uris.append(f"vless://{vless_uuid}@{host}:{port}?{q}#{quote(f'Libero-{country}-direct')}")
        if cdn.get("hostname") and pbk:
            # Happ uses TLS (not Reality) for CDN xhttp
            q = urlencode(
                {
                    "encryption": "none",
                    "security": "tls",
                    "sni": cdn.get("hostname"),
                    "fp": fp,
                    "type": cdn.get("transport") or "xhttp",
                    "host": cdn.get("hostname"),
                    "path": cdn.get("path") or "/",
                    "mode": cdn.get("mode") or "auto",
                }
            )
            cport = cdn.get("port") or 443
            uris.append(
                f"vless://{vless_uuid}@{cdn['hostname']}:{cport}?{q}#{quote(f'Libero-{country}-cdn')}"
            )
    return uris


def main() -> int:
    ap = argparse.ArgumentParser(description="LiberoVPN: register + trial + VLESS URIs")
    ap.add_argument("-o", "--out", default="./libero_out")
    ap.add_argument("--email", default=None)
    ap.add_argument("--password", default="TestPass123!")
    ap.add_argument("--device-name", default="realme RMX3709")
    ap.add_argument("--base", default=None)
    ap.add_argument("--country", default=None, help="Only this country via /v1/connect (e.g. NL). Default: all via Happ")
    ap.add_argument("--skip-trial", action="store_true", help="Skip checkout (account already has plan)")
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    base = args.base or pick_base()
    print(f"[*] API base: {base}")

    email = args.email or f"lv{uuid.uuid4().hex[:10]}@gmail.com"
    device_id = str(uuid.uuid4())
    print(f"[*] auth {email}")
    token = auth(base, email, args.password, device_id, args.device_name)
    print(f"[+] token {token[:24]}…")

    account = {
        "email": email,
        "password": args.password,
        "device_id": device_id,
        "device_name": args.device_name,
        "token": token,
        "base": base,
    }

    if not args.skip_trial:
        print("[*] POST /v1/billing/checkout  plan_slug=premium payment_method=trial")
        tr = start_trial(base, token)
        print(f"    http={tr['http']} body={json.dumps(tr['body'], ensure_ascii=False)[:180]}")
        if tr["http"] != 200 or not (tr["body"] or {}).get("ok"):
            err = (tr["body"] or {}).get("error") or tr["body"]
            print(f"[!] trial failed: {err}")
            print("    (if already used: pass --skip-trial or use a fresh email)")
    else:
        print("[*] skip trial")

    st = user_status(base, token)
    prof = user_profile(base, token)
    print(f"[*] status is_premium={st.get('is_premium')} expires={st.get('plan_expires_at')} left={st.get('plan_time_left')}")
    print(f"[*] profile vless_uuid={prof.get('vless_uuid')} plan={prof.get('plan')}")
    account["status"] = st
    account["profile"] = prof
    (out / "account.json").write_text(json.dumps(account, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if not prof.get("vless_uuid") and not st.get("is_premium"):
        print("[!] no vless_uuid / not premium — nodes will reject. Activate trial first.")
        return 3

    all_uris: list[str] = []

    # 1) Happ subscription (canonical list used by the app ecosystem)
    print("[*] POST /v1/user/devices/happ-link")
    happ_url, happ_uris = fetch_happ_uris(base, token)
    if happ_url:
        print(f"    {happ_url}")
        (out / "happ_url.txt").write_text(happ_url + "\n", encoding="utf-8")
    if happ_uris:
        print(f"[+] Happ: {len(happ_uris)} URI(s)")
        all_uris.extend(happ_uris)
        (out / "happ_uris.txt").write_text("\n".join(happ_uris) + "\n", encoding="utf-8")
    else:
        print("[!] Happ empty or expired")

    # 2) Optional: single-country /v1/connect rebuild
    countries: list[str]
    if args.country:
        countries = [args.country.upper()]
    else:
        rc = requests.get(base + "/v1/countries", headers=headers(token), timeout=20)
        countries = [
            c["country"]
            for c in ((rc.json().get("data") or {}).get("countries") or [])
            if c.get("country") and not c.get("is_premium")
        ]

    connect_dump = []
    built: list[str] = []
    for code in countries:
        rr = requests.get(base + "/v1/connect", params={"country": code}, headers=headers(token), timeout=30)
        data = (rr.json().get("data") or {}) if rr.status_code == 200 else {}
        connect_dump.append({"country": code, "http": rr.status_code, "data": data})
        uris = build_uri_from_connect(data)
        print(f"  connect {code}: {len(uris)} URI(s)")
        built.extend(uris)

    if built:
        (out / "connect_uris.txt").write_text("\n".join(built) + "\n", encoding="utf-8")
        (out / "connect.json").write_text(json.dumps(connect_dump, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        # Prefer Happ list when present; still merge unique
        for u in built:
            if u not in all_uris:
                all_uris.append(u)

    # Prefer Happ order if available
    final = happ_uris if happ_uris else all_uris
    if args.country and happ_uris:
        # filter happ by country hint in fragment or host from connect
        hosts = set()
        for item in connect_dump:
            for s in (item.get("data") or {}).get("servers") or []:
                if s.get("hostname"):
                    hosts.add(s["hostname"])
                cdn = s.get("cdn") or {}
                if cdn.get("hostname"):
                    hosts.add(cdn["hostname"])
        filtered = [u for u in happ_uris if any(h in u for h in hosts)] or [
            u for u in happ_uris if args.country.upper() in u.upper()
        ]
        if filtered:
            final = filtered

    (out / "uris.txt").write_text("\n".join(final) + ("\n" if final else ""), encoding="utf-8")
    print(f"[+] {len(final)} URI(s) → {out / 'uris.txt'}")
    for u in final:
        print(f"  {u}")
    return 0 if final else 2


if __name__ == "__main__":
    sys.exit(main())
