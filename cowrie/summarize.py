#!/usr/bin/env python3
"""Summarize one day of Cowrie JSON logs.

Usage: summarize.py <cowrie.json> [YYYY-MM-DD JST date, default: yesterday JST]
Reads cowrie.json (JSON lines), filters events whose timestamp falls on
the target date in Asia/Tokyo, prints a compact Japanese-ready summary
as JSON on stdout for the reporting cron to format.
"""
import sys, json, collections
from datetime import datetime, timedelta, timezone

JST = timezone(timedelta(hours=9))


def _text(value):
    return value if isinstance(value, str) else ""


def _cred_part(event, key):
    if key not in event:
        return "?"
    value = event[key]
    return value if isinstance(value, str) else str(value)


def summarize_stream(stream, target):
    ips = collections.Counter()
    pairs = collections.Counter()
    commands = collections.Counter()
    downloads = []
    sessions = set()
    connects = 0
    logins_ok = 0
    logins_ng = 0

    for line in stream:
        line = line.strip()
        if not line:
            continue
        try:
            e = json.loads(line)
        except Exception:
            continue
        if not isinstance(e, dict):
            continue
        ts = e.get("timestamp")
        if not isinstance(ts, str):
            continue
        # cowrie timestamps are UTC ISO; convert to JST date
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            day = dt.astimezone(JST).strftime("%Y-%m-%d")
        except (ValueError, OverflowError):
            continue
        if day != target:
            continue
        ev = _text(e.get("eventid"))
        ip = _text(e.get("src_ip"))
        if ip:
            ips[ip] += 1
        session = _text(e.get("session"))
        if session:
            sessions.add(session)
        if ev == "cowrie.session.connect":
            connects += 1
        elif ev in ("cowrie.login.success", "cowrie.login.failed"):
            u = _cred_part(e, "username")
            p = _cred_part(e, "password")
            pairs[(u, p)] += 1
            if ev == "cowrie.login.success":
                logins_ok += 1
            else:
                logins_ng += 1
        elif ev == "cowrie.command.input":
            cmd = _text(e.get("input")).strip()
            if cmd:
                commands[cmd.split()[0]] += 1
        elif ev == "cowrie.session.file_download":
            downloads.append({
                "url": _text(e.get("url")),
                "ip": ip,
            })

    return {
        "date": target,
        "connects": connects,
        "unique_ips": len(ips),
        "top_ips": ips.most_common(10),
        "sessions": len(sessions),
        "login_success": logins_ok,
        "login_failed": logins_ng,
        "top_credentials": [[f"{u}/{p}", c] for (u, p), c in pairs.most_common(10)],
        "top_commands": commands.most_common(15),
        "downloads": downloads[:20],
    }


def main():
    path = sys.argv[1]
    if len(sys.argv) > 2:
        target = sys.argv[2]
    else:
        target = (datetime.now(JST) - timedelta(days=1)).strftime("%Y-%m-%d")

    with open(path, encoding="utf-8", errors="replace") as f:
        out = summarize_stream(f, target)
    print(json.dumps(out, ensure_ascii=False, indent=1))

if __name__ == "__main__":
    main()
