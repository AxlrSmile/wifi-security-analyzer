"""Эксперименты E2 и E3: полнота одного сканирования при разных способах чтения и пассивное определение PMF/WPS.

Для каждой серии (пауза p = 4, 8, 12 с) выполняется N сканирований. В каждом:
  1) WlanScan и ожидание уведомления wlan_notification_acm_scan_complete (время фиксируется);
  2) снимок списка BSS через WlanGetNetworkBssList сразу после уведомления («api_event»);
  3) через p секунд после запуска — снимок netsh wlan show networks mode=bssid («netsh») и повторный
     снимок API («api_pause») для сравнения в один и тот же момент.
BSSID хранятся как солёный хэш (соль не сохраняется), SSID — как есть (анонимизируются при публикации).

    py experiments/method_comparison.py --scans 12 --interval 20 --pauses 4 8 12
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from wsa import netsh  # noqa: E402
from wsa.report import mask_mac  # noqa: E402
from wsa.scanner import current_connection, parse_networks  # noqa: E402
from wsa.wlanapi import WlanClient  # noqa: E402

SALT = os.urandom(16)


def hid(mac: str) -> str:
    return hashlib.sha256(SALT + mac.lower().encode()).hexdigest()[:12]


def api_snapshot(client, own):
    out = []
    for e in client.bss_list():
        out.append({"id": hid(e.bssid), "oui": mask_mac(e.bssid), "own": e.bssid.lower() == own, "ssid": e.ssid,
                    "auth": e.auth, "enc": e.encryption, "ch": e.channel, "band": e.band, "radio": e.radio,
                    "q": e.quality, "rssi": e.rssi, "pmf": e.ie.pmf, "wps": e.ie.wps, "h2e": e.ie.h2e,
                    "akm": e.ie.akm})
    return out


def netsh_snapshot(own):
    text = netsh.run("netsh wlan show networks mode=bssid")
    out = []
    for n in parse_networks(text):
        for ap in n.aps:
            out.append({"id": hid(ap.bssid), "own": ap.bssid.lower() == own, "ssid": n.ssid, "auth": n.auth,
                        "enc": n.encryption, "ch": ap.channel, "q": ap.signal})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scans", type=int, default=12)
    ap.add_argument("--interval", type=float, default=20)
    ap.add_argument("--pauses", type=float, nargs="+", default=[4, 8, 12])
    args = ap.parse_args()
    iface = current_connection()
    own = (iface.bssid or "").lower() if iface else ""
    result = {"started": datetime.now().isoformat(timespec="seconds"), "scans": args.scans,
              "interval_s": args.interval, "own_channel": iface.channel if iface else None,
              "own_band": iface.band if iface else None, "series": []}
    with WlanClient() as client:
        for p in args.pauses:
            series = {"pause_s": p, "runs": []}
            for i in range(1, args.scans + 1):
                t0 = time.perf_counter()
                done = client.scan(timeout=10)
                api_event = api_snapshot(client, own)
                rest = p - (time.perf_counter() - t0)
                if rest > 0:
                    time.sleep(rest)
                ns = netsh_snapshot(own)
                api_pause = api_snapshot(client, own)
                series["runs"].append({"run": i, "time": datetime.now().isoformat(timespec="seconds"),
                                       "scan_complete_s": done, "api_event": api_event, "netsh": ns,
                                       "api_pause": api_pause})
                print(f"pause {p:>4} s  [{i:2}/{args.scans}] complete={done}  api={len(api_event)}  "
                      f"netsh={len(ns)}  api@pause={len(api_pause)}", flush=True)
                if i < args.scans:
                    time.sleep(args.interval)
            result["series"].append(series)
    result["finished"] = datetime.now().isoformat(timespec="seconds")
    out = ROOT / "experiments" / "results_raw" / f"method_comparison_{datetime.now():%Y%m%d_%H%M}.json"
    out.write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    print("saved", out)


if __name__ == "__main__":
    main()
