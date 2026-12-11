"""Эксперимент: серия повторных сканирований эфира в одной точке.

Цель — получить устойчивую выборку сетей (одно сканирование может пропустить
слабые точки доступа) и оценить, насколько стабильно сети обнаруживаются.

    py experiments/scan_series.py --count 12 --interval 25

Результат: experiments/results/scan_series_<дата>.json (MAC-адреса замаскированы).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from wsa.report import mask_mac  # noqa: E402
from wsa.risk import assess_all  # noqa: E402
from wsa.scanner import scan_networks  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=12)
    ap.add_argument("--interval", type=float, default=25.0)
    args = ap.parse_args()

    runs = []
    for i in range(1, args.count + 1):
        t0 = time.perf_counter()
        nets = scan_networks(refresh=True)
        elapsed = time.perf_counter() - t0
        results = assess_all(nets)
        runs.append({
            "run": i,
            "time": datetime.now().isoformat(timespec="seconds"),
            "duration_s": round(elapsed, 2),
            "networks": [{
                "ssid": n.ssid, "auth": n.auth, "encryption": n.encryption, "protocol": a.protocol,
                "score": a.score, "level": a.level, "issues": len(a.issues),
                "aps": [{"bssid": mask_mac(p.bssid), "bssid_id": hash(p.bssid) & 0xFFFFFF, "signal": p.signal,
                         "channel": p.channel, "band": p.band, "radio": p.radio, "h2e": p.h2e} for p in n.aps],
            } for n, a in results],
        })
        print(f"[{i}/{args.count}] сетей: {len(nets)}, точек: {sum(len(n.aps) for n in nets)}, "
              f"время: {elapsed:.1f} с", flush=True)
        if i < args.count:
            time.sleep(args.interval)

    out = ROOT / "experiments" / "results_raw" / f"scan_series_{datetime.now():%Y%m%d_%H%M}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"count": args.count, "interval_s": args.interval, "runs": runs},
                              ensure_ascii=False, indent=2), encoding="utf-8")
    print("saved", out)


if __name__ == "__main__":
    main()
