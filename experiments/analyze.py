"""Единый анализ всех экспериментов → experiments/results/final_results.json.

Все числа в пояснительной записке, статье и презентации берутся из этого файла (подстановкой),
поэтому таблицы, рисунки и текст не могут разойтись.

    py experiments/analyze.py
"""
from __future__ import annotations

import csv
import json
import math
import re
import statistics as st
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "experiments"))

from password_validation import pearson, ranks, spearman  # noqa: E402
from wsa.risk import DEFAULT_NAME_RE, assess_all, detect_protocol  # noqa: E402
from wsa.scanner import AccessPoint, Network, best_24_channel  # noqa: E402

RES = ROOT / "experiments" / "results"


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return round(100 * max(0, c - h), 1), round(100 * min(1, c + h), 1)


def mann_whitney_p(a, b):
    """Двусторонний p (нормальное приближение с поправкой на связи)."""
    allv = a + b
    r = ranks(allv)
    n1, n2 = len(a), len(b)
    r1 = sum(r[:n1])
    u = r1 - n1 * (n1 + 1) / 2
    mu = n1 * n2 / 2
    ties = Counter(allv)
    n = n1 + n2
    sigma = math.sqrt(n1 * n2 / 12 * ((n + 1) - sum(t ** 3 - t for t in ties.values()) / (n * (n - 1))))
    z = (u - mu) / sigma if sigma else 0
    return round(math.erfc(abs(z) / math.sqrt(2)), 5)


# ======================================================================== основной эксперимент (API)
def load_main():
    path = sorted(RES.glob("method_comparison_*.json"))[-1]
    return path, json.loads(path.read_text(encoding="utf-8"))


def all_scans(data):
    for s in data["series"]:
        for r in s["runs"]:
            yield s["pause_s"], r


def field_stats(data):
    bss = {}          # id -> агрегат
    seen = defaultdict(set)
    n_scans = 0
    for pause, r in all_scans(data):
        n_scans += 1
        key = (pause, r["run"])
        for snap in ("api_event", "api_pause"):
            for e in r[snap]:
                b = bss.setdefault(e["id"], {**e, "q_list": []})
                b["q_list"].append(e["q"])
                seen[e["id"]].add(key)
    # сети: видимые по (SSID, auth, enc), скрытые — по BSSID
    nets = {}
    for i, b in bss.items():
        k = (b["ssid"], b["auth"], b["enc"]) if b["ssid"] else ("", i)
        nets.setdefault(k, []).append(b)
    networks = []
    for k, aps in nets.items():
        ssid = aps[0]["ssid"]
        n = Network(ssid=ssid, auth=aps[0]["auth"], encryption=aps[0]["enc"],
                    aps=[AccessPoint(a["id"], round(st.mean(a["q_list"])), radio=a["radio"], band=a["band"],
                                     channel=a["ch"], h2e="" if a["h2e"] is None else ("Supported" if a["h2e"] else "Not supported"),
                                     pmf=a["pmf"], wps=a["wps"]) for a in aps])
        networks.append(n)
    results = assess_all(networks)
    total = len(results)
    proto = Counter(a.protocol for _, a in results)
    levels = Counter(a.level for _, a in results)
    own_ids = {i for i, b in bss.items() if b["own"]}
    own_net = next((n for n, _ in results if any(ap.bssid in own_ids for ap in n.aps)), None)

    def frac(k):
        lo, hi = wilson(k, total)
        return {"k": k, "n": total, "pct": round(100 * k / total, 1) if total else 0, "lo": lo, "hi": hi}

    aps = list(bss.values())
    rsn_aps = [b for b in aps if b["pmf"]]
    ch24 = Counter(b["ch"] for b in aps if b["ch"] and b["ch"] <= 14)
    ch5 = Counter(b["ch"] for b in aps if b["ch"] and b["ch"] > 14)
    n24 = sum(ch24.values())
    std24 = sum(v for c, v in ch24.items() if c in (1, 6, 11))
    table = []
    for n, a in results:
        table.append({"ssid": n.ssid, "hidden": n.hidden, "protocol": a.protocol, "score": a.score, "level": a.level,
                      "aps": len(n.aps), "channels": n.channels, "radios": n.radios,
                      "signal": round(st.mean(ap.signal for ap in n.aps), 1),
                      "seen": max(len(seen[ap.bssid]) for ap in n.aps), "wps": n.wps, "pmf": n.pmf,
                      "default_name": bool(n.ssid and DEFAULT_NAME_RE.match(n.ssid)),
                      "own": n is own_net})
    # частота обнаружения и сигнал (по BSSID, API в момент уведомления)
    det = {i: sum(1 for _, r in all_scans(data) if any(e["id"] == i for e in r["api_event"])) for i in bss}
    sig = {i: st.mean(b["q_list"]) for i, b in bss.items()}
    ids = list(bss)
    rho, p_rho = spearman([det[i] for i in ids], [sig[i] for i in ids])
    stable = [sig[i] for i in ids if det[i] >= n_scans / 2]
    rare = [sig[i] for i in ids if det[i] < n_scans / 2]
    return {
        "scans_total": n_scans,
        "unique_bssids": len(bss), "unique_networks": total,
        "hidden_bssids": sum(1 for b in aps if not b["ssid"]),
        "bssids_24": n24, "bssids_5": sum(ch5.values()),
        "protocols": {k: frac(v) for k, v in proto.most_common()},
        "wpa3_any": frac(proto.get("wpa3-sae", 0) + proto.get("wpa3-ent", 0) + proto.get("wpa2-wpa3", 0)),
        "legacy": frac(proto.get("wep", 0) + proto.get("wpa", 0) + proto.get("wpa2-tkip", 0)),
        "levels": {k: levels.get(k, 0) for k in ("critical", "high", "medium", "low")},
        "radios_ax": sum(1 for t in table if "802.11ax" in t["radios"]),
        "default_names": sum(1 for t in table if t["default_name"]),
        "wps_networks": frac(sum(1 for t in table if t["wps"])),
        "wps_bssids": sum(1 for b in aps if b["wps"]), "rsn_bssids": len(rsn_aps),
        "pmf": {lvl: sum(1 for b in rsn_aps if b["pmf"] == lvl) for lvl in ("none", "capable", "required")},
        "pmf_none_pct": round(100 * sum(1 for b in rsn_aps if b["pmf"] == "none") / len(rsn_aps), 1) if rsn_aps else 0,
        "mixed_tkip_bssids": sum(1 for b in aps if "TKIP" in (b["enc"] or "") and "CCMP" in (b["enc"] or "")),
        "ch24": dict(sorted(ch24.items())), "ch5": dict(sorted(ch5.items())),
        "overlap_24": {"k": n24 - std24, "n": n24, "pct": round(100 * (n24 - std24) / n24, 1) if n24 else 0},
        "score_values": dict(sorted(Counter(t["score"] for t in table).items())),
        "own": next((t for t in table if t["own"]), None),
        "own_family": [t for t in table if own_net is not None and own_net.ssid and t["ssid"].startswith(own_net.ssid)],
        "det_signal": {"spearman": round(rho, 2), "p": round(p_rho, 4), "stable_n": len(stable), "rare_n": len(rare),
                       "stable_signal": round(st.mean(stable), 1) if stable else None,
                       "rare_signal": round(st.mean(rare), 1) if rare else None,
                       "mw_p": mann_whitney_p(stable, rare) if stable and rare else None},
        "table": table,
    }


def e2_completeness(data):
    """Доля «стабильных» BSSID (найдены ≥ 50 % сканов серии любым способом), найденная за один скан."""
    out = []
    for s in data["series"]:
        runs = s["runs"]
        n = len(runs)
        cnt = Counter()
        for r in runs:
            ids = {e["id"] for snap in ("api_event", "api_pause", "netsh") for e in r[snap]}
            cnt.update(ids)
        union = set(cnt)
        stable = {i for i, c in cnt.items() if c >= n / 2}
        row = {"pause_s": s["pause_s"], "scans": n, "union": len(union), "stable": len(stable),
               "complete_s": [r["scan_complete_s"] for r in runs if r["scan_complete_s"] is not None]}
        for method in ("api_event", "api_pause", "netsh"):
            per = [len({e["id"] for e in r[method]} & stable) / len(stable) for r in runs] if stable else [0]
            per_all = [len({e["id"] for e in r[method]}) / len(union) for r in runs]
            row[method] = {"stable_mean": round(100 * st.mean(per), 1), "stable_min": round(100 * min(per), 1),
                           "union_mean": round(100 * st.mean(per_all), 1),
                           "count_mean": round(st.mean(len(r[method]) for r in runs), 1)}
        out.append(row)
    comp = [c for row in out for c in row["complete_s"]]
    return {"series": out, "scan_complete_mean": round(st.mean(comp), 2) if comp else None,
            "scan_complete_max": round(max(comp), 2) if comp else None,
            "scan_complete_n": len(comp)}


def e1_channels(data):
    rows = []
    own_ch = data.get("own_channel")
    for pause, r in all_scans(data):
        nets = [Network(ssid=e["ssid"], aps=[AccessPoint(e["id"], e["q"], channel=e["ch"])]) for e in r["api_event"]]
        own = {e["id"] for e in r["api_event"] if e["own"]}
        _, w_with = best_24_channel(nets)
        best, w = best_24_channel(nets, exclude=own)
        rows.append({"with_own": w_with, "without_own": w, "best": best})
    best_counts = Counter(r["best"] for r in rows)
    mean = {c: round(st.mean(r["without_own"][c] for r in rows), 2) for c in (1, 6, 11)}
    sd = {c: round(st.stdev(r["without_own"][c] for r in rows), 2) for c in (1, 6, 11)}
    mean_with = {c: round(st.mean(r["with_own"][c] for r in rows), 2) for c in (1, 6, 11)}
    top, freq = best_counts.most_common(1)[0]
    ordered = sorted(mean, key=mean.get)
    gap = round(mean[ordered[1]] - mean[ordered[0]], 2)
    gain_vs_own = round(mean[own_ch] - mean[ordered[0]], 2) if own_ch in mean else None
    go = freq >= 0.75 * len(rows) and gap > max(sd.values())
    e1_channels.rows = rows
    return {"scans": len(rows), "own_channel": own_ch, "best_counts": {str(k): v for k, v in best_counts.items()},
            "top": top, "top_share": round(100 * freq / len(rows), 1), "mean": mean, "sd": sd, "mean_with_own": mean_with,
            "gap": gap, "gain_vs_own": gain_vs_own, "go": go}


# ======================================================================== пилотная серия (netsh)
def pilot(own_ssid: str | None):
    path = sorted(RES.glob("scan_series_*.json"))[0]
    d = json.loads(path.read_text(encoding="utf-8"))
    runs = d["runs"]
    per_n = [len(r["networks"]) for r in runs]
    per_ap = [sum(len(n["aps"]) for n in r["networks"]) for r in runs]
    ids = Counter()
    for r in runs:
        ids.update({a["bssid_id"] for n in r["networks"] for a in n["aps"]})
    stable = {i for i, c in ids.items() if c >= len(runs) / 2}
    comp = [len({a["bssid_id"] for n in r["networks"] for a in n["aps"]} & stable) / len(stable) for r in runs]
    grouped = sum(1 for r in runs for n in r["networks"] if not n["ssid"] and len(n["aps"]) > 1)
    # E1 на пилоте: своя сеть — SSID подключённой сети из основного эксперимента (пилот не хранит флаг own)
    best_wo = []
    for r in runs:
        nets = [Network(ssid=n["ssid"], aps=[AccessPoint(str(a["bssid_id"]), a["signal"], channel=a["channel"])
                                             for a in n["aps"]]) for n in r["networks"]]
        own = {str(a["bssid_id"]) for n in r["networks"] if own_ssid and n["ssid"] == own_ssid for a in n["aps"]}
        best_wo.append(best_24_channel(nets, exclude=own)[0])
    return {"file": path.name, "first": runs[0]["time"], "last": runs[-1]["time"], "scans": len(runs),
            "interval_s": d["interval_s"],
            "networks_mean": round(st.mean(per_n), 1), "networks_sd": round(st.stdev(per_n), 1),
            "aps_mean": round(st.mean(per_ap), 1), "aps_sd": round(st.stdev(per_ap), 1),
            "unique_bssids": len(ids), "stable_bssids": len(stable),
            "stable_completeness": round(100 * st.mean(comp), 1),
            "union_completeness": round(100 * st.mean(per_ap) / len(ids), 1),
            "hidden_grouped_entries": grouped,
            "e1_best_without_own": dict(Counter(best_wo))}


def passwords():
    rows = list(csv.DictReader((RES / "password_experiment.csv").open(encoding="utf-8-sig"), delimiter=";"))
    # v1 — первая версия оценщика (до доработки), dev — текущая версия на том же наборе (seed 2026),
    # holdout — текущая версия на новом наборе (seed 2027), который не использовался при доработке
    val = json.loads((RES / "password_validation_dev.json").read_text(encoding="utf-8"))
    val_v1 = json.loads((RES / "password_validation_v1.json").read_text(encoding="utf-8"))
    val_ho = json.loads((RES / "password_validation_holdout.json").read_text(encoding="utf-8"))
    vrows = list(csv.DictReader((RES / "password_validation_dev.csv").open(encoding="utf-8-sig"), delimiter=";"))
    v1rows = {r["password"]: r for r in csv.DictReader((RES / "password_validation_v1.csv").open(encoding="utf-8-sig"),
                                                         delimiter=";")}
    zx = {r["password"]: float(r["zxcvbn_bits"]) for r in vrows}
    for r in rows:
        r["zxcvbn_bits"] = zx.get(r["example"])
    worst = sorted(vrows, key=lambda r: -float(r["diff"]))[:3]
    fixed = [{"password": r["password"], "category": r["category"], "v1": float(v1rows[r["password"]]["ours_bits"]),
              "v2": float(r["ours_bits"]), "zxcvbn": float(r["zxcvbn_bits"])}
             for r in vrows if r["password"] in v1rows
             and abs(float(v1rows[r["password"]]["ours_bits"]) - float(r["ours_bits"])) >= 5]
    return {"rows": rows, "validation": val, "validation_v1": val_v1, "validation_holdout": val_ho,
            "changed": sorted(fixed, key=lambda x: x["v2"] - x["v1"])[:6], "changed_n": len(fixed),
            "worst_over": [{"password": r["password"], "category": r["category"], "ours": r["ours_bits"],
                            "zxcvbn": r["zxcvbn_bits"]} for r in worst]}


def tests():
    log = (RES / "pytest_log.txt").read_text(encoding="utf-8")
    per = Counter(m.group(1) for m in re.finditer(r"^tests/(\w+\.py)::.* PASSED", log, re.M))
    failed = len(re.findall(r" FAILED", log))
    m = re.search(r"(\d+) passed in ([\d.]+)s", log)
    return {"per_file": dict(per), "total": sum(per.values()), "failed": failed,
            "seconds": float(m.group(2)) if m else None}


def code_lines():
    def n(p):
        return len(p.read_text(encoding="utf-8").splitlines())
    core = sum(n(p) for p in (ROOT / "wsa").glob("*.py")) + n(ROOT / "main.py")
    return {"core": core, "tests": sum(n(p) for p in (ROOT / "tests").glob("*.py")),
            "experiments": sum(n(p) for p in (ROOT / "experiments").glob("*.py")),
            "modules": {p.name: n(p) for p in sorted((ROOT / "wsa").glob("*.py"))}}


def main():
    path, data = load_main()
    res = {"main_file": path.name, "main_started": data["started"], "main_finished": data["finished"],
           "interval_s": data["interval_s"], "scans_per_series": data["scans"],
           "pauses": [s["pause_s"] for s in data["series"]],
           "field": (field_res := field_stats(data)), "e2": e2_completeness(data), "e1": e1_channels(data),
           "pilot": pilot((field_res.get("own") or {}).get("ssid")), "passwords": passwords(), "tests": tests(), "code": code_lines()}
    res["e1_rows"] = e1_channels.rows
    (RES / "final_results.json").write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
    brief = {k: v for k, v in res.items() if k not in ("field", "passwords", "e1_rows")}
    brief["field"] = {k: v for k, v in res["field"].items() if k != "table"}
    print(json.dumps(brief, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
