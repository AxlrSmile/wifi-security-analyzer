"""Построение рисунков и сводной статистики по результатам экспериментов.

    py experiments/make_figures.py [--series путь_к_scan_series.json]

Рисунки сохраняются в experiments/figures, сводка — experiments/results/field_summary.json.
"""
from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from wsa.risk import LEVEL_ORDER, LEVELS, PROTOCOLS, level_for  # noqa: E402

FIG = ROOT / "experiments" / "figures"
RES = ROOT / "experiments" / "results"
NAVY, CYAN, BLUE, GREY = "#0B2545", "#14B4D8", "#1557B0", "#5B6B80"
PROTO_KZ = {
    "wep": "WEP", "open": "Ашық (шифрсыз)", "wpa": "WPA (TKIP)", "wpa2-tkip": "WPA2 (TKIP)",
    "wpa2-psk": "WPA2-Personal (AES)", "owe": "Enhanced Open (OWE)", "wpa2-ent": "WPA2-Enterprise",
    "wpa3-sae": "WPA3-Personal (SAE)", "wpa3-ent": "WPA3-Enterprise", "unknown": "Анықталмаған",
}
LEVEL_KZ = {"critical": "Сыни", "high": "Жоғары", "medium": "Орташа", "low": "Төмен"}

plt.rcParams.update({"font.family": "Times New Roman", "font.size": 12, "axes.spines.top": False,
                     "axes.spines.right": False, "savefig.dpi": 200, "savefig.bbox": "tight"})


def latest_series() -> Path:
    files = sorted(RES.glob("scan_series_*.json"))
    if not files:
        raise SystemExit("Нет файлов scan_series_*.json — сначала запустите scan_series.py")
    return files[-1]


# ------------------------------------------------------------------ агрегирование
def aggregate(series: dict) -> dict:
    runs = series["runs"]
    n_runs = len(runs)
    nets: dict[tuple, dict] = {}
    aps_seen: dict[int, dict] = {}
    per_run_nets, per_run_aps, durations = [], [], []
    for run in runs:
        per_run_nets.append(len(run["networks"]))
        per_run_aps.append(sum(len(n["aps"]) for n in run["networks"]))
        durations.append(run["duration_s"])
        for n in run["networks"]:
            key = (n["ssid"], n["protocol"]) if n["ssid"] else ("", n["protocol"], n["aps"][0]["bssid_id"])
            rec = nets.setdefault(key, {"ssid": n["ssid"], "protocol": n["protocol"], "auth": n["auth"],
                                        "encryption": n["encryption"], "runs": set(), "signals": [],
                                        "scores": [], "channels": set(), "bands": set(), "radios": set(),
                                        "h2e": set()})
            rec["runs"].add(run["run"])
            rec["scores"].append(n["score"])
            for ap in n["aps"]:
                rec["signals"].append(ap["signal"])
                if ap["channel"]:
                    rec["channels"].add(ap["channel"])
                if ap["band"]:
                    rec["bands"].add(ap["band"])
                if ap["radio"]:
                    rec["radios"].add(ap["radio"])
                if ap["h2e"]:
                    rec["h2e"].add(ap["h2e"])
                a = aps_seen.setdefault(ap["bssid_id"], {"runs": set(), "channel": ap["channel"],
                                                         "signals": [], "band": ap["band"]})
                a["runs"].add(run["run"])
                a["signals"].append(ap["signal"])

    networks = []
    for rec in nets.values():
        score = max(rec["scores"])
        networks.append({
            "ssid": rec["ssid"] or "<жасырын желі>", "hidden": not rec["ssid"], "protocol": rec["protocol"],
            "auth": rec["auth"], "encryption": rec["encryption"], "seen": len(rec["runs"]),
            "detect_rate": round(len(rec["runs"]) / n_runs, 3),
            "signal_mean": round(statistics.mean(rec["signals"]), 1), "signal_max": max(rec["signals"]),
            "channels": sorted(rec["channels"]), "bands": sorted(rec["bands"]), "radios": sorted(rec["radios"]),
            "score": score, "level": level_for(score), "h2e": sorted(rec["h2e"]),
        })
    networks.sort(key=lambda r: (-r["score"], -r["signal_mean"]))

    protocols = Counter(r["protocol"] for r in networks)
    levels = Counter(r["level"] for r in networks)
    radios = Counter(max(r["radios"]) if r["radios"] else "?" for r in networks)
    ch24 = Counter()
    ch5 = Counter()
    for a in aps_seen.values():
        if a["channel"]:
            (ch24 if a["channel"] <= 14 else ch5)[a["channel"]] += 1
    stable = [r for r in networks if r["detect_rate"] >= 0.5]
    total = len(networks)
    return {
        "runs": n_runs, "interval_s": series["interval_s"],
        "first": runs[0]["time"], "last": runs[-1]["time"],
        "per_run_networks": per_run_nets, "per_run_aps": per_run_aps,
        "networks_mean": round(statistics.mean(per_run_nets), 2),
        "networks_sd": round(statistics.stdev(per_run_nets), 2) if n_runs > 1 else 0,
        "aps_mean": round(statistics.mean(per_run_aps), 2),
        "aps_sd": round(statistics.stdev(per_run_aps), 2) if n_runs > 1 else 0,
        "duration_mean": round(statistics.mean(durations), 2),
        "duration_max": round(max(durations), 2),
        "unique_networks": total, "unique_aps": len(aps_seen),
        "stable_networks": len(stable),
        "always_seen": sum(1 for r in networks if r["seen"] == n_runs),
        "seen_once": sum(1 for r in networks if r["seen"] == 1),
        "protocols": dict(protocols.most_common()),
        "levels": {l: levels.get(l, 0) for l in LEVEL_ORDER},
        "radios": dict(radios.most_common()),
        "hidden": sum(1 for r in networks if r["hidden"]),
        "default_names": sum(1 for r in networks if r["score"] > PROTOCOLS[r["protocol"]]["score"]
                             and r["protocol"] != "wpa3-sae"),
        "unsafe_pct": round(100 * (levels.get("critical", 0) + levels.get("high", 0)) / total, 1) if total else 0,
        "wpa3_pct": round(100 * (protocols.get("wpa3-sae", 0) + protocols.get("wpa3-ent", 0)) / total, 1),
        "wpa2_pct": round(100 * (protocols.get("wpa2-psk", 0) + protocols.get("wpa2-tkip", 0)) / total, 1),
        "channels_24": dict(sorted(ch24.items())), "channels_5": dict(sorted(ch5.items())),
        "detect_hist": dict(sorted(Counter(r["seen"] for r in networks).items())),
        "networks": networks,
    }


# ------------------------------------------------------------------ рисунки
def save(fig, name):
    FIG.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIG / name)
    plt.close(fig)


def fig_protocols(s):
    items = [(PROTO_KZ[p], v, p) for p, v in s["protocols"].items()]
    colors = {"wep": "#7f1d1d", "open": "#b42318", "wpa": "#d9480f", "wpa2-tkip": "#f08c00",
              "wpa2-psk": "#e0b000", "owe": "#74b816", "wpa2-ent": "#37b24d", "wpa3-sae": BLUE,
              "wpa3-ent": "#5f3dc4", "unknown": "#868e96"}
    fig, ax = plt.subplots(figsize=(7.2, 3.2))
    labels = [i[0] for i in items][::-1]
    vals = [i[1] for i in items][::-1]
    bars = ax.barh(labels, vals, color=[colors[i[2]] for i in items][::-1])
    total = sum(vals)
    for b, v in zip(bars, vals):
        ax.text(b.get_width() + 0.3, b.get_y() + b.get_height() / 2, f"{v} ({100 * v / total:.0f} %)",
                va="center")
    ax.set_xlabel("Желілер саны")
    ax.set_xlim(0, max(vals) * 1.25)
    save(fig, "fig_protocols.png")


def fig_levels(s):
    fig, ax = plt.subplots(figsize=(6, 3))
    labels = [LEVEL_KZ[l] for l in LEVEL_ORDER]
    vals = [s["levels"][l] for l in LEVEL_ORDER]
    bars = ax.bar(labels, vals, color=[LEVELS[l]["color"] for l in LEVEL_ORDER], width=0.6)
    for b, v in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.3, str(v), ha="center")
    ax.set_ylabel("Желілер саны")
    ax.set_xlabel("Тәуекел деңгейі")
    save(fig, "fig_levels.png")


def fig_channels(s):
    fig, ax = plt.subplots(figsize=(7.2, 3))
    chans = list(range(1, 14))
    vals = [s["channels_24"].get(str(c), s["channels_24"].get(c, 0)) for c in chans]
    colors = [BLUE if c in (1, 6, 11) else "#adb5bd" for c in chans]
    ax.bar(chans, vals, color=colors)
    for c, v in zip(chans, vals):
        if v:
            ax.text(c, v + 0.1, str(v), ha="center")
    ax.set_xticks(chans)
    ax.set_xlabel("2,4 ГГц арнасы (көкпен — қиылыспайтын 1, 6, 11 арналары)")
    ax.set_ylabel("Кіру нүктелері")
    save(fig, "fig_channels.png")


def fig_detection(s):
    fig, ax = plt.subplots(figsize=(7.2, 3))
    runs = list(range(1, s["runs"] + 1))
    ax.plot(runs, s["per_run_networks"], marker="o", color=BLUE, label="Желілер (SSID)")
    ax.plot(runs, s["per_run_aps"], marker="s", color=CYAN, label="Кіру нүктелері (BSSID)")
    ax.axhline(s["unique_networks"], ls="--", color=NAVY, lw=1, label=f"Бірегей желілер барлығы: {s['unique_networks']}")
    ax.set_xticks(runs)
    ax.set_xlabel("Сканерлеу нөмірі")
    ax.set_ylabel("Саны")
    ax.legend(loc="lower right", fontsize=10, frameon=False)
    ax.set_ylim(0, max(max(s["per_run_aps"]), s["unique_networks"]) * 1.2)
    save(fig, "fig_detection.png")


def fig_password(rows):
    fig, ax = plt.subplots(figsize=(7.2, 4.4))
    labels = [f"{r['category']}" for r in rows][::-1]
    secs = [max(float(r["seconds_gpu"]), 0.01) for r in rows][::-1]
    colors = ["#b42318" if s < 86400 else "#e0b000" if s < 3.15e9 else "#2b8a3e" for s in secs]
    ax.barh(range(len(rows)), secs, color=colors)
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels(labels, fontsize=10)
    ax.set_xscale("log")
    for x, name in [(60, "1 мин"), (86400, "1 күн"), (3.15e7, "1 жыл"), (3.15e9, "100 жыл")]:
        ax.axvline(x, color=GREY, lw=0.8, ls=":")
        ax.text(x, len(rows) - 0.3, name, rotation=90, va="top", ha="right", fontsize=9, color=GREY)
    ax.set_xlabel("Бір GPU-да (2,5 млн пароль/с) орташа іріктеу уақыты, с (логарифмдік шкала)")
    save(fig, "fig_password.png")


def box(ax, x, y, w, h, text, fc, tc="white", fs=10.5, bold=False):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08",
                                fc=fc, ec="none"))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", color=tc, fontsize=fs,
            fontweight="bold" if bold else "normal", wrap=True)


def arrow(ax, x1, y1, x2, y2):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=14, color=GREY, lw=1.4))


def fig_architecture():
    fig, ax = plt.subplots(figsize=(9, 5.2))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 6)
    ax.axis("off")
    ax.text(0.2, 5.65, "Деректер көзі", color=GREY, fontsize=10)
    ax.text(0.2, 3.95, "Талдау ядросы", color=GREY, fontsize=9.5)
    ax.text(0.2, 1.75, "Нәтиже және интерфейс", color=GREY, fontsize=9.5)
    box(ax, 0.2, 4.6, 2.4, 0.9, "Wi-Fi адаптер,\nбеакон-кадрлар", "#e7eef8", NAVY)
    box(ax, 2.8, 4.6, 3.3, 0.9, "Native Wi-Fi API: WlanScan,\nBssList, IE; netsh (қосалқы)", "#e7eef8", NAVY)
    box(ax, 6.4, 4.6, 3.4, 0.9, "netsh advfirewall, Get-NetAdapter,\nnetsh wlan show profiles", "#e7eef8", NAVY)
    box(ax, 0.2, 2.5, 2.2, 1.3, "wlanapi + scanner\nBSS, IE: PMF,\nWPS, H2E", BLUE)
    box(ax, 2.6, 2.5, 2.2, 1.3, "risk.py\nтәуекел моделі,\nEvil Twin", BLUE)
    box(ax, 5.0, 2.5, 2.2, 1.3, "password.py\nпарольдің\nберіктігі", BLUE)
    box(ax, 7.4, 2.5, 2.4, 1.3, "system_checks.py\nқосылым, VPN,\nбрандмауэр, профильдер", BLUE)
    box(ax, 0.2, 0.3, 3.0, 1.2, "report.py\nHTML (SVG) · CSV · JSON", NAVY)
    box(ax, 3.5, 0.3, 3.0, 1.2, "gui.py — Tkinter,\n5 қойынды", NAVY)
    box(ax, 6.8, 0.3, 3.0, 1.2, "knowledge.py — анықтамалық:\nхаттамалар, қауіптер,\nұсынымдар", NAVY)
    arrow(ax, 2.6, 5.05, 2.8, 5.05)
    arrow(ax, 3.0, 4.6, 2.2, 3.8)
    arrow(ax, 8.1, 4.6, 8.6, 3.8)
    arrow(ax, 2.4, 3.15, 2.6, 3.15)
    arrow(ax, 3.2, 2.5, 2.3, 1.5)
    arrow(ax, 4.2, 2.5, 4.6, 1.5)
    arrow(ax, 6.0, 2.5, 5.5, 1.5)
    arrow(ax, 8.0, 2.5, 6.3, 1.5)
    arrow(ax, 6.8, 0.9, 6.5, 0.9)
    save(fig, "fig_architecture.png")

def fig_method():
    fig, ax = plt.subplots(figsize=(9, 2.4))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 2.4)
    ax.axis("off")
    steps = ["1. Эфирді\nжаңарту\n(WlanScan)", "2. netsh\nшығысын\nталдау", "3. Хаттаманы\nанықтау",
             "4. Тәуекел\nбалы\n(0–100)", "5. Модификатор:\nEvil Twin,\nH2E, атау", "6. Есеп және\nұсынымдар"]
    w = 1.45
    for i, s in enumerate(steps):
        x = 0.1 + i * 1.65
        box(ax, x, 0.5, w, 1.4, s, BLUE if i < 5 else NAVY, fs=10)
        if i < len(steps) - 1:
            arrow(ax, x + w, 1.2, x + 1.65, 1.2)
    save(fig, "fig_method.png")


def fig_threat_matrix():
    threats = ["Сырттан трафикті ұстау", "Evil Twin (жалған нүкте)", "Желі ішіндегі MITM",
               "Офлайн пароль іріктеу", "Тікелей құпиялылық (FS)", "Деаутентификация"]
    protos = ["Ашық", "WEP", "WPA", "WPA2-PSK", "WPA2-Ent", "WPA3-SAE", "WPA3-Ent"]
    # 0 — қорғамайды, 1 — ішінара / баптауға тәуелді, 2 — қорғайды
    m = [
        [0, 0, 1, 1, 2, 2, 2],
        [0, 0, 0, 1, 2, 1, 2],
        [0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 2, 2, 2],
        [0, 0, 0, 0, 1, 2, 2],
        [0, 0, 0, 1, 1, 2, 2],
    ]
    from matplotlib.colors import ListedColormap

    fig, ax = plt.subplots(figsize=(8, 4.2))
    ax.imshow(m, cmap=ListedColormap(["#f4c7c3", "#fff1b8", "#c9ead0"]), aspect="auto")
    ax.set_xticks(range(len(protos)))
    ax.set_xticklabels(protos, fontsize=10)
    ax.set_yticks(range(len(threats)))
    ax.set_yticklabels(threats, fontsize=10)
    sym = {0: "—", 1: "±", 2: "+"}
    for i, row in enumerate(m):
        for j, v in enumerate(row):
            ax.text(j, i, sym[v], ha="center", va="center", fontsize=13)
    ax.tick_params(length=0)
    for sp in ax.spines.values():
        sp.set_visible(False)
    save(fig, "fig_threat_matrix.png")


def fig_e2(e2):
    import numpy as np

    methods = [("api_event", "API (хабарламадан кейін)", BLUE), ("api_pause", "API (паузадан кейін)", CYAN),
               ("netsh", "netsh (паузадан кейін)", GREY)]
    pauses = [str(int(s["pause_s"])) for s in e2["series"]]
    x = np.arange(len(pauses))
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.4), sharey=True)
    for ax, key, title in ((axes[0], "stable_mean", "Тұрақты BSSID-тердің үлесі"),
                           (axes[1], "union_mean", "Серияның барлық BSSID-терінің үлесі")):
        for i, (m, label, col) in enumerate(methods):
            vals = [s[m][key] for s in e2["series"]]
            bars = ax.bar(x + (i - 1) * 0.26, vals, 0.24, color=col, label=label)
            for b, v in zip(bars, vals):
                ax.text(b.get_x() + b.get_width() / 2, v + 1, f"{v:.0f}", ha="center", fontsize=8)
        ax.set_xticks(x)
        ax.set_xticklabels([f"{p} с" for p in pauses])
        ax.set_xlabel("Сериядағы пауза")
        ax.set_title(title, fontsize=11)
        ax.axhline(80, color=RED_LINE, lw=0.8, ls=":")
        ax.set_ylim(0, 110)
    axes[0].set_ylabel("Бір сканерлеуде табылған, %")
    fig.legend(*axes[0].get_legend_handles_labels(), fontsize=9, frameon=False, loc="lower center", ncol=3,
               bbox_to_anchor=(0.5, -0.08))
    save(fig, "fig_e2.png")


def fig_e1(e1_rows, own_ch):
    fig, ax = plt.subplots(figsize=(8, 3.2))
    cols = {1: BLUE, 6: GREY, 11: CYAN}
    xs = list(range(1, len(e1_rows) + 1))
    for c in (1, 6, 11):
        ax.plot(xs, [r["without_own"][str(c)] if isinstance(next(iter(r["without_own"])), str) else r["without_own"][c]
                     for r in e1_rows], marker="o", ms=3, color=cols[c], label=f"{c}-арна")
    if own_ch in (1, 6, 11):
        ax.plot(xs, [r["with_own"][str(own_ch)] if isinstance(next(iter(r["with_own"])), str) else r["with_own"][own_ch]
                     for r in e1_rows], ls="--", color=RED_LINE, lw=1, label=f"{own_ch}-арна, өз нүктесімен")
    ax.set_xlabel("Сканерлеу нөмірі (3 серия × 12)")
    ax.set_ylabel("Кедергі индексі I(c)")
    ax.legend(fontsize=9, frameon=False, ncol=4, loc="upper center", bbox_to_anchor=(0.5, 1.18))
    save(fig, "fig_e1.png")


def fig_pw_validation(rows):
    fig, ax = plt.subplots(figsize=(6.4, 4.4))
    cats = {}
    for r in rows:
        kz = {"date": "даталар", "keyboard/common": "пернетақта / танымал", "leet": "leet ауыстырулары",
              "passphrase": "фразалар", "phone": "телефон нөмірлері", "random": "кездейсоқ жолдар",
              "word+digits": "сөз + цифрлар"}
        c = "мысалдар (18-кесте)" if r["category"].startswith("example") else kz.get(r["category"].split("-")[0],
                                                                                         r["category"])
        cats.setdefault(c, []).append((float(r["ours_bits"]), float(r["zxcvbn_bits"])))
    palette = [BLUE, CYAN, NAVY, "#e0b000", "#b42318", "#2b8a3e", "#7f1d1d", GREY, "#d9480f"]
    for (c, pts), col in zip(sorted(cats.items()), palette):
        ax.scatter([p[0] for p in pts], [p[1] for p in pts], s=18, color=col, label=c, alpha=0.85)
    m = max(max(float(r["ours_bits"]), float(r["zxcvbn_bits"])) for r in rows) + 5
    ax.plot([0, m], [0, m], color="#adb5bd", lw=1, ls="--")
    ax.set_xlabel("Біздің бағалау H, бит")
    ax.set_ylabel("zxcvbn: log₂(болжам саны), бит")
    ax.legend(fontsize=8, frameon=False, loc="upper left")
    save(fig, "fig_pw_validation.png")


RED_LINE = "#b42318"


def main():
    d = json.loads((RES / "final_results.json").read_text(encoding="utf-8"))
    f = d["field"]
    fig_protocols({"protocols": {k: v["k"] for k, v in f["protocols"].items()}})
    fig_levels(f)
    fig_channels({"channels_24": {int(k): v for k, v in f["ch24"].items()}})
    fig_e2(d["e2"])
    fig_e1(d["e1_rows"], d["e1"]["own_channel"])
    fig_password(d["passwords"]["rows"])
    rows = list(csv.DictReader((RES / "password_validation_dev.csv").open(encoding="utf-8-sig"), delimiter=";"))
    fig_pw_validation(rows)
    fig_architecture()
    fig_method()
    fig_threat_matrix()
    print("figures ok")


if __name__ == "__main__":
    main()