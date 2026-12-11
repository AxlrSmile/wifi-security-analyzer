"""Формирование отчёта: HTML (с диаграммами SVG), CSV и JSON."""
from __future__ import annotations

import csv
import json
import math
from datetime import datetime
from html import escape
from pathlib import Path

from . import APP_NAME, __version__
from .knowledge import PROTOCOL_TABLE, RECOMMENDATIONS, SECURE_TRANSFER_METHODS, THREATS
from .risk import LEVEL_ORDER, LEVELS, PROTOCOLS, Assessment, summary
from .scanner import Network, channel_advice, channel_load
from .system_checks import STATUS_COLOR, STATUS_LABEL, Check

PROTOCOL_COLORS = {
    "wep": "#7f1d1d", "open": "#b42318", "wpa": "#d9480f", "wpa2-tkip": "#f08c00",
    "wpa2-psk": "#e0b000", "owe": "#74b816", "wpa2-ent": "#37b24d", "wpa3-sae": "#1c7ed6",
    "wpa3-ent": "#5f3dc4", "unknown": "#868e96",
}

Results = list[tuple[Network, Assessment]]


def mask_mac(mac: str) -> str:
    parts = mac.split(":")
    return ":".join(parts[:3] + ["xx"] * (len(parts) - 3)) if len(parts) == 6 else mac


# ---------------------------------------------------------------- SVG-диаграммы
def svg_donut(data: list[tuple[str, int, str]], size: int = 220) -> str:
    total = sum(v for _, v, _ in data) or 1
    r, cx, cy, stroke = 80, size / 2, size / 2, 34
    circ = 2 * math.pi * r
    parts, offset = [], 0.0
    for label, value, color in data:
        length = circ * value / total
        parts.append(f'<circle r="{r}" cx="{cx}" cy="{cy}" fill="none" stroke="{color}" '
                     f'stroke-width="{stroke}" stroke-dasharray="{length:.2f} {circ - length:.2f}" '
                     f'stroke-dashoffset="{-offset:.2f}" transform="rotate(-90 {cx} {cy})">'
                     f'<title>{escape(label)}: {value}</title></circle>')
        offset += length
    parts.append(f'<text x="{cx}" y="{cy - 4}" text-anchor="middle" class="big">{total}</text>'
                 f'<text x="{cx}" y="{cy + 18}" text-anchor="middle" class="muted">сетей</text>')
    legend = "".join(f'<li><span class="sw" style="background:{c}"></span>{escape(l)} — <b>{v}</b> '
                     f'({round(100 * v / total)}%)</li>' for l, v, c in data)
    return (f'<div class="donut"><svg viewBox="0 0 {size} {size}" width="{size}" height="{size}">'
            + "".join(parts) + f'</svg><ul class="legend">{legend}</ul></div>')


def svg_hbars(data: list[tuple[str, int, str]], width: int = 460) -> str:
    maxv = max((v for _, v, _ in data), default=1) or 1
    row, label_w = 34, 120
    h = row * len(data) + 6
    out = [f'<svg viewBox="0 0 {width} {h}" width="100%" style="max-width:{width}px">']
    for i, (label, value, color) in enumerate(data):
        y = i * row + 4
        w = (width - label_w - 50) * value / maxv
        out.append(f'<text x="0" y="{y + 19}" class="lbl">{escape(label)}</text>'
                   f'<rect x="{label_w}" y="{y + 4}" width="{max(w, 2):.1f}" height="22" rx="4" fill="{color}"/>'
                   f'<text x="{label_w + w + 8:.1f}" y="{y + 20}" class="val">{value}</text>')
    return "".join(out) + "</svg>"


def svg_channels(load: dict[int, int], best: int, width: int = 560) -> str:
    channels = list(range(1, 14))
    maxv = max(load.values(), default=1) or 1
    h, base, colw = 200, 165, (width - 40) / len(channels)
    out = [f'<svg viewBox="0 0 {width} {h}" width="100%" style="max-width:{width}px">',
           f'<line x1="30" y1="{base}" x2="{width}" y2="{base}" stroke="#adb5bd"/>']
    for i, ch in enumerate(channels):
        v = load.get(ch, 0)
        bh = (base - 20) * v / maxv
        x = 34 + i * colw
        color = "#2b8a3e" if ch == best else ("#1c7ed6" if ch in (1, 6, 11) else "#adb5bd")
        out.append(f'<rect x="{x:.1f}" y="{base - bh:.1f}" width="{colw - 8:.1f}" height="{bh:.1f}" '
                   f'rx="3" fill="{color}"><title>Канал {ch}: {v}</title></rect>'
                   f'<text x="{x + (colw - 8) / 2:.1f}" y="{base + 18}" text-anchor="middle" class="lbl">{ch}</text>')
        if v:
            out.append(f'<text x="{x + (colw - 8) / 2:.1f}" y="{base - bh - 5:.1f}" text-anchor="middle" '
                       f'class="val">{v}</text>')
    return "".join(out) + "</svg>"


# ---------------------------------------------------------------- HTML
CSS = """
:root{--fg:#1f2328;--muted:#656d76;--line:#d0d7de;--bg:#f6f8fa;--accent:#0b5cad}
*{box-sizing:border-box}body{font-family:"Segoe UI",Arial,sans-serif;color:var(--fg);margin:0;background:#fff;line-height:1.5}
.wrap{max-width:1100px;margin:0 auto;padding:32px 28px 60px}
header{border-bottom:3px solid var(--accent);padding-bottom:16px;margin-bottom:24px}
h1{margin:0 0 4px;font-size:28px}h2{margin:40px 0 12px;font-size:21px;border-bottom:1px solid var(--line);padding-bottom:6px}
h3{margin:20px 0 8px;font-size:16px}.muted{color:var(--muted);font-size:13px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}
.card{background:var(--bg);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card .n{font-size:28px;font-weight:700}.card .t{color:var(--muted);font-size:13px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:28px;align-items:start}
@media(max-width:800px){.grid2{grid-template-columns:1fr}}
.donut{display:flex;gap:16px;align-items:center;flex-wrap:wrap}.legend{list-style:none;padding:0;margin:0;font-size:13px}
.legend li{margin:3px 0}.sw{display:inline-block;width:12px;height:12px;border-radius:3px;margin-right:6px;vertical-align:-1px}
svg .big{font-size:30px;font-weight:700;fill:var(--fg)}svg .muted{font-size:13px;fill:var(--muted)}
svg .lbl{font-size:12px;fill:var(--fg)}svg .val{font-size:12px;font-weight:600;fill:var(--fg)}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px}
th,td{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}
th{background:var(--bg);font-weight:600}
.badge{display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;font-weight:600;color:#fff;white-space:nowrap}
ul.issues{margin:4px 0 0;padding-left:18px}ul.issues li{margin:2px 0}
.check{border-left:5px solid;padding:10px 14px;background:var(--bg);border-radius:6px;margin:8px 0}
.note{background:#e7f1fb;border:1px solid #b6d4f2;padding:12px 16px;border-radius:8px;font-size:14px}
footer{margin-top:48px;color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:12px}
@media print{.wrap{padding:0}h2{break-after:avoid}tr{break-inside:avoid}}
"""


def _badge(level: str) -> str:
    info = LEVELS[level]
    return f'<span class="badge" style="background:{info["color"]}">{info["name"]}</span>'


def build_html(results: Results, checks: list[Check] | None = None, *, hide_mac: bool = True,
               demo: bool = False, title: str = "Отчёт об анализе защищённости Wi-Fi сетей",
               own=None) -> str:
    s = summary(results)
    nets = [n for n, _ in results]
    now = datetime.now().strftime("%d.%m.%Y %H:%M")
    load = channel_load(nets)
    adv = channel_advice(nets, current=own.channel if own else None,
                         exclude={own.bssid.lower()} if own and own.bssid else set())
    best = adv["best"]

    protocol_data = [(PROTOCOLS[p]["name"], v, PROTOCOL_COLORS[p]) for p, v in s["protocols"].items()]
    level_data = [(LEVELS[l]["name"], s["levels"][l], LEVELS[l]["color"]) for l in LEVEL_ORDER]

    h: list[str] = [f'<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8">'
                    f'<meta name="viewport" content="width=device-width,initial-scale=1">'
                    f'<title>{escape(title)}</title><style>{CSS}</style></head><body><div class="wrap">']
    h.append(f'<header><h1>{escape(title)}</h1><div class="muted">Дата сканирования: {now} · '
             f'{APP_NAME} v{__version__}{" · <b>ДЕМО-ДАННЫЕ</b>" if demo else ""}</div></header>')

    # Сводка
    h.append('<div class="cards">'
             f'<div class="card"><div class="n">{s["total"]}</div><div class="t">сетей обнаружено</div></div>'
             f'<div class="card"><div class="n">{s["aps"]}</div><div class="t">точек доступа (BSSID)</div></div>'
             f'<div class="card"><div class="n" style="color:{LEVELS["critical"]["color"]}">{s["unsafe_pct"]}%</div>'
             f'<div class="t">с критическим или высоким риском</div></div>'
             f'<div class="card"><div class="n" style="color:#1c7ed6">{s["wpa3_pct"]}%</div>'
             f'<div class="t">используют WPA3</div></div>'
             f'<div class="card"><div class="n">{s["avg_score"]}</div><div class="t">средний балл риска (0–100)</div></div>'
             '</div>')

    h.append('<h2>1. Распределение сетей</h2><div class="grid2">'
             f'<div><h3>По протоколу защиты</h3>{svg_donut(protocol_data)}</div>'
             f'<div><h3>По уровню риска</h3>{svg_hbars(level_data)}</div></div>')

    # Таблица
    h.append('<h2>2. Обнаруженные сети</h2><table><tr><th>#</th><th>SSID</th><th>Защита</th>'
             '<th>Шифр</th><th>Сигнал</th><th>Канал</th><th>Риск</th><th>Выявленные проблемы</th></tr>')
    for i, (net, a) in enumerate(results, 1):
        issues = "".join(f"<li>{escape(x)}</li>" for x in a.issues) or "<li>—</li>"
        macs = ", ".join(mask_mac(ap.bssid) if hide_mac else ap.bssid for ap in net.aps)
        h.append(f'<tr><td>{i}</td><td><b>{escape(net.display_ssid)}</b><div class="muted">{escape(macs)}</div></td>'
                 f'<td>{escape(a.protocol_name)}</td><td>{escape(net.encryption)}</td><td>{net.signal}%</td>'
                 f'<td>{", ".join(map(str, net.channels))}</td><td>{_badge(a.level)}<div class="muted">{a.score}/100</div></td>'
                 f'<td><ul class="issues">{issues}</ul></td></tr>')
    h.append("</table>")
    if hide_mac:
        h.append('<p class="muted">MAC-адреса точек доступа частично скрыты для защиты приватности владельцев.</p>')

    # Проверка своего компьютера
    if checks:
        h.append("<h2>3. Защищённость вашего подключения</h2>")
        for c in checks:
            color = STATUS_COLOR[c.status]
            rec = f'<div><b>Рекомендация:</b> {escape(c.recommendation)}</div>' if c.recommendation else ""
            h.append(f'<div class="check" style="border-color:{color}"><b>{escape(c.title)}</b> — '
                     f'<span style="color:{color};font-weight:600">{STATUS_LABEL[c.status]}</span>'
                     f'<div>{escape(c.details)}</div>{rec}</div>')
    n = 4 if checks else 3

    # Каналы
    h.append(f'<h2>{n}. Загрузка каналов 2.4 ГГц</h2>{svg_channels(load["2.4"], best)}'
             f'<p>Непересекающиеся каналы 2.4 ГГц — 1, 6 и 11 (выделены синим). С учётом соседей и силы '
             f'сигнала (без учёта собственной точки доступа) наименее загружен канал <b>{best}</b> (зелёный); '
             f'{"разница с текущим каналом в пределах шума, менять канал не нужно. " if adv["current"] and not adv["significant"] else ""}'
             f'Перегруженный эфир снижает '
             f'доступность сети — одно из свойств информационной безопасности наряду с '
             f'конфиденциальностью и целостностью.</p>')
    if load["5"]:
        ch5 = ", ".join(f"{c}: {v}" for c, v in sorted(load["5"].items()))
        h.append(f'<p class="muted">Диапазон 5 ГГц (канал: число точек) — {ch5}.</p>')

    # Рекомендации
    h.append(f'<h2>{n + 1}. Рекомендации по защите каналов связи</h2>')
    for group, items in RECOMMENDATIONS.items():
        h.append(f"<h3>{escape(group)}</h3><ul>" + "".join(f"<li>{escape(x)}</li>" for x in items) + "</ul>")

    # Справочник
    h.append(f'<h2>{n + 2}. Сравнение протоколов защиты Wi-Fi</h2><table><tr><th>Протокол</th><th>Год</th>'
             '<th>Шифрование</th><th>Целостность</th><th>Аутентификация</th><th>Статус</th></tr>')
    for row in PROTOCOL_TABLE:
        h.append("<tr>" + "".join(f"<td>{escape(c)}</td>" for c in row) + "</tr>")
    h.append("</table>")

    h.append(f'<h2>{n + 3}. Угрозы беспроводных сетей</h2><table><tr><th>Угроза</th><th>Суть</th>'
             '<th>Защита</th></tr>')
    for t in THREATS:
        h.append(f'<tr><td><b>{escape(t["name"])}</b></td><td>{escape(t["desc"])}</td><td>{escape(t["protect"])}</td></tr>')
    h.append("</table>")

    h.append(f'<h2>{n + 4}. Методы безопасной передачи данных</h2><table><tr><th>Метод</th>'
             '<th>Технологии</th><th>Что защищает</th></tr>')
    for row in SECURE_TRANSFER_METHODS:
        h.append("<tr>" + "".join(f"<td>{escape(c)}</td>" for c in row) + "</tr>")
    h.append("</table>")

    h.append('<h2>Методика</h2><div class="note">Сканирование пассивное: используется системная команда '
             '<code>netsh wlan show networks mode=bssid</code>, которая читает служебные кадры (beacon), '
             'открыто передаваемые точками доступа. Подключение к чужим сетям и перехват трафика не '
             'выполнялись. Балл риска = базовый балл протокола (WEP 100, открытая 90, WPA 75, WPA2-TKIP 65, '
             'WPA2-PSK 45, OWE 35, WPA2-Enterprise 20, WPA3-SAE 15, WPA3-Enterprise 5) + модификаторы: '
             'признак Evil Twin +15, заводское имя сети +5, WPA3 без H2E +10. Уровни: ≥85 критический, '
             '≥60 высокий, ≥30 средний, иначе низкий.</div>')
    h.append(f'<footer>Сформировано программой {APP_NAME} v{__version__} · {now}</footer></div></body></html>')
    return "".join(h)


def save_html(path: Path, results: Results, checks: list[Check] | None = None, **kw) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(build_html(results, checks, **kw), encoding="utf-8")
    return path


def save_csv(path: Path, results: Results, hide_mac: bool = False) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8-sig") as f:  # utf-8-sig — чтобы Excel открыл кириллицу
        w = csv.writer(f, delimiter=";")
        w.writerow(["SSID", "BSSID", "Аутентификация", "Шифрование", "Протокол", "Сигнал, %", "Канал",
                    "Диапазон", "Стандарт", "Балл риска", "Уровень риска", "Проблемы"])
        for net, a in results:
            for ap in net.aps:
                w.writerow([net.display_ssid, mask_mac(ap.bssid) if hide_mac else ap.bssid, net.auth,
                            net.encryption, a.protocol_name, ap.signal, ap.channel or "", ap.band, ap.radio,
                            a.score, a.level_name, " | ".join(a.issues)])
    return path


def save_json(path: Path, results: Results) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "generated": datetime.now().isoformat(timespec="seconds"),
        "summary": summary(results),
        "networks": [{
            "ssid": n.ssid, "auth": n.auth, "encryption": n.encryption, "protocol": a.protocol,
            "score": a.score, "level": a.level, "issues": a.issues, "recommendations": a.recommendations,
            "aps": [vars(ap) for ap in n.aps],
        } for n, a in results],
    }
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return path
