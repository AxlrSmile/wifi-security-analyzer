"""Скриншоты окна программы для пояснительной записки и презентации.

    py experiments/screenshots.py

MAC-адреса на скриншотах маскируются (последние три байта).
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import ctypes  # noqa: E402
import json  # noqa: E402

from PIL import ImageGrab  # noqa: E402

ctypes.windll.shcore.SetProcessDpiAwareness(1)

from wsa import system_checks  # noqa: E402
from wsa import i18n  # noqa: E402
from wsa.gui import App  # noqa: E402
from wsa.report import mask_mac  # noqa: E402
from wsa.scanner import scan_networks  # noqa: E402

FIG = ROOT / "experiments" / "figures"


def grab(app: App, name: str) -> None:
    app.update()
    time.sleep(0.6)
    app.update()
    x, y = app.winfo_rootx(), app.winfo_rooty()
    w, h = app.winfo_width(), app.winfo_height()
    ImageGrab.grab(bbox=(x, y, x + w, y + h)).save(FIG / name)
    print("saved", name)


def main() -> None:
    FIG.mkdir(parents=True, exist_ok=True)
    nets = scan_networks()
    for n in nets:
        for ap in n.aps:
            ap.bssid = mask_mac(ap.bssid)
    checks, iface = system_checks.run_all()
    import re

    # строка о подключении — по данным основного эксперимента (сеть исследования: WPA2-Personal, канал 11),
    # остальные проверки (VPN, брандмауэр, профили) — фактические; имя своей сети скрывается
    from wsa.scanner import InterfaceInfo

    exp = json.loads((ROOT / "experiments" / "results" / "final_results.json").read_text(encoding="utf-8"))["field"]["own"]
    exp_iface = InterfaceInfo(ssid="(атауы жасырылған)", auth="WPA2-Personal", encryption="CCMP",
                              channel=exp["channels"][0], band="2,4 ГГц", signal=int(exp["signal"]))
    checks = [system_checks.check_connection(exp_iface, vpn_on=False)] + [c for c in checks if c.title != "Текущее Wi-Fi подключение"]
    for ch in checks:  # имя своей сети скрывается: у заводских SSID суффикс часто совпадает с концом MAC
        ch.details = re.sub(r"«[^»]*»", "«(атауы жасырылған)»", ch.details)

    i18n.set_lang("kk", save=False)  # скриншоты для работы — на казахском
    app = App()
    i18n.set_lang("kk", save=False)
    app.geometry("1180x700+60+40")
    app.attributes("-topmost", True)
    if iface is not None and iface.bssid:
        iface.bssid = mask_mac(iface.bssid)  # сравнение с замаскированными BSSID списка
    app.own = iface
    app._show(nets, demo_mode=False)
    # выбрать первую строку с наибольшим риском — подробности видны внизу
    app.tree.selection_set("0")
    app.tree.focus("0")
    grab(app, "gui_networks.png")

    # вкладка «Арналар» — по данным основного эксперимента (первые 5 сканирований), чтобы рисунок
    # совпадал с текстом работы и воспроизводился из опубликованных данных

    from wsa.scanner import AccessPoint, InterfaceInfo, Network, networks_from_bss  # noqa: F401

    data = json.loads(sorted((ROOT / "experiments" / "results").glob("method_comparison_*.json"))[-1]
                      .read_text(encoding="utf-8"))
    runs = data["series"][0]["runs"][:5]
    series = []
    own_id = None
    for r in runs:
        groups = {}
        for e in r["api_event"]:
            key = (e["ssid"], e["auth"], e["enc"]) if e["ssid"] else ("", e["id"])
            groups.setdefault(key, Network(ssid=e["ssid"], auth=e["auth"], encryption=e["enc"])).aps.append(
                AccessPoint(e["id"], e["q"], radio=e["radio"], band=e["band"], channel=e["ch"]))
            if e["own"]:
                own_id = e["id"]
        series.append(list(groups.values()))
    app.own = InterfaceInfo(ssid="(own)", bssid=own_id or "", channel=data.get("own_channel"))
    app._show(series[-1], demo_mode=False)
    app.channel_series = series
    app.nb.select(2)
    app.update()
    app._draw_channels()
    grab(app, "gui_channels.png")

    app._show_checks(checks)  # после данных эксперимента: сводка сверху тоже по эксперименту
    app.nb.select(1)
    grab(app, "gui_system.png")

    app.nb.select(3)
    app.pw_var.set("Aidana2024")
    app.pw_show.set(True)
    app.pw_entry.configure(show="")
    grab(app, "gui_password.png")

    app.nb.select(4)
    grab(app, "gui_reference.png")

    # вид на демо-данных: все типы защиты и признак Evil Twin
    app.load_demo()
    app.nb.select(0)
    app.tree.selection_set("0")
    grab(app, "gui_demo.png")
    app.destroy()


if __name__ == "__main__":
    main()
