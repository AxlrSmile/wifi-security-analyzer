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

from PIL import ImageGrab  # noqa: E402

ctypes.windll.shcore.SetProcessDpiAwareness(1)

from wsa import system_checks  # noqa: E402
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

    for ch in checks:  # имя своей сети скрывается: у заводских SSID суффикс часто совпадает с концом MAC
        ch.details = re.sub(r"«[^»]*»", "«(имя скрыто)»", ch.details)

    app = App()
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

    app._show_checks(checks)
    app.nb.select(1)
    grab(app, "gui_system.png")

    series = [nets] + [scan_networks() for _ in range(4)]  # серия из 5 сканирований, как кнопка «Анализ каналов»
    for s_ in series[1:]:
        for n in s_:
            for ap in n.aps:
                ap.bssid = mask_mac(ap.bssid)
    app.channel_series = series
    app.nb.select(2)
    app.update()
    app._draw_channels()
    grab(app, "gui_channels.png")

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
