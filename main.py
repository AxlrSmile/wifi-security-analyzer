"""Wi-Fi Security Analyzer — точка входа.

Запуск:
    python main.py            — графический интерфейс
    python main.py --cli      — консольный режим (таблица + HTML-отчёт)
    python main.py --cli --demo  — консольный режим на демо-данных
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

from wsa import APP_NAME, __version__, demo, report, system_checks
from wsa.risk import assess_all, summary
from wsa.scanner import current_connection, scan_networks

REPORTS_DIR = Path(__file__).resolve().parent / "reports"


def cli(use_demo: bool, with_checks: bool, show_mac: bool) -> int:
    print(f"{APP_NAME} v{__version__}\n")
    networks = demo.demo_networks() if use_demo else scan_networks()
    results = assess_all(networks)
    print(f"{'SSID':<28}{'Защита':<28}{'Сигнал':>7}{'Канал':>8}  Риск")
    print("-" * 86)
    for net, a in results:
        chans = ",".join(map(str, net.channels))
        print(f"{net.display_ssid[:27]:<28}{a.protocol_name[:27]:<28}{net.signal:>6}%{chans:>8}  "
              f"{a.level_name} ({a.score})")
    s = summary(results)
    print(f"\nВсего сетей: {s['total']}, опасных: {s['unsafe_pct']}%, WPA3: {s['wpa3_pct']}%")

    own = None
    if not use_demo:
        try:
            own = current_connection()
        except Exception:
            own = None
    checks = None
    if use_demo:
        checks = [system_checks.check_connection(demo.demo_interface(), False), system_checks.check_vpn(False, [])]
    elif with_checks:
        checks, _ = system_checks.run_all()
    if checks:
        print("\nПроверка компьютера:")
        for c in checks:
            print(f"  [{system_checks.STATUS_LABEL[c.status]}] {c.title}: {c.details}")

    stamp = f"{datetime.now():%Y%m%d_%H%M%S}{'_demo' if use_demo else ''}"
    html = report.save_html(REPORTS_DIR / f"wifi_report_{stamp}.html", results, checks,
                            hide_mac=not show_mac, demo=use_demo, own=own)
    report.save_csv(REPORTS_DIR / f"wifi_networks_{stamp}.csv", results, hide_mac=not show_mac)
    report.save_json(REPORTS_DIR / f"wifi_report_{stamp}.json", results)
    print(f"\nОтчёт: {html}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=f"{APP_NAME} — анализ защищённости Wi-Fi сетей")
    parser.add_argument("--cli", action="store_true", help="консольный режим без окна")
    parser.add_argument("--demo", action="store_true", help="использовать демонстрационные данные")
    parser.add_argument("--no-checks", action="store_true", help="не проверять собственный компьютер")
    parser.add_argument("--show-mac", action="store_true", help="не скрывать MAC-адреса в отчёте")
    args = parser.parse_args()
    if args.cli:
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass
        return cli(args.demo, not args.no_checks, args.show_mac)
    from wsa.gui import main as gui_main

    gui_main()
    return 0


if __name__ == "__main__":
    sys.exit(main())
