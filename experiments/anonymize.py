"""Анонимизация сырых результатов перед публикацией.

Сырые данные сканирований (experiments/results_raw/, не публикуются) содержат настоящие имена
соседских сетей. Скрипт заменяет каждое SSID на SSID-NN и пишет копии в experiments/results/,
откуда их читают analyze.py и make_figures.py. Заводские имена (TP-Link_XXXX, WIFI-XXXX и т.п.) заменяются на FACTORY-NN, чтобы модель
риска сохранила признак «заводское имя». Если одно имя является продолжением другого
(например, «Home» и «Home_5G»), сохраняется только суффикс («SSID-01» и «SSID-01_5G»), чтобы
анализ мог связать сети одного роутера. BSSID в сырых данных уже заменены солёным хэшем.

    py experiments/anonymize.py
"""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "experiments" / "results_raw"
OUT = ROOT / "experiments" / "results"
FILES = ["scan_series_*.json", "method_comparison_*.json"]
sys.path.insert(0, str(ROOT))
from wsa.risk import DEFAULT_NAME_RE  # noqa: E402


def collect(x, acc: set):
    if isinstance(x, dict):
        for k, v in x.items():
            if k == "ssid" and isinstance(v, str) and v and not v.startswith("<"):
                acc.add(v)
            else:
                collect(v, acc)
    elif isinstance(x, list):
        for v in x:
            collect(v, acc)


def build_map(names: set[str]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    counter = factory = 0
    for name in sorted(names, key=lambda s: (len(s), s)):
        # короткий суффикс через разделитель: «Home» → «Home_5G», «Office» → «Office_2.4G»
        base = next((b for b in sorted(mapping, key=len, reverse=True)
                     if name.startswith(b) and 0 < len(name) - len(b) <= 5 and not name[len(b)].isalnum()), None)
        if base:
            mapping[name] = mapping[base] + name[len(base):]
        elif DEFAULT_NAME_RE.match(name):
            # заводское имя: суффикс часто совпадает с концом MAC, поэтому он скрывается, а признак сохраняется
            factory += 1
            mapping[name] = f"FACTORY-{factory:02d}"
        else:
            counter += 1
            mapping[name] = f"SSID-{counter:02d}"
    return mapping


def apply(x, m):
    if isinstance(x, dict):
        return {k: (m.get(v, v) if k == "ssid" and isinstance(v, str) else apply(v, m)) for k, v in x.items()}
    if isinstance(x, list):
        return [apply(v, m) for v in x]
    return x


def main():
    paths = [p for pat in FILES for p in sorted(RAW.glob(pat))]
    data = {p: json.loads(p.read_text(encoding="utf-8")) for p in paths}
    names: set[str] = set()
    for d in data.values():
        collect(d, names)
    m = build_map(names)
    OUT.mkdir(parents=True, exist_ok=True)
    for p, d in data.items():
        (OUT / p.name).write_text(json.dumps(apply(d, m), ensure_ascii=False, indent=1), encoding="utf-8")
    for extra in ("password_experiment.csv", "password_validation.csv", "password_validation.json", "pytest_log.txt"):
        if (RAW / extra).exists() and not (OUT / extra).exists():
            shutil.copy2(RAW / extra, OUT / extra)
    print(f"anonymized {len(paths)} files, {len(m)} SSIDs -> {OUT}")


if __name__ == "__main__":
    main()
