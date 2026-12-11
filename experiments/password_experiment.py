"""Эксперимент: стойкость типичных шаблонов паролей Wi-Fi к офлайн-подбору WPA2-PSK.

Пароли — придуманные примеры шаблонов, а не чьи-то реальные пароли.
    py experiments/password_experiment.py
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from wsa.password import RATE_GPU, analyze  # noqa: E402

SAMPLES = [
    ("Танымал пароль", "12345678"),
    ("Танымал пароль", "qwerty123"),
    ("Туған күн (ККААЖЖЖЖ)", "15031998"),
    ("Телефон нөмірі", "87019583462"),
    ("8 цифр (кездейсоқ)", "50418273"),
    ("Сөз + цифрлар", "Aidana2024"),
    ("Сөз + цифрлар", "almaty777"),
    ("8 кіші әріп (кездейсоқ)", "kvtrmzqa"),
    ("8 таңба, аралас", "k7Rm#q2X"),
    ("10 таңба, аралас", "Tq8!vL2#pZ"),
    ("12 таңба, аралас", "Tq8!vL2#pZw4"),
    ("Құпия фраза, 4 сөз", "kitap-alma-tau-jol"),
    ("16 таңба, аралас", "t7#Qm!vR2@pLz9&w"),
    ("20 таңба, аралас", "u2$Hk9!rWq4@Lm7#Zp3x"),
]


def main() -> None:
    out_dir = ROOT / "experiments" / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    for category, pw in SAMPLES:
        r = analyze(pw)
        rows.append({"category": category, "example": pw, "length": r["length"], "pool": r["pool"],
                     "bits": r["bits"], "verdict": r["verdict"], "time_gpu": r["time_gpu"],
                     "time_cluster": r["time_cluster"], "seconds_gpu": 2 ** r["bits"] / 2 / RATE_GPU})
    with (out_dir / "password_experiment.csv").open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), delimiter=";")
        w.writeheader()
        w.writerows(rows)
    for r in rows:
        print(f"{r['category']:<26}{r['example']:<24}{r['bits']:>6} бит  {r['verdict']:<16}{r['time_gpu']}")


if __name__ == "__main__":
    main()
