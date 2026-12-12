"""Эксперимент E4: внешняя проверка оценщика паролей (wsa/password.py) по zxcvbn.

zxcvbn (Wheeler, 2016) оценивает число попыток подбора по словарям и шаблонам; сравниваем его log2(guesses)
с нашей энтропией H на 14 примерах из password_experiment.py и на 100 синтетических паролях (seed = 2026).
Метрики: коэффициент Спирмена ρ (с перестановочным p), средняя абсолютная разница в битах,
совпадение «класса» (< 35 бит — слабый, 35–64 — средний, ≥ 65 — стойкий).

    py -m pip install zxcvbn
    py experiments/password_validation.py
"""
from __future__ import annotations

import csv
import json
import math
import random
import string
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "experiments"))

from zxcvbn import zxcvbn  # noqa: E402

from password_experiment import SAMPLES  # noqa: E402
from wsa.password import analyze  # noqa: E402

WORDS = ["almaty", "astana", "aidana", "nurlan", "dana", "arman", "aruzhan", "kitap", "alma", "dala", "samsung",
         "dragon", "summer", "love", "football", "monkey", "sunshine", "master", "kazakh", "qazaq", "baurzhan",
         "ainur", "home", "wifi", "internet", "family"]
SYMS = "!@#$%^&*?_-"


def synthetic(rng: random.Random) -> list[tuple[str, str]]:
    out = []
    pools = {"lower": string.ascii_lowercase, "digits": string.digits,
             "alnum": string.ascii_letters + string.digits,
             "full": string.ascii_letters + string.digits + SYMS}
    for _ in range(40):  # случайные строки
        kind = rng.choice(list(pools))
        n = rng.randint(6, 16)
        out.append((f"random-{kind}", "".join(rng.choice(pools[kind]) for _ in range(n))))
    for _ in range(15):  # слово + цифры
        w = rng.choice(WORDS)
        w = w.capitalize() if rng.random() < 0.5 else w
        out.append(("word+digits", w + str(rng.randint(0, 9999)).zfill(rng.choice([1, 2, 3, 4]))))
    for _ in range(10):  # даты ДДММГГГГ
        out.append(("date", f"{rng.randint(1, 28):02d}{rng.randint(1, 12):02d}{rng.randint(1960, 2015)}"))
    for _ in range(10):  # телефоны
        out.append(("phone", "8" + rng.choice(["700", "701", "702", "705", "707", "747", "771", "775", "777"])
                    + "".join(rng.choice(string.digits) for _ in range(7))))
    for p in ["qwertyuiop", "1q2w3e4r5t", "asdfghjkl", "zaq12wsx", "qwerty12345", "11223344", "password1",
              "iloveyou123", "abc12345", "123qweasd"]:
        out.append(("keyboard/common", p))
    for _ in range(10):  # фразы из 3–5 слов
        k = rng.randint(3, 5)
        out.append(("passphrase", rng.choice(["-", "_", " "]).join(rng.choice(WORDS) for _ in range(k))))
    for _ in range(5):  # «leet»
        w = rng.choice(WORDS)
        out.append(("leet", w.replace("a", "@").replace("o", "0").replace("i", "1").capitalize() + rng.choice(SYMS)))
    return out


def ranks(xs):
    order = sorted(range(len(xs)), key=lambda i: xs[i])
    r = [0.0] * len(xs)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and xs[order[j + 1]] == xs[order[i]]:
            j += 1
        for k in range(i, j + 1):
            r[order[k]] = (i + j) / 2 + 1
        i = j + 1
    return r


def pearson(a, b):
    ma, mb = sum(a) / len(a), sum(b) / len(b)
    num = sum((x - ma) * (y - mb) for x, y in zip(a, b))
    den = math.sqrt(sum((x - ma) ** 2 for x in a) * sum((y - mb) ** 2 for y in b))
    return num / den


def spearman(a, b, perms=5000, seed=1):
    ra, rb = ranks(a), ranks(b)
    rho = pearson(ra, rb)
    rng = random.Random(seed)
    rb2 = rb[:]
    hits = 0
    for _ in range(perms):
        rng.shuffle(rb2)
        if abs(pearson(ra, rb2)) >= abs(rho):
            hits += 1
    return rho, (hits + 1) / (perms + 1)


def cls(bits):
    return "weak" if bits < 35 else ("medium" if bits < 65 else "strong")


def main():
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--tag", default="", help="суффикс файлов результатов, например dev или holdout")
    ap.add_argument("--no-examples", action="store_true", help="без 14 примеров (для отложенной выборки)")
    args = ap.parse_args()
    rng = random.Random(args.seed)
    items = ([] if args.no_examples else [("example:" + c, p) for c, p in SAMPLES]) + synthetic(rng)
    rows = []
    for cat, pw in items:
        ours = analyze(pw)["bits"]
        z = zxcvbn(pw)["guesses_log10"] * math.log2(10)
        rows.append({"category": cat, "password": pw, "ours_bits": round(ours, 1), "zxcvbn_bits": round(z, 1),
                     "diff": round(ours - z, 1)})
    ours = [r["ours_bits"] for r in rows]
    zx = [r["zxcvbn_bits"] for r in rows]
    rho, p = spearman(ours, zx)
    agree = sum(cls(a) == cls(b) for a, b in zip(ours, zx)) / len(rows)
    mad = sum(abs(r["diff"]) for r in rows) / len(rows)
    by_cat = {}
    for r in rows:
        c = r["category"].split(":")[0] if r["category"].startswith("example") else r["category"].split("-")[0]
        by_cat.setdefault(c, []).append(r["diff"])
    summary = {"n": len(rows), "spearman_rho": round(rho, 3), "perm_p": round(p, 5), "class_agreement": round(agree, 3),
               "mean_abs_diff_bits": round(mad, 1),
               "mean_diff_by_category": {k: round(sum(v) / len(v), 1) for k, v in sorted(by_cat.items())},
               "overestimate_share": round(sum(1 for r in rows if r["diff"] > 5) / len(rows), 3),
               "underestimate_share": round(sum(1 for r in rows if r["diff"] < -5) / len(rows), 3)}
    out = ROOT / "experiments" / "results"
    suffix = f"_{args.tag}" if args.tag else ""
    summary["seed"] = args.seed
    with (out / f"password_validation{suffix}.csv").open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), delimiter=";")
        w.writeheader()
        w.writerows(rows)
    (out / f"password_validation{suffix}.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
