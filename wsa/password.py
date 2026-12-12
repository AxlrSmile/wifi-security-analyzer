"""Оценка стойкости пароля Wi-Fi к офлайн-подбору (атака на рукопожатие WPA2-PSK).

Пароль никуда не сохраняется и не передаётся — расчёт выполняется локально.
"""
from __future__ import annotations

import math
import re

# Скорость перебора WPA2 (hashcat, режим 22000)
RATE_GPU = 2.5e6          # одна современная видеокарта, паролей/с
RATE_CLUSTER = 2.0e7      # ферма из 8 видеокарт

COMMON = {
    "12345678", "123456789", "1234567890", "87654321", "11111111", "00000000", "88888888",
    "12341234", "123123123", "11223344", "password", "password1", "password123", "qwerty123",
    "qwertyui", "qwertyuiop", "1q2w3e4r", "1qaz2wsx", "q1w2e3r4", "asdfghjk", "zxcvbnm1",
    "abcd1234", "admin123", "administrator", "iloveyou", "internet", "wifi1234", "welcome1",
    "aa123456", "parol123", "kazakhstan", "qazaqstan", "almaty123", "astana123", "sunshine",
    "football", "princess", "dragon123", "superman", "monkey123", "letmein1", "trustno1",
    "999999999", "147258369", "123qweasd", "qweasdzxc", "1234qwer", "samsung1", "nokia123",
}

SEQUENCES = ["0123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm",
             "йцукенгшщзхъ", "фывапролджэ", "ячсмитьбю"]


# Частые слова в паролях (англ., транслит каз./рус., имена, бренды) — небольшой встроенный словарь.
WORDS = set("""
password admin welcome internet wifi home family love lovely angel dragon monkey master shadow sunshine
summer winter spring autumn football soccer hockey baseball princess prince superman batman killer hello
freedom flower secret letmein qwerty iloveyou samsung apple nokia huawei xiaomi google yandex router
almaty astana shymkent karaganda aktobe kazakh kazakhstan qazaq qazaqstan aidana dana arman aruzhan nurlan
ainur baurzhan asel aigerim dias daniyar erlan madina saule zhanna asylzhan alibek nursultan marat
kitap alma dala tau jol ata ana bala ui dos kun ai zhuldyz batyr arulym zhanym
parol privet lubov sonce kotik zayka solnce masha sasha natasha dima maksim andrey sergey olga elena
""".split())
LEET = str.maketrans({"@": "a", "4": "a", "0": "o", "1": "i", "!": "i", "3": "e", "5": "s", "$": "s",
                      "7": "t", "9": "g", "8": "b", "|": "l"})

# Раскладка QWERTY для поиска «прогулок» по клавиатуре (1q2w3e, qwerty, zaq12wsx, 1qaz2wsx …)
_ROWS = ["1234567890-=", "qwertyuiop[]", "asdfghjkl;'", "zxcvbnm,./"]
_POS = {ch: (r, c) for r, row in enumerate(_ROWS) for c, ch in enumerate(row)}


def _adjacent(a: str, b: str) -> bool:
    if a not in _POS or b not in _POS:
        return False
    (r1, c1), (r2, c2) = _POS[a], _POS[b]
    if r1 == r2:
        return abs(c1 - c2) == 1
    if abs(r1 - r2) == 1:  # ряды сдвинуты: клавиша ниже-левее/ниже-правее
        return (c2 - c1) in ((0, -1) if r2 > r1 else (0, 1))
    return False


def keyboard_walk_len(pw: str) -> int:
    """Число символов пароля, входящих в отрезки из ≥ 3 подряд идущих соседних клавиш
    (по горизонтали и по диагонали между рядами, поэтому 1q2w3e и zaq12wsx тоже распознаются)."""
    s = pw.lower()
    total, i = 0, 0
    while i < len(s):
        j = i
        while j + 1 < len(s) and (_adjacent(s[j], s[j + 1]) or _adjacent(s[j + 1], s[j])):
            j += 1
        if j - i + 1 >= 3:
            total += j - i + 1
        i = j + 1
    return total


def _has_sequence(pw: str, length: int = 4) -> bool:
    low = pw.lower()
    for seq in SEQUENCES:
        for s in (seq, seq[::-1]):
            for i in range(len(s) - length + 1):
                if s[i:i + length] in low:
                    return True
    return False


def format_duration(seconds: float) -> str:
    if seconds < 1:
        return "мгновенно"
    units = [("лет", 31_536_000), ("дней", 86_400), ("часов", 3_600), ("минут", 60), ("секунд", 1)]
    if seconds > 31_536_000 * 1e6:
        return "более миллиона лет"
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            return f"≈ {value:,.0f} {name}".replace(",", " ")
    return "мгновенно"


def analyze(pw: str) -> dict:
    notes: list[str] = []
    length = len(pw)
    pool = 0
    if re.search(r"[a-z]", pw):
        pool += 26
    if re.search(r"[A-Z]", pw):
        pool += 26
    if re.search(r"\d", pw):
        pool += 10
    if re.search(r"[^A-Za-z0-9]", pw) and re.search(r"[!-/:-@\[-`{-~ ]", pw):
        pool += 33
    if re.search(r"[^\x00-\x7f]", pw):
        pool += 66
    bits = length * math.log2(pool) if pool else 0.0

    low = pw.lower()
    if low in COMMON:
        bits = min(bits, 10)
        notes.append("Пароль есть в списках самых популярных паролей — его проверят первым.")
    if re.fullmatch(r"\+?[78]\d{9,10}", pw):
        bits = min(bits, 27)
        notes.append("Похоже на номер телефона: все номера одного оператора перебираются за секунды.")
    elif re.fullmatch(r"(0[1-9]|[12]\d|3[01])(0[1-9]|1[0-2])(19|20)\d\d", pw):
        bits = min(bits, 15)
        notes.append("Похоже на дату рождения (ДДММГГГГ) — около 36 000 вариантов.")
    elif re.fullmatch(r"\d+", pw):
        notes.append("Пароль только из цифр — минимальный алфавит, перебирается очень быстро.")
    words = re.split(r"[-_ .]+", pw)
    if len(words) >= 3 and all(re.fullmatch(r"[A-Za-zА-Яа-яЁё]{2,}", w) for w in words):
        # фраза из слов: стойкость считается по словарю (~7776 слов, как в Diceware), а не по символам
        bits = min(bits, len(words) * math.log2(7776))
        notes.append(f"Фраза из {len(words)} слов: стойкость оценена по числу слов в словаре "
                     f"(~{len(words) * math.log2(7776):.0f} бит). Добавьте ещё слово или цифры.")
    if re.fullmatch(r"[A-Za-zА-Яа-яЁё]{3,}\d{1,4}[!@#.]?", pw):
        bits = min(bits, math.log2(100_000) + 2 + sum(c.isdigit() for c in pw) * math.log2(10))
        notes.append("Слово + цифры — типичный шаблон, его проверяют словарные атаки с правилами.")
    # слово из словаря, возможно с заменами «leet» (S@msung, P4ssw0rd) и хвостом из цифр/символов
    m = re.fullmatch(r"(.*?[A-Za-z@$|].*?)([\d!@#$%^&*?_.\-]{0,6})", pw)
    if m and len(m.group(1)) >= 3:
        core, tail = m.group(1), m.group(2)
        norm = core.lower().translate(LEET)
        if norm in WORDS or norm in COMMON:
            subs = sum(1 for a, b in zip(core.lower(), norm) if a != b)
            tail_bits = sum(math.log2(10) if ch.isdigit() else 5 for ch in tail)
            bits = min(bits, math.log2(100_000) + 2 + subs + tail_bits)
            notes.append("Словарное слово" + (" с заменами букв на символы (leet)" if subs else "") +
                         " — такие варианты перебираются словарными атаками с правилами в первую очередь.")
    # «прогулка» по соседним клавишам: 1q2w3e4r, qwerty, zaq12wsx
    walk = keyboard_walk_len(pw)
    if walk >= 6 and walk >= 0.7 * length:
        bits = min(bits, math.log2(47) + walk * math.log2(3) + (length - walk) * math.log2(max(pool, 10)))
        notes.append("Пароль — последовательность соседних клавиш: такие шаблоны есть во всех словарях подбора.")
    if re.search(r"(.)\1{2,}", pw):
        bits *= 0.8
        notes.append("Есть повторяющиеся символы подряд.")
    if _has_sequence(pw):
        bits *= 0.8
        notes.append("Есть последовательности клавиш или символов (1234, qwer, abcd).")
    if length < 8:
        notes.append("WPA2 требует не менее 8 символов — такой пароль не будет принят роутером.")
    elif length < 12:
        notes.append("Рекомендуемая длина — от 12 символов.")
    if pool and pool < 36 and length >= 8:
        notes.append("Добавьте заглавные буквы и спецсимволы.")

    guesses = 2 ** bits / 2  # в среднем перебирается половина пространства
    if bits < 35:
        verdict, color = "Очень слабый", "#b42318"
    elif bits < 50:
        verdict, color = "Слабый", "#d9480f"
    elif bits < 65:
        verdict, color = "Средний", "#a67c00"
    elif bits < 80:
        verdict, color = "Надёжный", "#2b8a3e"
    else:
        verdict, color = "Очень надёжный", "#1864ab"
    if not notes:
        notes.append("Явных слабостей не обнаружено.")
    return {
        "length": length,
        "pool": pool,
        "bits": round(bits, 1),
        "verdict": verdict,
        "color": color,
        "time_gpu": format_duration(guesses / RATE_GPU),
        "time_cluster": format_duration(guesses / RATE_CLUSTER),
        "notes": notes,
    }
