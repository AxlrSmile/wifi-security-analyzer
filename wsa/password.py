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
