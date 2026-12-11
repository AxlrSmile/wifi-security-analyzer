"""Модель оценки риска Wi-Fi сети.

Оценка (0–100) складывается из базового балла протокола защиты и модификаторов:
  * базовый балл — насколько протокол устойчив к известным атакам;
  * +15 — сеть с тем же SSID найдена с другим типом защиты (признак Evil Twin);
  * +5  — заводское имя сети (часто не изменены и другие заводские настройки);
  * +10 — WPA3 без поддержки Hash-to-Element (уязвимость класса Dragonblood);
  * +5  — в beacon есть WPS IE (WPS включён: подбор PIN, Pixie Dust).
Шкала порядковая: баллы задают порядок «хуже — лучше», а не вероятность атаки.
Уровни: >= 85 критический, >= 60 высокий, >= 30 средний, иначе низкий.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field

from .scanner import Network, split_hidden

LEVELS = {
    "critical": {"name": "Критический", "color": "#b42318", "bg": "#fde2e1"},
    "high": {"name": "Высокий", "color": "#d9480f", "bg": "#ffe8d6"},
    "medium": {"name": "Средний", "color": "#a67c00", "bg": "#fff4c2"},
    "low": {"name": "Низкий", "color": "#2b8a3e", "bg": "#e3f6e5"},
}
LEVEL_ORDER = ["critical", "high", "medium", "low"]

PROTOCOLS: dict[str, dict] = {
    "wep": {
        "name": "WEP",
        "score": 100,
        "issues": [
            "WEP использует RC4 с 24-битным вектором инициализации: ключ восстанавливается "
            "статистическими атаками (FMS, PTW) за несколько минут.",
            "Контроль целостности CRC-32 не защищает от подмены пакетов.",
        ],
        "recs": ["Немедленно перейти на WPA3-Personal или хотя бы WPA2-AES.",
                 "Если устройство не поддерживает WPA2 — заменить его."],
    },
    "open": {
        "name": "Открытая (без шифрования)",
        "score": 90,
        "issues": [
            "Данные в радиоканале передаются без шифрования — любой человек рядом может "
            "перехватить трафик (сниффинг).",
            "Нет аутентификации точки доступа: легко создать поддельную сеть (Evil Twin) "
            "и провести атаку «человек посередине» (MITM).",
        ],
        "recs": ["Пользователям: подключаться только с VPN и только к сайтам с HTTPS.",
                 "Владельцу: включить WPA3 или хотя бы Enhanced Open (OWE)."],
    },
    "wpa": {
        "name": "WPA (TKIP)",
        "score": 75,
        "issues": [
            "WPA первого поколения использует TKIP на основе RC4; протокол признан устаревшим "
            "(атаки Бека–Тьюса, Охигаши–Мории).",
        ],
        "recs": ["Перейти на WPA2-AES (CCMP) или WPA3."],
    },
    "wpa2-tkip": {
        "name": "WPA2 (TKIP)",
        "score": 65,
        "issues": [
            "WPA2 настроен с устаревшим шифром TKIP вместо AES-CCMP; кроме того, стандарт 802.11n "
            "ограничивает скорость при TKIP.",
        ],
        "recs": ["В настройках роутера выбрать шифрование «AES» (CCMP), а не «TKIP» или «TKIP+AES»."],
    },
    "wpa2-psk": {
        "name": "WPA2-Personal (AES)",
        "score": 45,
        "issues": [
            "Перехваченное 4-стороннее рукопожатие (или PMKID) позволяет подбирать пароль "
            "офлайн — стойкость зависит только от сложности пароля.",
            "Нет прямой секретности (forward secrecy): зная пароль, можно расшифровать "
            "ранее записанный трафик.",
            "Без защиты кадров управления (802.11w/PMF) возможна атака деаутентификации.",
        ],
        "recs": ["Использовать пароль от 12 символов, не словарный и не номер телефона.",
                 "Отключить WPS, включить PMF (802.11w), обновить прошивку (KRACK).",
                 "При поддержке клиентами — перейти на WPA3 или режим WPA2/WPA3."],
    },
    "wpa2-wpa3": {
        "name": "WPA2/WPA3 (переходный режим)",
        "score": 30,
        "issues": [
            "Точка доступа принимает и WPA3-SAE, и WPA2-PSK: клиенты с WPA2 остаются уязвимы к офлайн-подбору, "
            "а поддельная точка с одним WPA2 может понизить версию протокола (downgrade).",
        ],
        "recs": ["Когда все устройства поддержат WPA3 — перейти на «только WPA3»."],
    },
    "owe": {
        "name": "Enhanced Open (OWE)",
        "score": 35,
        "issues": [
            "Трафик шифруется (обмен ключами Диффи–Хеллмана), но точка доступа не "
            "аутентифицируется — возможна поддельная сеть.",
        ],
        "recs": ["Для конфиденциальных данных использовать VPN и HTTPS."],
    },
    "wpa2-ent": {
        "name": "WPA2-Enterprise (802.1X)",
        "score": 20,
        "issues": [
            "Защищённость зависит от проверки сертификата RADIUS-сервера на клиентах: "
            "без неё возможен перехват учётных данных через поддельную точку.",
        ],
        "recs": ["Использовать EAP-TLS или PEAP с обязательной проверкой сертификата сервера."],
    },
    "wpa3-sae": {
        "name": "WPA3-Personal (SAE)",
        "score": 15,
        "issues": [],
        "recs": ["Хорошая защита: SAE устойчив к офлайн-подбору пароля и даёт forward secrecy."],
    },
    "wpa3-ent": {
        "name": "WPA3-Enterprise",
        "score": 5,
        "issues": [],
        "recs": ["Максимальный уровень защиты для организаций."],
    },
    "unknown": {
        "name": "Не определено",
        "score": 50,
        "issues": ["Тип защиты не удалось определить."],
        "recs": ["Проверить настройки сети вручную."],
    },
}

DEFAULT_NAME_RE = re.compile(
    r"^(tp-?link|dir-|d-?link|keenetic|zte|huawei|wifi-[0-9a-f]{4}|mgts|beeline|tenda|netis|"
    r"asus|xiaomi|redmi|mercusys|linksys|netgear|androidap|android ?ap|iphone|galaxy|"
    r"homenet|kazakhtelecom|idnet|altel|tele2|h3c|sagemcom|rt-|totolink|"
    r"factory-)",  # factory- — так анонимизируются заводские имена в опубликованных данных (experiments/anonymize.py)
    re.IGNORECASE,
)


@dataclass
class Assessment:
    protocol: str
    score: int
    level: str
    issues: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)

    @property
    def protocol_name(self) -> str:
        return PROTOCOLS[self.protocol]["name"]

    @property
    def level_name(self) -> str:
        return LEVELS[self.level]["name"]


def detect_protocol(auth: str, encryption: str) -> str:
    a = (auth or "").lower()
    e = (encryption or "").lower()
    enterprise = "enterprise" in a or "предпр" in a or "802.1x" in a
    if "wpa3" in a and "wpa2" in a and not enterprise:
        return "wpa2-wpa3"
    if "wpa3" in a:
        return "wpa3-ent" if enterprise else "wpa3-sae"
    if "owe" in a or "opportunistic" in a:
        return "owe"
    if "wpa2" in a:
        if enterprise:
            return "wpa2-ent"
        return "wpa2-tkip" if "tkip" in e and "ccmp" not in e else "wpa2-psk"
    if "wpa" in a:
        return "wpa"
    if "shared" in a or "общ" in a or "wep" in e:
        return "wep"
    if a.startswith(("open", "открыт")) or e in ("none", "нет", ""):
        return "open" if a else "unknown"
    return "unknown"


def level_for(score: int) -> str:
    if score >= 85:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


def assess(net: Network, twins: set[str] | None = None) -> Assessment:
    protocol = detect_protocol(net.auth, net.encryption)
    info = PROTOCOLS[protocol]
    score = info["score"]
    issues = list(info["issues"])
    recs = list(info["recs"])

    if twins and len(twins) > 1:
        score += 15
        names = ", ".join(sorted(PROTOCOLS[p]["name"] for p in twins))
        issues.append(f"Сеть с этим же именем видна с разными типами защиты ({names}) — "
                      "возможный признак поддельной точки доступа (Evil Twin).")
        recs.append("Не подключаться к варианту с более слабой защитой; сверить имя и тип защиты "
                    "с владельцем сети.")

    if net.ssid and DEFAULT_NAME_RE.match(net.ssid):
        score += 5
        issues.append("Заводское имя сети: часто это означает, что не изменены и другие заводские "
                      "настройки (пароль администратора роутера, WPS).")
        recs.append("Сменить имя сети, пароль администратора роутера и отключить WPS.")

    if protocol == "wpa3-sae" and net.h2e_supported is False:
        score += 10
        issues.append("Не поддерживается Hash-to-Element (H2E): старый способ вычисления пароля "
                      "в SAE подвержен атакам по сторонним каналам (Dragonblood).")
        recs.append("Обновить прошивку точки доступа до версии с поддержкой H2E.")

    if net.wps and protocol in ("wpa", "wpa2-tkip", "wpa2-psk", "wpa2-wpa3", "wpa3-sae"):
        score += 5
        issues.append("Включён WPS (в beacon-кадре есть WPS IE): PIN-код подбирается за ≈ 11 000 попыток, "
                      "на части чипсетов — атакой Pixie Dust за секунды; это обходит пароль Wi-Fi.")
        recs.append("Отключить WPS в настройках роутера.")

    if net.pmf == "none" and protocol in ("wpa2-psk", "wpa2-tkip", "wpa2-ent"):
        issues.append("Защита кадров управления (PMF, 802.11w) не поддерживается: возможна атака деаутентификации.")
        recs.append("Включить PMF (802.11w) в настройках роутера, если он это поддерживает.")

    if net.hidden:
        issues.append("Скрытый SSID не является мерой защиты: имя сети раскрывается в запросах "
                      "клиентов, а устройства постоянно «выкрикивают» его вне дома.")

    score = min(score, 100)
    return Assessment(protocol, score, level_for(score), issues, recs)


def assess_all(networks: list[Network]) -> list[tuple[Network, Assessment]]:
    networks = split_hidden(networks)
    by_ssid: dict[str, set[str]] = defaultdict(set)
    for net in networks:
        if not net.hidden:
            by_ssid[net.ssid].add(detect_protocol(net.auth, net.encryption))
    results = [(net, assess(net, by_ssid.get(net.ssid))) for net in networks]
    results.sort(key=lambda r: (-r[1].score, -r[0].signal))
    return results


def summary(results: list[tuple[Network, Assessment]]) -> dict:
    levels = {lvl: 0 for lvl in LEVEL_ORDER}
    protocols: dict[str, int] = defaultdict(int)
    for _, a in results:
        levels[a.level] += 1
        protocols[a.protocol] += 1
    total = len(results)
    unsafe = levels["critical"] + levels["high"]
    wpa3 = protocols.get("wpa3-sae", 0) + protocols.get("wpa3-ent", 0)
    return {
        "total": total,
        "aps": sum(len(n.aps) for n, _ in results),
        "levels": levels,
        "protocols": dict(sorted(protocols.items(), key=lambda kv: -kv[1])),
        "unsafe_pct": round(100 * unsafe / total) if total else 0,
        "wpa3_pct": round(100 * wpa3 / total) if total else 0,
        "avg_score": round(sum(a.score for _, a in results) / total) if total else 0,
    }
