"""Пассивное сканирование Wi-Fi сетей через `netsh wlan`.

Программа только читает информацию, которую точки доступа сами передают в эфир
(beacon-кадры): имя сети, тип аутентификации, шифр, канал, уровень сигнала.
Никаких подключений к чужим сетям и перехвата трафика не выполняется.
Поддерживается английский и русский вывод netsh.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import netsh

LINE_RE = re.compile(r"^\s*(.+?)\s*:(?:\s+(.*))?$")

FIELD_ALIASES = {
    "network_type": ("network type", "тип сети"),
    "auth": ("authentication", "проверка подлинности", "аутентификация"),
    "encryption": ("encryption", "шифрование", "cipher", "шифр"),
    "signal": ("signal", "сигнал"),
    "radio": ("radio type", "тип радио", "тип радиомодуля", "тип радиосвязи"),
    "band": ("band", "диапазон"),
    "channel": ("channel", "канал"),
    "h2e": ("hash-to-element",),
    "state": ("state", "состояние"),
    "profile": ("profile", "профиль"),
    "name": ("name", "имя"),
    "description": ("description", "описание"),
    "ssid": ("ssid",),
    "bssid": ("bssid",),
}


class ScanError(RuntimeError):
    pass


@dataclass
class AccessPoint:
    bssid: str
    signal: int = 0
    radio: str = ""
    band: str = ""
    channel: int | None = None
    h2e: str = ""
    pmf: str = ""              # required / capable / none (из RSN IE; netsh не показывает)
    wps: bool | None = None    # WPS IE в beacon (None — неизвестно, netsh не показывает)


@dataclass
class Network:
    ssid: str
    auth: str = ""
    encryption: str = ""
    network_type: str = ""
    aps: list[AccessPoint] = field(default_factory=list)

    @property
    def hidden(self) -> bool:
        return not self.ssid.strip()

    @property
    def display_ssid(self) -> str:
        return self.ssid if not self.hidden else "<скрытая сеть>"

    @property
    def signal(self) -> int:
        return max((ap.signal for ap in self.aps), default=0)

    @property
    def channels(self) -> list[int]:
        return sorted({ap.channel for ap in self.aps if ap.channel})

    @property
    def bands(self) -> list[str]:
        return sorted({ap.band for ap in self.aps if ap.band})

    @property
    def radios(self) -> list[str]:
        return sorted({ap.radio for ap in self.aps if ap.radio})

    @property
    def h2e_supported(self) -> bool | None:
        values = [ap.h2e.lower() for ap in self.aps if ap.h2e]
        if not values:
            return None
        return any(v.startswith(("supported", "поддерж")) for v in values)

    @property
    def wps(self) -> bool | None:
        vals = [ap.wps for ap in self.aps if ap.wps is not None]
        return any(vals) if vals else None

    @property
    def pmf(self) -> str:
        vals = {ap.pmf for ap in self.aps if ap.pmf}
        for level in ("none", "capable", "required"):  # худший случай среди точек сети
            if level in vals:
                return level
        return ""


@dataclass
class InterfaceInfo:
    name: str = ""
    description: str = ""
    state: str = ""
    ssid: str = ""
    bssid: str = ""
    radio: str = ""
    auth: str = ""
    encryption: str = ""
    band: str = ""
    channel: int | None = None
    signal: int = 0
    profile: str = ""

    @property
    def connected(self) -> bool:
        return bool(self.ssid)


def _field(key: str) -> str | None:
    key = key.strip().lower()
    for name, aliases in FIELD_ALIASES.items():
        if key in aliases:
            return name
    return None


def _int(value: str) -> int | None:
    m = re.search(r"\d+", value)
    return int(m.group()) if m else None


def _split(line: str) -> tuple[str, str] | None:
    m = LINE_RE.match(line.rstrip())
    if not m:
        return None
    key = m.group(1).strip().lower()
    value = (m.group(2) or "").strip()
    if value.startswith(":"):  # строки вида "Hash-to-Element:   : Supported"
        value = value[1:].strip()
    return key, value


def check_errors(text: str) -> None:
    low = text.lower()
    if "location" in low and "permission" in low or "расположен" in low:
        raise ScanError("Windows запрещает доступ к списку сетей: включите «Службы определения "
                        "местоположения» в Параметры → Конфиденциальность → Расположение.")
    if "wlansvc" in low or "wlan autoconfig" in low or "автонастройки wlan" in low:
        raise ScanError("Служба автонастройки WLAN не запущена или на компьютере нет Wi-Fi адаптера.")
    if "there is no wireless interface" in low or "нет беспроводного интерфейса" in low:
        raise ScanError("На компьютере не найден Wi-Fi адаптер.")


def parse_networks(text: str) -> list[Network]:
    networks: list[Network] = []
    current: Network | None = None
    ap: AccessPoint | None = None
    for line in text.splitlines():
        parsed = _split(line)
        if not parsed:
            continue
        key, value = parsed
        if re.fullmatch(r"ssid\s+\d+", key):
            current = Network(ssid=value)
            networks.append(current)
            ap = None
            continue
        if current is None:
            continue
        if re.fullmatch(r"bssid\s+\d+", key):
            ap = AccessPoint(bssid=value.lower())
            current.aps.append(ap)
            continue
        name = _field(key)
        if ap is None:
            if name == "auth":
                current.auth = value
            elif name == "encryption":
                current.encryption = value
            elif name == "network_type":
                current.network_type = value
        else:
            if name == "signal":
                ap.signal = _int(value) or 0
            elif name == "radio":
                ap.radio = value
            elif name == "band":
                ap.band = value
            elif name == "channel":
                ap.channel = _int(value)
            elif name == "h2e":
                ap.h2e = value
    return networks


def parse_interfaces(text: str) -> list[InterfaceInfo]:
    result: list[InterfaceInfo] = []
    cur: InterfaceInfo | None = None
    for line in text.splitlines():
        parsed = _split(line)
        if not parsed:
            continue
        key, value = parsed
        name = _field(key)
        if name == "name":
            cur = InterfaceInfo(name=value)
            result.append(cur)
            continue
        if cur is None or name is None:
            continue
        if name == "channel":
            cur.channel = _int(value)
        elif name == "signal":
            cur.signal = _int(value) or 0
        elif hasattr(cur, name):
            setattr(cur, name, value)
    return result


def trigger_scan() -> bool:
    """Попросить драйвер заново просканировать эфир (Native Wi-Fi API, WlanScan).

    Без этого netsh возвращает кэш последнего фонового сканирования Windows.
    """
    try:
        import ctypes
        from ctypes import POINTER, Structure, byref, c_ubyte, c_uint, c_ulong, c_ushort, c_void_p, c_wchar, cast

        class GUID(Structure):
            _fields_ = [("Data1", c_ulong), ("Data2", c_ushort), ("Data3", c_ushort), ("Data4", c_ubyte * 8)]

        class WLAN_INTERFACE_INFO(Structure):
            _fields_ = [("InterfaceGuid", GUID), ("strInterfaceDescription", c_wchar * 256), ("isState", c_uint)]

        class WLAN_INTERFACE_INFO_LIST(Structure):
            _fields_ = [("dwNumberOfItems", c_ulong), ("dwIndex", c_ulong), ("InterfaceInfo", WLAN_INTERFACE_INFO * 1)]

        wlan = ctypes.windll.wlanapi
        handle, version = c_void_p(), c_ulong()
        if wlan.WlanOpenHandle(2, None, byref(version), byref(handle)) != 0:
            return False
        try:
            plist = POINTER(WLAN_INTERFACE_INFO_LIST)()
            if wlan.WlanEnumInterfaces(handle, None, byref(plist)) != 0:
                return False
            count = plist.contents.dwNumberOfItems
            items = cast(byref(plist.contents.InterfaceInfo), POINTER(WLAN_INTERFACE_INFO * count)).contents
            ok = any(wlan.WlanScan(handle, byref(item.InterfaceGuid), None, None, None) == 0 for item in items)
            wlan.WlanFreeMemory(plist)
            return ok
        finally:
            wlan.WlanCloseHandle(handle, None)
    except Exception:
        return False


def split_hidden(networks: list[Network]) -> list[Network]:
    """netsh объединяет разные скрытые точки доступа с одинаковой защитой в одну запись «SSID n : ».
    Это не одна сеть, поэтому каждая скрытая точка доступа рассматривается отдельно."""
    out: list[Network] = []
    for n in networks:
        if n.hidden and len(n.aps) > 1:
            out += [Network(ssid="", auth=n.auth, encryption=n.encryption, network_type=n.network_type, aps=[ap])
                    for ap in n.aps]
        else:
            out.append(n)
    return out


def networks_from_bss(entries) -> list[Network]:
    """Собрать сети из списка BSS (Native Wi-Fi API): видимые — по SSID и защите, скрытые — по BSSID."""
    groups: dict[tuple, Network] = {}
    for e in entries:
        key = (e.ssid, e.auth, e.encryption) if e.ssid else ("", e.bssid)
        net = groups.setdefault(key, Network(ssid=e.ssid, auth=e.auth, encryption=e.encryption,
                                             network_type="Infrastructure"))
        h2e = "" if e.ie.h2e is None else ("Supported" if e.ie.h2e else "Not supported")
        net.aps.append(AccessPoint(bssid=e.bssid, signal=e.quality, radio=e.radio, band=e.band, channel=e.channel,
                                   h2e=h2e, pmf=e.ie.pmf, wps=e.ie.wps))
    return list(groups.values())


def scan_networks(refresh: bool = True, method: str = "auto") -> list[Network]:
    """method: "api" — Native Wi-Fi API с ожиданием уведомления о завершении сканирования (по умолчанию),
    "netsh" — разбор вывода netsh (запасной путь)."""
    if method in ("auto", "api"):
        try:
            from .wlanapi import WlanClient

            with WlanClient() as client:
                if refresh:
                    client.scan()
                entries = client.bss_list()
            if entries or method == "api":
                return networks_from_bss(entries)
        except Exception:
            if method == "api":
                raise
    if refresh and trigger_scan():
        import time

        time.sleep(4)  # драйверу нужно 2–4 с, чтобы обойти все каналы
    text = netsh.run("netsh wlan show networks mode=bssid")
    check_errors(text)
    networks = split_hidden(parse_networks(text))
    if not networks and "ssid" not in text.lower():
        raise ScanError("Сети не найдены. Убедитесь, что Wi-Fi включён.\n\nОтвет netsh:\n" + text.strip()[:500])
    return networks


def current_connection() -> InterfaceInfo | None:
    text = netsh.run("netsh wlan show interfaces")
    for iface in parse_interfaces(text):
        if iface.connected:
            return iface
    return None


def channel_load(networks: list[Network]) -> dict[str, dict[int, int]]:
    """Сколько точек доступа работает на каждом канале (раздельно для 2.4 и 5 ГГц)."""
    load: dict[str, dict[int, int]] = {"2.4": {}, "5": {}}
    for net in networks:
        for ap in net.aps:
            if not ap.channel:
                continue
            band = "2.4" if ap.channel <= 14 else "5"
            load[band][ap.channel] = load[band].get(ap.channel, 0) + 1
    return load


def best_24_channel(networks: list[Network], exclude: set[str] | frozenset = frozenset()) -> tuple[int, dict]:
    """Наименее загруженный из непересекающихся каналов 1/6/11 (с учётом соседних каналов).

    exclude — BSSID собственных точек доступа: их сигнал не является помехой для самих себя.
    """
    weighted = {1: 0.0, 6: 0.0, 11: 0.0}
    for net in networks:
        for ap in net.aps:
            if ap.bssid in exclude:
                continue
            if ap.channel and ap.channel <= 14:
                for target in weighted:
                    distance = abs(ap.channel - target)
                    if distance < 5:  # каналы шириной 20 МГц перекрываются при разнице < 5
                        weighted[target] += (1 - distance / 5) * (ap.signal or 50) / 100
    best = min(weighted, key=weighted.get)
    return best, {k: round(v, 2) for k, v in weighted.items()}


MIN_CHANNEL_MARGIN = 0.45  # ≈ стандартное отклонение индекса между сканированиями (эксперимент E1: 0,40–0,44)


def channel_advice(networks: list[Network], current: int | None = None,
                   exclude: set[str] | frozenset = frozenset()) -> dict:
    """Рекомендация канала с проверкой значимости: если выигрыш меньше MIN_CHANNEL_MARGIN — менять не нужно."""
    best, w = best_24_channel(networks, exclude)
    ranked = sorted(w.values())
    margin = round(ranked[1] - ranked[0], 2)
    ref = current if current in w else None
    gain = round(w[ref] - w[best], 2) if ref else margin
    significant = gain >= MIN_CHANNEL_MARGIN and best != ref
    return {"best": best, "weights": w, "margin": margin, "current": ref, "gain": gain, "significant": significant}


def channel_advice_series(scans: list[list[Network]], current: int | None = None,
                          exclude: set[str] | frozenset = frozenset()) -> dict:
    """Рекомендация по серии сканирований: индексы усредняются, решение — по среднему.

    Эксперимент E1 показал, что по одному сканированию лучший канал меняется примерно в каждом
    четвёртом случае, поэтому окончательная рекомендация строится по нескольким сканированиям.
    """
    import statistics

    per = [best_24_channel(nets, exclude)[1] for nets in scans if nets]
    if not per:
        return channel_advice([], current, exclude)
    mean = {c: round(statistics.mean(w[c] for w in per), 2) for c in (1, 6, 11)}
    sd = {c: round(statistics.stdev(w[c] for w in per), 2) if len(per) > 1 else 0.0 for c in (1, 6, 11)}
    best = min(mean, key=mean.get)
    ranked = sorted(mean.values())
    ref = current if current in mean else None
    gain = round(mean[ref] - mean[best], 2) if ref else round(ranked[1] - ranked[0], 2)
    return {"best": best, "weights": mean, "sd": sd, "scans": len(per), "margin": round(ranked[1] - ranked[0], 2),
            "current": ref, "gain": gain, "significant": gain >= MIN_CHANNEL_MARGIN and best != ref}
