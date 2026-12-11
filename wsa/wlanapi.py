"""Чтение эфира через Native Wi-Fi API (wlanapi.dll) и разбор информационных элементов beacon-кадров.

В отличие от netsh, WlanGetNetworkBssList возвращает каждую точку доступа (BSSID) отдельно вместе с
«сырыми» информационными элементами (IE). Из них пассивно определяются:
  * RSN IE (id 48): шифры, методы аутентификации (AKM: PSK, SAE, 802.1X, OWE), флаги PMF (MFPC/MFPR);
  * RSNX IE (id 244): поддержка Hash-to-Element для SAE;
  * WPA IE и WPS IE (vendor-specific, id 221, OUI 00:50:F2, типы 1 и 4): WPA первого поколения и включённый WPS.
Сканирование запускается WlanScan, а результат читается после уведомления wlan_notification_acm_scan_complete
(как рекомендует документация Microsoft), с ограничением времени ожидания.
"""
from __future__ import annotations

import struct
import sys
import threading
import time
from dataclasses import dataclass, field

# ------------------------------------------------------------------ разбор IE (не зависит от Windows)
CIPHERS = {1: "WEP-40", 2: "TKIP", 4: "CCMP", 5: "WEP-104", 8: "GCMP", 9: "GCMP-256", 10: "CCMP-256"}
AKMS = {1: "802.1X", 2: "PSK", 3: "FT-802.1X", 4: "FT-PSK", 5: "802.1X-SHA256", 6: "PSK-SHA256",
        8: "SAE", 9: "FT-SAE", 12: "802.1X-SuiteB-192", 18: "OWE", 24: "SAE-EXT-KEY", 25: "FT-SAE-EXT-KEY"}


@dataclass
class IEInfo:
    rsn: bool = False
    wpa1: bool = False
    pairwise: list[str] = field(default_factory=list)
    akm: list[str] = field(default_factory=list)
    mfpc: bool = False          # PMF поддерживается
    mfpr: bool = False          # PMF обязателен
    h2e: bool | None = None     # SAE Hash-to-Element (RSNX IE)
    wps: bool = False           # WPS IE присутствует в beacon
    wps_configured: bool | None = None
    wps_locked: bool | None = None

    @property
    def pmf(self) -> str:
        if self.mfpr:
            return "required"
        if self.mfpc:
            return "capable"
        return "none" if self.rsn else ""


def iter_ies(data: bytes):
    i = 0
    while i + 2 <= len(data):
        eid, ln = data[i], data[i + 1]
        body = data[i + 2:i + 2 + ln]
        if len(body) < ln:
            break
        yield eid, body
        i += 2 + ln


def _suites(body: bytes, pos: int):
    if pos + 2 > len(body):
        return [], pos
    count = struct.unpack_from("<H", body, pos)[0]
    pos += 2
    out = []
    for _ in range(count):
        if pos + 4 > len(body):
            break
        out.append(body[pos + 3])  # OUI (3 байта) + тип
        pos += 4
    return out, pos


def parse_rsn(body: bytes, info: IEInfo) -> None:
    info.rsn = True
    pos = 2 + 4  # version + group cipher
    pairwise, pos = _suites(body, pos)
    akm, pos = _suites(body, pos)
    info.pairwise = [CIPHERS.get(c, f"#{c}") for c in pairwise]
    info.akm = [AKMS.get(a, f"#{a}") for a in akm]
    if pos + 2 <= len(body):
        caps = struct.unpack_from("<H", body, pos)[0]
        info.mfpr = bool(caps & (1 << 6))
        info.mfpc = bool(caps & (1 << 7))


def parse_wps(body: bytes, info: IEInfo) -> None:
    info.wps = True
    i = 4  # OUI + тип
    while i + 4 <= len(body):
        t, ln = struct.unpack_from(">HH", body, i)
        val = body[i + 4:i + 4 + ln]
        if t == 0x1044 and val:      # Wi-Fi Protected Setup State: 1 — не настроен, 2 — настроен
            info.wps_configured = val[0] == 2
        elif t == 0x1057 and val:    # AP Setup Locked
            info.wps_locked = val[0] == 1
        i += 4 + ln


def parse_ies(data: bytes) -> IEInfo:
    info = IEInfo()
    for eid, body in iter_ies(data):
        if eid == 48:
            parse_rsn(body, info)
        elif eid == 244 and body:   # RSNX: бит 5 — SAE Hash-to-Element
            info.h2e = bool(body[0] & (1 << 5))
        elif eid == 221 and len(body) >= 4 and body[:3] == b"\x00\x50\xf2":
            if body[3] == 1:
                info.wpa1 = True
                if not info.rsn:
                    _, pos = _suites(body, 4 + 2 + 4)
                    akm, _ = _suites(body, pos)
                    info.akm = info.akm or [AKMS.get(a, f"#{a}") for a in akm]
            elif body[3] == 4:
                parse_wps(body, info)
    return info


def auth_from_ie(info: IEInfo, privacy: bool) -> tuple[str, str]:
    """Перевести IE в строки «аутентификация / шифр» в стиле netsh."""
    akm = set(info.akm)
    cipher = "/".join(dict.fromkeys(info.pairwise)) or ("WEP" if privacy and not info.rsn and not info.wpa1 else "None")
    enterprise = bool(akm & {"802.1X", "FT-802.1X", "802.1X-SHA256", "802.1X-SuiteB-192"})
    sae = bool(akm & {"SAE", "FT-SAE", "SAE-EXT-KEY", "FT-SAE-EXT-KEY"})
    psk = bool(akm & {"PSK", "FT-PSK", "PSK-SHA256"})
    if info.rsn:
        if "OWE" in akm:
            return "OWE", cipher
        if "802.1X-SuiteB-192" in akm:
            return "WPA3-Enterprise 192 Bits", cipher
        if sae and psk:
            return "WPA2/WPA3-Personal", cipher
        if sae:
            return "WPA3-Personal", cipher
        if enterprise:
            return ("WPA3-Enterprise" if info.mfpr else "WPA2-Enterprise"), cipher
        return "WPA2-Personal", cipher
    if info.wpa1:
        return ("WPA-Enterprise" if enterprise else "WPA-Personal"), cipher or "TKIP"
    if privacy:
        return "Open", "WEP"
    return "Open", "None"


def freq_to_channel(khz: int) -> tuple[int | None, str]:
    mhz = khz // 1000
    if 2412 <= mhz <= 2472:
        return (mhz - 2407) // 5, "2.4 GHz"
    if mhz == 2484:
        return 14, "2.4 GHz"
    if 5150 <= mhz <= 5895:
        return (mhz - 5000) // 5, "5 GHz"
    if 5925 <= mhz <= 7125:
        return (mhz - 5950) // 5, "6 GHz"
    return None, ""


PHY = {4: "802.11a", 5: "802.11b", 6: "802.11g", 7: "802.11n", 8: "802.11ac", 9: "802.11ad", 10: "802.11ax",
       11: "802.11be"}


@dataclass
class BssEntry:
    ssid: str
    bssid: str
    rssi: int
    quality: int
    channel: int | None
    band: str
    radio: str
    auth: str
    encryption: str
    ie: IEInfo


# ------------------------------------------------------------------ ctypes (только Windows)
class WlanError(RuntimeError):
    pass


if sys.platform == "win32":
    import ctypes
    from ctypes import (POINTER, Structure, WINFUNCTYPE, byref, c_bool, c_long, c_ubyte, c_uint, c_ulong,
                        c_ulonglong, c_ushort, c_void_p, c_wchar, cast)

    class GUID(Structure):
        _fields_ = [("Data1", c_ulong), ("Data2", c_ushort), ("Data3", c_ushort), ("Data4", c_ubyte * 8)]

    class WLAN_INTERFACE_INFO(Structure):
        _fields_ = [("InterfaceGuid", GUID), ("strInterfaceDescription", c_wchar * 256), ("isState", c_uint)]

    class WLAN_INTERFACE_INFO_LIST(Structure):
        _fields_ = [("dwNumberOfItems", c_ulong), ("dwIndex", c_ulong), ("InterfaceInfo", WLAN_INTERFACE_INFO * 1)]

    class DOT11_SSID(Structure):
        _fields_ = [("uSSIDLength", c_ulong), ("ucSSID", c_ubyte * 32)]

    class WLAN_RATE_SET(Structure):
        _fields_ = [("uRateSetLength", c_ulong), ("usRateSet", c_ushort * 126)]

    class WLAN_BSS_ENTRY(Structure):
        _fields_ = [("dot11Ssid", DOT11_SSID), ("uPhyId", c_ulong), ("dot11Bssid", c_ubyte * 6),
                    ("dot11BssType", c_uint), ("dot11BssPhyType", c_uint), ("lRssi", c_long),
                    ("uLinkQuality", c_ulong), ("bInRegDomain", c_ubyte), ("usBeaconPeriod", c_ushort),
                    ("ullTimestamp", c_ulonglong), ("ullHostTimestamp", c_ulonglong),
                    ("usCapabilityInformation", c_ushort), ("ulChCenterFrequency", c_ulong),
                    ("wlanRateSet", WLAN_RATE_SET), ("ulIeOffset", c_ulong), ("ulIeSize", c_ulong)]

    class WLAN_BSS_LIST(Structure):
        _fields_ = [("dwTotalSize", c_ulong), ("dwNumberOfItems", c_ulong), ("wlanBssEntries", WLAN_BSS_ENTRY * 1)]

    class WLAN_NOTIFICATION_DATA(Structure):
        _fields_ = [("NotificationSource", c_ulong), ("NotificationCode", c_ulong), ("InterfaceGuid", GUID),
                    ("dwDataSize", c_ulong), ("pData", c_void_p)]

    CALLBACK = WINFUNCTYPE(None, POINTER(WLAN_NOTIFICATION_DATA), c_void_p)
    SOURCE_ACM = 0x08
    ACM_SCAN_COMPLETE, ACM_SCAN_FAIL = 7, 8


class WlanClient:
    """Обёртка над wlanapi.dll: сканирование с ожиданием уведомления и чтение списка BSS."""

    def __init__(self):
        if sys.platform != "win32":
            raise WlanError("Native Wi-Fi API доступен только в Windows")
        self.api = ctypes.windll.wlanapi
        self.handle = c_void_p()
        ver = c_ulong()
        if self.api.WlanOpenHandle(2, None, byref(ver), byref(self.handle)) != 0:
            raise WlanError("WlanOpenHandle: служба WLAN недоступна")
        self.done = threading.Event()
        self.failed = False
        self._cb = CALLBACK(self._on_notify)
        prev = c_ulong()
        self.notify_ok = self.api.WlanRegisterNotification(self.handle, SOURCE_ACM, c_bool(True), self._cb,
                                                           None, None, byref(prev)) == 0

    def _on_notify(self, data, _ctx):
        code = data.contents.NotificationCode
        if data.contents.NotificationSource == SOURCE_ACM and code in (ACM_SCAN_COMPLETE, ACM_SCAN_FAIL):
            self.failed = code == ACM_SCAN_FAIL
            self.done.set()

    def interfaces(self) -> list:
        plist = POINTER(WLAN_INTERFACE_INFO_LIST)()
        if self.api.WlanEnumInterfaces(self.handle, None, byref(plist)) != 0:
            raise WlanError("WlanEnumInterfaces")
        n = plist.contents.dwNumberOfItems
        items = cast(byref(plist.contents.InterfaceInfo), POINTER(WLAN_INTERFACE_INFO * n)).contents
        guids = [GUID.from_buffer_copy(i.InterfaceGuid) for i in items]
        self.api.WlanFreeMemory(plist)
        if not guids:
            raise WlanError("Wi-Fi адаптер не найден")
        return guids

    def scan(self, timeout: float = 10.0) -> float | None:
        """Запустить сканирование и дождаться уведомления; вернуть время до завершения (с) или None."""
        self.done.clear()
        t0 = time.perf_counter()
        for g in self.interfaces():
            self.api.WlanScan(self.handle, byref(g), None, None, None)
        if not self.notify_ok:
            time.sleep(4)
            return None
        ok = self.done.wait(timeout)
        return round(time.perf_counter() - t0, 3) if ok and not self.failed else None

    def bss_list(self) -> list[BssEntry]:
        out: list[BssEntry] = []
        for g in self.interfaces():
            plist = POINTER(WLAN_BSS_LIST)()
            if self.api.WlanGetNetworkBssList(self.handle, byref(g), None, 3, c_bool(False), None,
                                              byref(plist)) != 0:
                continue
            n = plist.contents.dwNumberOfItems
            base = ctypes.addressof(plist.contents.wlanBssEntries)
            size = ctypes.sizeof(WLAN_BSS_ENTRY)
            for k in range(n):
                addr = base + k * size
                e = WLAN_BSS_ENTRY.from_address(addr)
                raw = bytes(e.dot11Ssid.ucSSID[:e.dot11Ssid.uSSIDLength])
                ssid = "" if not raw.strip(b"\x00") else raw.decode("utf-8", errors="replace")
                ie = ctypes.string_at(addr + e.ulIeOffset, e.ulIeSize) if e.ulIeSize else b""
                info = parse_ies(ie)
                privacy = bool(e.usCapabilityInformation & 0x0010)
                auth, enc = auth_from_ie(info, privacy)
                ch, band = freq_to_channel(e.ulChCenterFrequency)
                out.append(BssEntry(ssid=ssid, bssid=":".join(f"{b:02x}" for b in e.dot11Bssid), rssi=e.lRssi,
                                    quality=e.uLinkQuality, channel=ch, band=band,
                                    radio=PHY.get(e.dot11BssPhyType, ""), auth=auth, encryption=enc, ie=info))
            self.api.WlanFreeMemory(plist)
        return out

    def close(self):
        if self.handle:
            self.api.WlanCloseHandle(self.handle, None)
            self.handle = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
