"""Демонстрационные данные — для показа программы на компьютере без Wi-Fi адаптера.

Это вымышленный вывод `netsh wlan show networks mode=bssid`, в котором собраны
все типы защиты, включая признак поддельной сети (Evil Twin).
"""
from __future__ import annotations

from .scanner import InterfaceInfo, Network, parse_networks


def _net(i: int, ssid: str, auth: str, enc: str, aps: list[tuple[str, int, str, str, int]],
         h2e: str | None = None) -> str:
    lines = [f"SSID {i} : {ssid}", "    Network type            : Infrastructure",
             f"    Authentication          : {auth}", f"    Encryption              : {enc}"]
    for j, (bssid, signal, radio, band, channel) in enumerate(aps, 1):
        lines += [f"    BSSID {j}                 : {bssid}",
                  f"         Signal             : {signal}%",
                  f"         Radio type         : {radio}",
                  f"         Band               : {band}",
                  f"         Channel            : {channel}"]
        if h2e:
            lines.append(f"         Hash-to-Element:   : {h2e}")
    return "\n".join(lines)


DEMO_NETSH = "\n\n".join([
    "Interface name : Wi-Fi\nThere are 14 networks currently visible.",
    _net(1, "Cafe_Free_WiFi", "Open", "None", [("a4:2b:b0:11:22:01", 88, "802.11n", "2.4 GHz", 6)]),
    _net(2, "Cafe_Free_WiFi", "WPA2-Personal", "CCMP", [("a4:2b:b0:11:22:02", 64, "802.11ac", "5 GHz", 36)]),
    _net(3, "OldRouter", "Shared", "WEP", [("00:1a:2b:3c:4d:5e", 41, "802.11g", "2.4 GHz", 1)]),
    _net(4, "Home_Network", "WPA-Personal", "TKIP", [("c0:25:e9:aa:bb:cc", 55, "802.11n", "2.4 GHz", 11)]),
    _net(5, "TP-LINK_7F3A", "WPA2-Personal", "CCMP", [("50:c7:bf:7f:3a:10", 72, "802.11n", "2.4 GHz", 6)]),
    _net(6, "Keenetic-4821", "WPA2-Personal", "TKIP", [("50:ff:20:48:21:00", 37, "802.11n", "2.4 GHz", 3)]),
    _net(7, "Aidana_5G", "WPA3-Personal", "CCMP", [("e8:48:b8:01:02:03", 81, "802.11ax", "5 GHz", 44)],
         h2e="Supported"),
    _net(8, "Smart_Home", "WPA3-Personal", "CCMP", [("e8:48:b8:01:02:99", 30, "802.11ax", "2.4 GHz", 1)],
         h2e="Not supported"),
    _net(9, "University-Staff", "WPA2-Enterprise", "CCMP",
         [("00:3a:9a:10:00:01", 67, "802.11ac", "5 GHz", 52), ("00:3a:9a:10:00:02", 45, "802.11n", "2.4 GHz", 11)]),
    _net(10, "University-Secure", "WPA3-Enterprise", "GCMP-256", [("00:3a:9a:10:00:11", 60, "802.11ax", "5 GHz", 100)]),
    _net(11, "Guest_OWE", "OWE", "CCMP", [("9c:53:22:00:00:01", 49, "802.11ax", "5 GHz", 149)]),
    _net(12, "", "WPA2-Personal", "CCMP", [("d8:07:b6:12:34:56", 26, "802.11n", "2.4 GHz", 6)]),
    _net(13, "AndroidAP_5382", "WPA2-Personal", "CCMP", [("5e:11:aa:53:82:00", 18, "802.11ac", "5 GHz", 157)]),
    _net(14, "Office_2.4", "WPA2-Personal", "CCMP", [("f4:f2:6d:00:11:22", 58, "802.11n", "2.4 GHz", 1)]),
])


def demo_networks() -> list[Network]:
    return parse_networks(DEMO_NETSH)


def demo_interface() -> InterfaceInfo:
    return InterfaceInfo(name="Wi-Fi", state="connected", ssid="Cafe_Free_WiFi", bssid="a4:2b:b0:11:22:01",
                         radio="802.11n", auth="Open", encryption="None", band="2.4 GHz", channel=6, signal=88)
