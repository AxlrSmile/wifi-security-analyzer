"""Проверка защищённости собственного компьютера и текущего Wi-Fi подключения."""
from __future__ import annotations

import re
from dataclasses import dataclass

from . import netsh
from .risk import PROTOCOLS, detect_protocol, level_for
from .scanner import InterfaceInfo, current_connection

STATUS_LABEL = {"ok": "Хорошо", "warn": "Внимание", "bad": "Опасно", "info": "Информация"}
STATUS_COLOR = {"ok": "#2b8a3e", "warn": "#a67c00", "bad": "#b42318", "info": "#1864ab"}

VPN_RE = re.compile(r"vpn|wireguard|wintun|openvpn|tap-windows|\btap\b|\btun\b|fortinet|anyconnect|"
                    r"globalprotect|nordlynx|proton|outline|amnezia|ikev2|l2tp|pptp|sstp", re.I)


@dataclass
class Check:
    title: str
    status: str
    details: str
    recommendation: str = ""


def check_connection(iface: InterfaceInfo | None, vpn_on: bool) -> Check:
    if iface is None:
        return Check("Текущее Wi-Fi подключение", "info", "Компьютер не подключён к Wi-Fi.")
    proto = detect_protocol(iface.auth, iface.encryption)
    level = level_for(PROTOCOLS[proto]["score"])
    details = (f"Сеть «{iface.ssid}», защита: {iface.auth or '?'}, шифр: {iface.encryption or '?'}, "
               f"канал {iface.channel or '?'} ({iface.band or iface.radio}), сигнал {iface.signal}%.")
    if proto in ("open", "wep"):
        status = "warn" if vpn_on else "bad"
        rec = ("Трафик защищён VPN, но лучше избегать этой сети." if vpn_on else
               "Вы подключены к незащищённой сети! Включите VPN или используйте мобильный интернет.")
    elif level in ("critical", "high"):
        status, rec = "bad", "Сеть использует устаревшую защиту. Перейдите на WPA2-AES или WPA3."
    elif proto in ("wpa2-psk", "owe"):
        status, rec = "warn", ("Защита приемлемая. Если это ваш роутер — включите WPA3 (или WPA2/WPA3) "
                               "и используйте пароль от 12 символов.")
    else:
        status, rec = "ok", "Используется современная защита."
    return Check("Текущее Wi-Fi подключение", status, details, rec)


def check_firewall() -> Check:
    text = netsh.run("netsh advfirewall show allprofiles state")
    states = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].lower() in ("state", "состояние"):
            value = parts[-1].lower()
            states.append(value in ("on", "вкл", "включить", "включено", "вкл."))
    if not states:
        return Check("Брандмауэр Windows", "info", "Не удалось определить состояние брандмауэра.")
    names = ["доменный", "частный", "общий"][: len(states)]
    off = [n for n, s in zip(names, states) if not s]
    if not off:
        return Check("Брандмауэр Windows", "ok", "Включён для всех профилей сети.")
    return Check("Брандмауэр Windows", "bad", f"Выключен для профилей: {', '.join(off)}.",
                 "Включите брандмауэр: Параметры → Безопасность Windows → Брандмауэр.")


def detect_vpn() -> tuple[bool, list[str]]:
    script = ("Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | "
              "ForEach-Object { $_.Name + ' | ' + $_.InterfaceDescription }; "
              "Get-VpnConnection -ErrorAction SilentlyContinue | "
              "Where-Object {$_.ConnectionStatus -eq 'Connected'} | ForEach-Object { 'VPN | ' + $_.Name }")
    text = netsh.run(f'powershell -NoProfile -NonInteractive -Command "{script}"')
    found = [line.strip() for line in text.splitlines() if line.strip() and VPN_RE.search(line)]
    return bool(found), found


def check_vpn(vpn_on: bool, adapters: list[str]) -> Check:
    if vpn_on:
        return Check("VPN-подключение", "ok", "Активен VPN-адаптер: " + "; ".join(adapters[:3]))
    return Check("VPN-подключение", "info", "Активное VPN-подключение не обнаружено.",
                 "В публичных и открытых сетях используйте VPN (WireGuard, IPsec/IKEv2, OpenVPN).")


def saved_profiles(limit: int = 40) -> list[dict]:
    text = netsh.run("netsh wlan show profiles")
    names = []
    for line in text.splitlines():
        m = re.match(r"^\s*(all user profile|current user profile|все профили пользователей|"
                     r"профиль текущего пользователя|профиль всех пользователей)\s*:\s*(.+)$", line, re.I)
        if m:
            names.append(m.group(2).strip())
    profiles = []
    for name in names[:limit]:
        if '"' in name:
            continue
        info = netsh.run(f'netsh wlan show profile name="{name}"')
        auth, auto = "", False
        for line in info.splitlines():
            m = re.match(r"^\s*(.+?)\s*:\s*(.*)$", line)
            if not m:
                continue
            key, value = m.group(1).strip().lower(), m.group(2).strip()
            if key in ("authentication", "проверка подлинности") and not auth:
                auth = value
            elif key in ("connection mode", "режим подключения"):
                auto = "auto" in value.lower() or "автомат" in value.lower()
        profiles.append({"name": name, "auth": auth, "auto": auto,
                         "protocol": detect_protocol(auth, "")})
    for name in names[limit:]:  # остальные профили учитываем только в общем количестве
        profiles.append({"name": name, "auth": "", "auto": False, "protocol": "unknown"})
    return profiles


def check_profiles(profiles: list[dict]) -> Check:
    risky = [p["name"] for p in profiles if p["protocol"] in ("open", "wep") and p["auto"]]
    if risky:
        return Check("Сохранённые Wi-Fi профили", "bad",
                     f"Всего профилей: {len(profiles)}. Открытые сети с автоподключением: "
                     + ", ".join(risky[:8]),
                     "Злоумышленник может создать сеть с таким же именем, и компьютер подключится к ней сам. "
                     "Удалите профили: netsh wlan delete profile name=\"ИМЯ\".")
    if len(profiles) > 15:
        return Check("Сохранённые Wi-Fi профили", "warn",
                     f"Сохранено {len(profiles)} профилей сетей.",
                     "Удалите профили сетей, которыми больше не пользуетесь.")
    return Check("Сохранённые Wi-Fi профили", "ok",
                 f"Сохранено профилей: {len(profiles)}; открытых сетей с автоподключением нет.")


def run_all() -> tuple[list[Check], InterfaceInfo | None]:
    checks: list[Check] = []
    try:
        vpn_on, adapters = detect_vpn()
    except Exception:
        vpn_on, adapters = False, []
    iface = None
    try:
        iface = current_connection()
        checks.append(check_connection(iface, vpn_on))
    except Exception as exc:
        checks.append(Check("Текущее Wi-Fi подключение", "info", f"Ошибка: {exc}"))
    checks.append(check_vpn(vpn_on, adapters))
    for func in (check_firewall, lambda: check_profiles(saved_profiles())):
        try:
            checks.append(func())
        except Exception as exc:
            checks.append(Check("Проверка", "info", f"Ошибка: {exc}"))
    return checks, iface
