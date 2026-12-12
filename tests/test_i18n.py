"""Тесты перевода интерфейса: у всех фраз, которые видит пользователь, есть казахский вариант."""
import re

import pytest

from wsa import i18n, password, system_checks
from wsa.demo import demo_interface, demo_networks
from wsa.risk import LEVELS, PROTOCOLS, assess, assess_all
from wsa.scanner import AccessPoint, InterfaceInfo, Network


@pytest.fixture(autouse=True)
def kazakh():
    old = i18n.get_lang()
    i18n.set_lang("kk", save=False)
    yield
    i18n.set_lang(old, save=False)


def assert_translated(s):
    out = i18n.t(s)
    assert out != s, f"нет перевода: {s!r}"


def test_levels_and_statuses():
    for lv in LEVELS.values():
        assert_translated(lv["name"])
    for s in system_checks.STATUS_LABEL.values():
        assert_translated(s)


def test_all_protocol_texts():
    for p in PROTOCOLS.values():
        for s in p["issues"] + p["recs"]:
            assert_translated(s)


def test_modifier_texts():
    nets = [Network(ssid="Cafe", auth="Open", encryption="None", aps=[AccessPoint("a", 50)]),
            Network(ssid="Cafe", auth="WPA2-Personal", encryption="CCMP", aps=[AccessPoint("b", 50, wps=True, pmf="none")]),
            Network(ssid="TP-LINK_1234", auth="WPA3-Personal", encryption="CCMP", aps=[AccessPoint("c", 50, h2e="Not supported")]),
            Network(ssid="", auth="WPA2-Personal", encryption="CCMP", aps=[AccessPoint("d", 50)])]
    for _, a in assess_all(nets) + [(None, assess(n)) for n in demo_networks()]:
        for s in a.issues + a.recommendations:
            assert_translated(s)


def test_system_check_texts():
    checks = [system_checks.check_connection(demo_interface(), False),
              system_checks.check_connection(demo_interface(), True),
              system_checks.check_connection(InterfaceInfo(ssid="X", auth="WPA2-Personal", encryption="CCMP"), False),
              system_checks.check_connection(None, False),
              system_checks.check_vpn(False, []), system_checks.check_vpn(True, ["WireGuard | wg0"]),
              system_checks.check_profiles([{"name": "Free", "auth": "Open", "auto": True, "protocol": "open"}]),
              system_checks.check_profiles([{"name": f"n{i}", "auth": "WPA2", "auto": False, "protocol": "wpa2-psk"}
                                            for i in range(20)])]
    for c in checks:
        assert_translated(c.title)
        assert_translated(c.details)
        if c.recommendation:
            assert_translated(c.recommendation)


@pytest.mark.parametrize("pw", ["12345678", "87019583462", "15031998", "50418273", "Aidana2024", "almaty777",
                                "kitap-alma-tau-jol", "1q2w3e4r5t", "S@msung^", "Ab1!x", "t7#Qm!vR2@pLz9&w",
                                "kvtrmzqa", "aaa111bbb"])
def test_password_texts(pw):
    r = password.analyze(pw)
    assert_translated(r["verdict"])
    for n in r["notes"]:
        assert_translated(n)
    for tm in (r["time_gpu"], r["time_cluster"]):
        out = i18n.t(tm)
        assert not re.search(r"(лет|дней|часов|мгновенно|более)", out), out


def test_russian_mode_returns_original():
    i18n.set_lang("ru", save=False)
    assert i18n.t("Критический") == "Критический"


def test_pattern_keeps_values():
    s = "Сеть «Home», защита: WPA2-Personal, шифр: CCMP, канал 11 (2.4 GHz), сигнал 80%."
    out = i18n.t(s)
    assert "«Home»" in out and "11" in out and "80%" in out and out.startswith("Желі")
