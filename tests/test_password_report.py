"""Тесты оценки пароля, системных проверок и формирования отчётов."""
import csv
import json

import pytest

from wsa import password, report, system_checks
from wsa.demo import demo_interface, demo_networks
from wsa.risk import assess_all
from wsa.scanner import InterfaceInfo


# ------------------------------------------------------------------ пароль
@pytest.mark.parametrize("pw", ["12345678", "password", "qwerty123", "kazakhstan"])
def test_common_passwords_are_very_weak(pw):
    r = password.analyze(pw)
    assert r["verdict"] == "Очень слабый"
    assert r["bits"] <= 10


def test_phone_number_detected():
    r = password.analyze("87011234567")
    assert r["bits"] < 35
    assert any("телефон" in n for n in r["notes"])


def test_birth_date_detected():
    r = password.analyze("15031998")
    assert r["bits"] <= 15
    assert any("дату" in n for n in r["notes"])


def test_short_password_warning():
    assert any("не менее 8" in n for n in password.analyze("Ab1!x").get("notes"))


def test_long_random_password_is_strong():
    r = password.analyze("t7#Qm!vR2@pLz9&w")
    assert r["verdict"] in ("Надёжный", "Очень надёжный")
    assert r["bits"] > 80


def test_random_letters_not_treated_as_word():
    assert password.analyze("kvtrmzqa")["bits"] > 35


def test_passphrase_scored_by_words():
    r = password.analyze("kitap-alma-tau-jol")
    assert 50 < r["bits"] < 53
    assert any("слов" in n for n in r["notes"])


@pytest.mark.parametrize("pw", ["1q2w3e4r5t", "qwertyuiop", "zaq12wsx", "1qaz2wsx3edc"])
def test_keyboard_walks_are_weak(pw):
    assert password.analyze(pw)["bits"] < 30


def test_leet_dictionary_word_is_weak():
    r = password.analyze("S@msung^")
    assert r["bits"] < 30 and any("leet" in n for n in r["notes"])


def test_random_string_is_not_a_walk():
    assert password.keyboard_walk_len("k7Rm#q2X") < 6
    assert password.analyze("k7Rm#q2X")["bits"] > 50


def test_entropy_grows_with_length():
    assert password.analyze("Xk9#mP2!qa").get("bits") < password.analyze("Xk9#mP2!qaZ7$").get("bits")


def test_format_duration():
    assert password.format_duration(0.5) == "мгновенно"
    assert "минут" in password.format_duration(600)
    assert "лет" in password.format_duration(10 * 31_536_000)
    assert password.format_duration(1e20) == "более миллиона лет"


# ------------------------------------------------------------------ системные проверки
def test_open_network_without_vpn_is_bad():
    c = system_checks.check_connection(demo_interface(), vpn_on=False)
    assert c.status == "bad"


def test_open_network_with_vpn_is_warning():
    assert system_checks.check_connection(demo_interface(), vpn_on=True).status == "warn"


def test_wpa3_connection_ok():
    i = InterfaceInfo(ssid="X", auth="WPA3-Personal", encryption="CCMP")
    assert system_checks.check_connection(i, False).status == "ok"


def test_not_connected_is_info():
    assert system_checks.check_connection(None, False).status == "info"


def test_profiles_open_autoconnect_is_bad():
    profiles = [{"name": "Free_WiFi", "auth": "Open", "auto": True, "protocol": "open"},
                {"name": "Home", "auth": "WPA2-Personal", "auto": True, "protocol": "wpa2-psk"}]
    c = system_checks.check_profiles(profiles)
    assert c.status == "bad" and "Free_WiFi" in c.details


def test_vpn_regex():
    assert system_checks.VPN_RE.search("WireGuard Tunnel | wg0")
    assert system_checks.VPN_RE.search("TAP-Windows Adapter V9")
    assert not system_checks.VPN_RE.search("Беспроводная сеть | MediaTek Wi-Fi 6")


# ------------------------------------------------------------------ отчёты
def test_mask_mac():
    assert report.mask_mac("94:f9:17:f7:9a:f0") == "94:f9:17:xx:xx:xx"


def test_html_report(tmp_path):
    results = assess_all(demo_networks())
    checks = [system_checks.check_connection(demo_interface(), False)]
    path = report.save_html(tmp_path / "r.html", results, checks, hide_mac=True, demo=True)
    html = path.read_text(encoding="utf-8")
    assert html.startswith("<!DOCTYPE html>")
    assert html.count("<svg") == 3  # круговая, столбчатая и диаграмма каналов
    assert "a4:2b:b0:11:22:01" not in html and "a4:2b:b0:xx:xx:xx" in html
    assert "Cafe_Free_WiFi" in html and "ДЕМО-ДАННЫЕ" in html


def test_html_escapes_ssid(tmp_path):
    from wsa.scanner import AccessPoint, Network

    evil = Network(ssid="<script>alert(1)</script>", auth="Open", encryption="None",
                   aps=[AccessPoint("00:00:00:00:00:01", 10)])
    html = report.build_html(assess_all([evil]))
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_csv_and_json(tmp_path):
    results = assess_all(demo_networks())
    c = report.save_csv(tmp_path / "n.csv", results, hide_mac=True)
    rows = list(csv.reader(c.open(encoding="utf-8-sig"), delimiter=";"))
    assert len(rows) == 1 + 15  # заголовок + по строке на каждую точку доступа
    j = json.loads(report.save_json(tmp_path / "r.json", results).read_text(encoding="utf-8"))
    assert j["summary"]["total"] == 14 and len(j["networks"]) == 14
