"""Тесты модели оценки риска."""
import pytest

from wsa.demo import demo_networks
from wsa.risk import PROTOCOLS, assess, assess_all, detect_protocol, level_for, summary
from wsa.scanner import AccessPoint, Network


@pytest.mark.parametrize("auth,enc,expected", [
    ("Open", "None", "open"),
    ("Открыть", "Нет", "open"),
    ("Open", "WEP", "wep"),
    ("Shared", "WEP", "wep"),
    ("WPA-Personal", "TKIP", "wpa"),
    ("WPA-Enterprise", "TKIP", "wpa"),
    ("WPA2-Personal", "TKIP", "wpa2-tkip"),
    ("WPA2-Personal", "CCMP", "wpa2-psk"),
    ("WPA2-Personal", "CCMP/TKIP", "wpa2-psk"),
    ("WPA2-Enterprise", "CCMP", "wpa2-ent"),
    ("WPA3-Personal", "CCMP", "wpa3-sae"),
    ("WPA3-Enterprise 192 Bits", "GCMP-256", "wpa3-ent"),
    ("OWE", "CCMP", "owe"),
    ("", "", "unknown"),
])
def test_detect_protocol(auth, enc, expected):
    assert detect_protocol(auth, enc) == expected


@pytest.mark.parametrize("score,level", [(100, "critical"), (85, "critical"), (84, "high"), (60, "high"),
                                         (59, "medium"), (30, "medium"), (29, "low"), (0, "low")])
def test_level_thresholds(score, level):
    assert level_for(score) == level


def test_protocol_scores_are_monotonic():
    order = ["wep", "open", "wpa", "wpa2-tkip", "wpa2-psk", "owe", "wpa2-ent", "wpa3-sae", "wpa3-ent"]
    scores = [PROTOCOLS[p]["score"] for p in order]
    assert scores == sorted(scores, reverse=True)


def net(ssid, auth, enc, h2e=""):
    return Network(ssid=ssid, auth=auth, encryption=enc, aps=[AccessPoint("00:00:00:00:00:01", 50, h2e=h2e)])


def test_default_name_modifier():
    plain = assess(net("Aidana", "WPA2-Personal", "CCMP"))
    default = assess(net("TP-LINK_7F3A", "WPA2-Personal", "CCMP"))
    assert default.score == plain.score + 5
    assert any("Заводское" in i for i in default.issues)


def test_wpa3_without_h2e():
    good = assess(net("A", "WPA3-Personal", "CCMP", h2e="Supported"))
    bad = assess(net("A", "WPA3-Personal", "CCMP", h2e="Not supported"))
    assert bad.score == good.score + 10


def test_hidden_ssid_gets_note_but_no_bonus():
    a = assess(net("", "WPA2-Personal", "CCMP"))
    assert a.score == PROTOCOLS["wpa2-psk"]["score"]
    assert any("Скрытый SSID" in i for i in a.issues)


def test_evil_twin_detection():
    results = assess_all([net("Cafe", "Open", "None"), net("Cafe", "WPA2-Personal", "CCMP"),
                          net("Other", "WPA2-Personal", "CCMP")])
    flagged = {(n.ssid, a.protocol) for n, a in results if any("Evil Twin" in i for i in a.issues)}
    assert flagged == {("Cafe", "open"), ("Cafe", "wpa2-psk")}


def test_score_is_capped():
    results = assess_all([net("Cafe", "Open", "WEP"), net("Cafe", "WPA2-Personal", "CCMP")])
    assert max(a.score for _, a in results) == 100


def test_results_sorted_by_risk():
    scores = [a.score for _, a in assess_all(demo_networks())]
    assert scores == sorted(scores, reverse=True)


def test_demo_summary():
    s = summary(assess_all(demo_networks()))
    assert s["total"] == 14 and s["aps"] == 15
    assert sum(s["levels"].values()) == 14
    assert s["levels"]["critical"] == 2
    assert 0 <= s["unsafe_pct"] <= 100


def test_every_assessment_has_recommendation():
    for _, a in assess_all(demo_networks()):
        assert a.recommendations
