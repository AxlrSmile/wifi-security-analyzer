"""Тесты разбора информационных элементов (IE) beacon-кадров и сборки сетей из списка BSS."""
import struct

import pytest

from wsa.risk import assess, assess_all, detect_protocol
from wsa.scanner import AccessPoint, Network, channel_advice, networks_from_bss, split_hidden
from wsa.wlanapi import BssEntry, auth_from_ie, freq_to_channel, parse_ies

OUI = b"\x00\x0f\xac"


def rsn(akms, pairwise=(4,), caps=0):
    body = struct.pack("<H", 1) + OUI + bytes([4])
    body += struct.pack("<H", len(pairwise)) + b"".join(OUI + bytes([c]) for c in pairwise)
    body += struct.pack("<H", len(akms)) + b"".join(OUI + bytes([a]) for a in akms)
    body += struct.pack("<H", caps)
    return bytes([48, len(body)]) + body


def wps_ie(state=2, locked=None):
    attrs = struct.pack(">HHB", 0x104A, 1, 0x10) + struct.pack(">HHB", 0x1044, 1, state)
    if locked is not None:
        attrs += struct.pack(">HHB", 0x1057, 1, int(locked))
    body = b"\x00\x50\xf2\x04" + attrs
    return bytes([221, len(body)]) + body


def test_rsn_psk_without_pmf():
    info = parse_ies(rsn([2]))
    assert info.rsn and info.akm == ["PSK"] and info.pairwise == ["CCMP"]
    assert info.pmf == "none"
    assert auth_from_ie(info, privacy=True) == ("WPA2-Personal", "CCMP")


def test_pmf_flags():
    assert parse_ies(rsn([2], caps=1 << 7)).pmf == "capable"
    assert parse_ies(rsn([8], caps=(1 << 7) | (1 << 6))).pmf == "required"


def test_sae_and_transition_mode():
    assert auth_from_ie(parse_ies(rsn([8], caps=0xC0)), True)[0] == "WPA3-Personal"
    assert auth_from_ie(parse_ies(rsn([2, 8], caps=0x80)), True)[0] == "WPA2/WPA3-Personal"


def test_rsnx_h2e():
    data = rsn([8], caps=0xC0) + bytes([244, 1, 0b0010_0001])
    assert parse_ies(data).h2e is True
    assert parse_ies(rsn([8]) + bytes([244, 1, 0x01])).h2e is False


def test_owe_and_enterprise():
    assert auth_from_ie(parse_ies(rsn([18])), True)[0] == "OWE"
    assert auth_from_ie(parse_ies(rsn([1])), True)[0] == "WPA2-Enterprise"
    assert auth_from_ie(parse_ies(rsn([12], pairwise=(9,), caps=0xC0)), True) == ("WPA3-Enterprise 192 Bits",
                                                                                 "GCMP-256")


def test_wps_ie():
    info = parse_ies(rsn([2]) + wps_ie(state=2, locked=False))
    assert info.wps and info.wps_configured is True and info.wps_locked is False


def test_wpa1_and_wep_and_open():
    wpa_body = b"\x00\x50\xf2\x01" + struct.pack("<H", 1) + b"\x00\x50\xf2\x02" + struct.pack("<H", 1) + \
        b"\x00\x50\xf2\x02" + struct.pack("<H", 1) + b"\x00\x50\xf2\x02"
    info = parse_ies(bytes([221, len(wpa_body)]) + wpa_body)
    assert info.wpa1 and auth_from_ie(info, True)[0] == "WPA-Personal"
    assert auth_from_ie(parse_ies(b""), privacy=True) == ("Open", "WEP")
    assert auth_from_ie(parse_ies(b""), privacy=False) == ("Open", "None")


def test_truncated_ie_does_not_crash():
    info = parse_ies(bytes([48, 40, 1, 0]) + bytes([221, 2, 0]))  # длина больше фактических данных
    assert info.akm == []


@pytest.mark.parametrize("khz,ch,band", [(2412000, 1, "2.4 GHz"), (2462000, 11, "2.4 GHz"), (2484000, 14, "2.4 GHz"),
                                         (5180000, 36, "5 GHz"), (5745000, 149, "5 GHz"), (5955000, 1, "6 GHz")])
def test_freq_to_channel(khz, ch, band):
    assert freq_to_channel(khz) == (ch, band)


def entry(ssid, bssid, ch=6, auth="WPA2-Personal", enc="CCMP", ies=b""):
    return BssEntry(ssid=ssid, bssid=bssid, rssi=-60, quality=60, channel=ch, band="2.4 GHz", radio="802.11n",
                    auth=auth, encryption=enc, ie=parse_ies(ies or rsn([2])))


def test_networks_from_bss_groups_visible_and_splits_hidden():
    nets = networks_from_bss([entry("Home", "aa:00:00:00:00:01", 1), entry("Home", "aa:00:00:00:00:02", 36),
                              entry("", "bb:00:00:00:00:01", 10), entry("", "bb:00:00:00:00:02", 40)])
    home = [n for n in nets if n.ssid == "Home"]
    hidden = [n for n in nets if n.hidden]
    assert len(home) == 1 and len(home[0].aps) == 2
    assert len(hidden) == 2 and all(len(n.aps) == 1 for n in hidden)


def test_split_hidden_netsh_grouping():
    grouped = Network(ssid="", auth="WPA2-Personal", encryption="CCMP",
                      aps=[AccessPoint("x1", 50, channel=10), AccessPoint("x2", 40, channel=40)])
    out = split_hidden([grouped, Network(ssid="A", aps=[AccessPoint("y", 1)])])
    assert len(out) == 3
    assert len(assess_all([grouped])) == 2


def test_transition_protocol_and_wps_modifier():
    assert detect_protocol("WPA2/WPA3-Personal", "CCMP") == "wpa2-wpa3"
    n = Network(ssid="Lab", auth="WPA2-Personal", encryption="CCMP",
                aps=[AccessPoint("a", 50, wps=True, pmf="none")])
    a = assess(n)
    assert a.score == 45 + 5
    assert any("WPS" in i for i in a.issues) and any("PMF" in i for i in a.issues)


def test_channel_advice_excludes_own_ap_and_checks_margin():
    own = AccessPoint("own", 90, channel=11)
    nets = [Network(ssid="Me", aps=[own]),
            Network(ssid="N1", aps=[AccessPoint("n1", 40, channel=1)]),
            Network(ssid="N2", aps=[AccessPoint("n2", 40, channel=6)])]
    with_own = channel_advice(nets, current=11)
    without_own = channel_advice(nets, current=11, exclude={"own"})
    assert with_own["best"] in (1, 6) and with_own["significant"]       # своя AP «мешает» каналу 11
    assert without_own["best"] == 11 and not without_own["significant"]  # без неё 11 — лучший, менять не нужно


def test_channel_advice_series_uses_mean():
    from wsa.scanner import channel_advice_series

    def scan(sig1, sig11):
        return [Network(ssid="A", aps=[AccessPoint("a", sig1, channel=1)]),
                Network(ssid="B", aps=[AccessPoint("b", sig11, channel=11)]),
                Network(ssid="C", aps=[AccessPoint("c", 50, channel=6)])]
    # в одном скане канал 11 «хуже», но в среднем по серии каналы 1 и 11 равны — менять канал не нужно
    adv = channel_advice_series([scan(10, 90), scan(90, 10), scan(50, 50)], current=11)
    assert adv["scans"] == 3 and adv["weights"][1] == adv["weights"][11]
    assert not adv["significant"]
