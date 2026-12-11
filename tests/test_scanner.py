"""Тесты разбора вывода netsh (английская и русская локализация Windows)."""
import pytest

from wsa.scanner import (ScanError, best_24_channel, channel_load, check_errors, parse_interfaces,
                         parse_networks)

EN = """
Interface name : Wi-Fi
There are 3 networks currently visible.

SSID 1 : Home: Net
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : AA:BB:CC:00:11:22
         Signal             : 80%
         Radio type         : 802.11ax
         Band               : 2.4 GHz
         Channel            : 6
         Hash-to-Element:   : Not supported
    BSSID 2                 : aa:bb:cc:00:11:23
         Signal             : 41%
         Radio type         : 802.11ac
         Band               : 5 GHz
         Channel            : 36

SSID 2 :
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : 10:20:30:40:50:60
         Signal             : 12%
         Channel            : 1

SSID 3 : Lab-WPA3
    Authentication          : WPA3-Personal
    Encryption              : CCMP
    BSSID 1                 : 01:02:03:04:05:06
         Signal             : 55%
         Channel            : 149
         Hash-to-Element:   : Supported
"""

RU = """
Имя интерфейса : Беспроводная сеть
Сейчас видно сетей: 1.

SSID 1 : Кафе
    Тип сети                : Инфраструктура
    Проверка подлинности    : WPA2-Personal
    Шифрование              : CCMP
    BSSID 1                 : 94:f9:17:f7:9a:f0
         Сигнал             : 76%
         Тип радио          : 802.11n
         Диапазон           : 2,4 ГГц
         Канал              : 11
"""

IFACE = """
There is 1 interface on the system:

    Name                   : Беспроводная сеть
    Description            : MediaTek Wi-Fi 6 MT7921 Wireless LAN Card
    State                  : connected
    SSID                   : WIFI-TEST
    BSSID                  : 94:f9:17:f7:9a:f0
    Radio type             : 802.11ax
    Authentication         : WPA2-Personal
    Cipher                 : CCMP
    Band                   : 2.4 GHz
    Channel                : 11
    Signal                 : 80%
    Profile                : WIFI-TEST
"""


def test_parse_english_networks():
    nets = parse_networks(EN)
    assert [n.ssid for n in nets] == ["Home: Net", "", "Lab-WPA3"]
    home = nets[0]
    assert home.auth == "WPA2-Personal" and home.encryption == "CCMP"
    assert len(home.aps) == 2
    assert home.aps[0].bssid == "aa:bb:cc:00:11:22"  # MAC приводится к нижнему регистру
    assert home.signal == 80
    assert home.channels == [6, 36]
    assert home.bands == ["2.4 GHz", "5 GHz"]


def test_ssid_with_colon_is_kept_whole():
    assert parse_networks(EN)[0].ssid == "Home: Net"


def test_hidden_network():
    hidden = parse_networks(EN)[1]
    assert hidden.hidden and hidden.display_ssid == "<скрытая сеть>"


def test_hash_to_element_flag():
    nets = parse_networks(EN)
    assert nets[0].h2e_supported is False
    assert nets[2].h2e_supported is True
    assert nets[1].h2e_supported is None


def test_parse_russian_networks():
    nets = parse_networks(RU)
    assert len(nets) == 1
    n = nets[0]
    assert n.ssid == "Кафе" and n.auth == "WPA2-Personal" and n.encryption == "CCMP"
    assert n.aps[0].signal == 76 and n.aps[0].channel == 11 and n.aps[0].band == "2,4 ГГц"


def test_parse_interface():
    ifaces = parse_interfaces(IFACE)
    assert len(ifaces) == 1
    i = ifaces[0]
    assert i.connected and i.ssid == "WIFI-TEST" and i.bssid == "94:f9:17:f7:9a:f0"
    assert i.auth == "WPA2-Personal" and i.encryption == "CCMP"
    assert i.channel == 11 and i.signal == 80


def test_mixed_encoding_output():
    """Служебный текст в cp866, а SSID в UTF-8 — оба должны прочитаться правильно."""
    from wsa.netsh import decode_output

    raw = ("SSID 1 : ".encode("cp866") + "Айдана үйі".encode("utf-8") + b"\r\n"
           + "    Проверка подлинности    : WPA2-Personal\r\n".encode("cp866"))
    text = decode_output(raw, oem="cp866")
    nets = parse_networks(text)
    assert nets[0].ssid == "Айдана үйі"
    assert nets[0].auth == "WPA2-Personal"


def test_empty_output():
    assert parse_networks("") == []


@pytest.mark.parametrize("text", [
    "Network shell commands need location permission to access WLAN information.",
    "The Wireless AutoConfig Service (wlansvc) is not running.",
    "There is no wireless interface on the system.",
])
def test_error_messages_detected(text):
    with pytest.raises(ScanError):
        check_errors(text)


def test_channel_load_and_best_channel():
    nets = parse_networks(EN)
    load = channel_load(nets)
    assert load["2.4"] == {6: 1, 1: 1}
    assert load["5"] == {36: 1, 149: 1}
    best, weights = best_24_channel(nets)
    assert best == 11  # каналы 1 и 6 заняты, 11 свободен
    assert weights[11] == 0
