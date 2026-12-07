"""Unit tests for the new Ping / IP-info / password modules."""

import string

import modules.ipinfo as ipinfo_mod
import modules.pingcheck as ping_mod
from modules.ipinfo import ip_info
from modules.password import generate_password
from modules.pingcheck import ping_check

# ---------------------------------------------------------------------------
# Password generator (fully offline)
# ---------------------------------------------------------------------------

def test_password_length_and_classes():
    result = generate_password(16)
    assert result["error"] is None
    pw = result["password"]
    assert len(pw) == 16
    assert any(c.islower() for c in pw)
    assert any(c.isupper() for c in pw)
    assert any(c.isdigit() for c in pw)
    assert any(c in string.punctuation for c in pw)
    assert result["entropy_bits"] > 60


def test_password_without_symbols():
    result = generate_password(12, symbols=False)
    assert result["error"] is None
    assert not any(c in string.punctuation for c in result["password"])


def test_password_two_calls_differ():
    assert generate_password(20)["password"] != generate_password(20)["password"]


def test_password_invalid_length():
    assert generate_password(3)["error"]
    assert generate_password(65)["error"]


# ---------------------------------------------------------------------------
# Ping probe (socket mocked — no network)
# ---------------------------------------------------------------------------

class _FakeSocket:
    def __init__(self, *args, **kwargs):
        pass

    def settimeout(self, timeout):
        pass

    def connect_ex(self, address):
        return 0

    def close(self):
        pass


def test_ping_success(monkeypatch):
    monkeypatch.setattr(ping_mod.socket, "socket", _FakeSocket)
    monkeypatch.setattr(
        ping_mod.socket, "gethostbyname", lambda host: "93.184.216.34")
    result = ping_check("example.com", 443, attempts=4)
    assert result["error"] is None
    assert result["reachable"] is True
    assert result["sent"] == 4
    assert result["received"] == 4
    assert result["loss_percent"] == 0
    assert result["min_ms"] is not None
    assert result["avg_ms"] is not None
    assert result["max_ms"] is not None


def test_ping_rejects_private_and_bad_input():
    assert ping_check("127.0.0.1", 80)["error"]
    assert ping_check("localhost", 80)["error"]
    assert ping_check("not a host!!", 80)["error"]
    assert ping_check("example.com", 0)["error"]
    assert ping_check("example.com", 70000)["error"]


# ---------------------------------------------------------------------------
# IP info (HTTP client mocked — no network)
# ---------------------------------------------------------------------------

class _FakeResponse:
    status_code = 200

    def json(self):
        return {
            "success": True,
            "ip": "8.8.8.8",
            "country": "United States",
            "region": "California",
            "city": "Mountain View",
            "latitude": 37.4,
            "longitude": -122.08,
            "connection": {"isp": "Google LLC", "org": "Google LLC",
                           "asn": 15169},
            "timezone": {"id": "America/Los_Angeles"},
            "flag": {"emoji": "🇺🇸"},
        }


class _FakeClient:
    def __init__(self, *args, **kwargs):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def get(self, url, headers=None):
        return _FakeResponse()


def test_ipinfo_success(monkeypatch):
    monkeypatch.setattr(ipinfo_mod.httpx, "Client", _FakeClient)
    result = ip_info("8.8.8.8")
    assert result["error"] is None
    assert result["ip"] == "8.8.8.8"
    assert result["country"] == "United States"
    assert result["city"] == "Mountain View"
    assert result["isp"] == "Google LLC"
    assert result["asn"] == 15169


def test_ipinfo_rejects_bad_target():
    assert ip_info("not an ip!!")["error"]
    assert ip_info("")["error"]
