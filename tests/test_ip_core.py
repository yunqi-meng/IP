# -*- coding: utf-8 -*-
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from types import ModuleType, SimpleNamespace

import pytest

import ip_core


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("8.8.8.8", "8.8.8.8"),
        ("2606:4700:4700::1111", "2606:4700:4700::1111"),
        ("https://Example.com/path", "example.com"),
        ("例子.测试", "xn--fsqu00a.xn--0zwm56d"),
        ("localhost", "localhost"),
    ],
)
def test_normalize_target(raw, expected):
    assert ip_core.normalize_target(raw) == expected


@pytest.mark.parametrize("raw", ["", "999.1.1.1", "bad domain", "https://"])
def test_normalize_target_rejects_invalid(raw):
    with pytest.raises(ValueError):
        ip_core.normalize_target(raw)


def test_parse_targets_deduplicates_and_reports_errors():
    targets, errors = ip_core.parse_targets("8.8.8.8, 8.8.8.8；1.1.1.1 bad_domain 2606:4700:4700::1111")
    assert targets == ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"]
    assert len(errors) == 1


def test_parse_targets_limit():
    targets, errors = ip_core.parse_targets("1.1.1.1 2.2.2.2 3.3.3.3", limit=2)
    assert targets == ["1.1.1.1", "2.2.2.2"]
    assert errors


def test_ipapi_normalization():
    info = ip_core._info_from_ipapi(
        {
            "status": "success",
            "query": "8.8.8.8",
            "country": "美国",
            "regionName": "弗吉尼亚州",
            "city": "Ashburn",
            "isp": "Google LLC",
            "org": "Google Public DNS",
            "as": "AS15169 Google LLC",
            "proxy": True,
            "hosting": True,
            "mobile": False,
            "timezone": "America/New_York",
        },
        12,
    )
    assert info.ip == "8.8.8.8"
    assert info.asn == "AS15169"
    assert info.location == "美国 · 弗吉尼亚州 · Ashburn"
    assert info.risk_labels == ["代理", "托管"]


def test_ipwhois_normalization():
    info = ip_core._info_from_ipwhois(
        {
            "success": True,
            "ip": "8.8.8.8",
            "country": "United States",
            "country_code": "US",
            "region": "California",
            "city": "San Jose",
            "connection": {"asn": 15169, "org": "Google LLC", "isp": "Google LLC"},
            "timezone": {"id": "America/Los_Angeles"},
        },
        20,
    )
    assert info.asn == "AS15169"
    assert info.timezone == "America/Los_Angeles"


def test_private_lookup_does_not_require_network():
    service = ip_core.IPLookupService(enable_local=False)
    info = service.lookup("192.168.1.1", allow_online=True)
    assert info.ip == "192.168.1.1"
    assert info.is_private is True
    assert info.source == "本地分类"
    assert not info.error


def test_ping_stats(monkeypatch):
    values = iter([10.0, None, 20.0, 30.0])
    monkeypatch.setattr(ip_core, "ping_ms", lambda host, timeout_ms: next(values))
    stats = ip_core.ping_stats("example.com", count=4)
    assert stats["sent"] == 4
    assert stats["received"] == 3
    assert stats["loss_percent"] == 25.0
    assert stats["min_ms"] == 10.0
    assert stats["avg_ms"] == 20.0
    assert stats["max_ms"] == 30.0
    assert stats["jitter_ms"] == 10.0


def test_local_interfaces_shape():
    interfaces = ip_core.get_local_interfaces()
    assert isinstance(interfaces, list)
    assert interfaces
    assert "name" in interfaces[0]
    assert "addresses" in interfaces[0]


def test_api_rejects_invalid_ip():
    assert ip_core._info_from_ipapi({"status": "success", "query": "not-an-ip"}, 1) is None
    assert ip_core._info_from_ipwhois({"success": True, "ip": "999.1.1.1"}, 1) is None


def test_ipwhois_handles_malformed_nested_fields():
    info = ip_core._info_from_ipwhois(
        {"success": True, "ip": "8.8.8.8", "connection": "bad", "timezone": []}, 1
    )
    assert info.ip == "8.8.8.8"
    assert info.asn == ""


def test_public_ip_fallback_skips_invalid_values(monkeypatch):
    values = iter([{"ip": "bad"}, {"ip": "8.8.8.8"}])
    monkeypatch.setattr(ip_core, "_http_json", lambda url, timeout: next(values))
    info = ip_core._fallback_public_ip()
    assert info.ip == "8.8.8.8"


def test_online_lookup_falls_back_to_ipwhois(monkeypatch):
    def fake_http(url, timeout):
        if "ip-api.com" in url:
            raise OSError("primary unavailable")
        return {"success": True, "ip": "8.8.8.8", "country": "United States"}

    monkeypatch.setattr(ip_core, "_http_json", fake_http)
    info = ip_core.lookup_online("8.8.8.8")
    assert info.source == "ipwho.is"
    assert info.ip == "8.8.8.8"


def test_online_lookup_reports_total_failure(monkeypatch):
    monkeypatch.setattr(ip_core, "_lookup_online_ip", lambda ip, timeout, allow_http=True: None)
    monkeypatch.setattr(ip_core, "_fallback_public_ip", lambda: None)
    info = ip_core.lookup_online("")
    assert info.error


@pytest.mark.parametrize(
    "ip, label",
    [
        ("100.64.0.1", "保留 / 特殊网络"),
        ("224.0.0.1", "组播地址"),
        ("0.0.0.0", "未指定地址"),  # noqa: S104
        ("127.0.0.1", "回环地址"),
        ("fe80::1", "链路本地地址"),
    ],
)
def test_special_network_classification(ip, label):
    info = ip_core._special_network_info(ip)
    assert info.country == label
    assert info.is_global is False


def test_lookup_many_isolates_unexpected_errors():
    class BrokenService(ip_core.IPLookupService):
        def lookup(self, target="", allow_online=True):
            if target == "bad":
                raise RuntimeError("boom")
            return ip_core.IPInfo(query=target, ip=target)

    results = BrokenService(enable_local=False).lookup_many(["good", "bad"])
    assert results[0].ip == "good"
    assert results[1].error


def test_ping_ms_parses_chinese_windows_output(monkeypatch):
    output = "回复: 字节=32 时间=4ms TTL=128".encode("gbk")
    monkeypatch.setattr(ip_core, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(
        ip_core.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(stdout=output, stderr=b"", returncode=0),
    )
    assert ip_core.ping_ms("223.5.5.5") == 4.0


def test_public_ipv6_uses_text_fallback(monkeypatch):
    def fake_json(url, timeout):
        raise OSError("json unavailable")

    monkeypatch.setattr(ip_core, "_http_json", fake_json)
    monkeypatch.setattr(ip_core, "_http_text", lambda url, timeout: "2001:4860:4860::8888")
    assert ip_core.get_public_ipv6() == "2001:4860:4860::8888"


def test_measure_dns_failure_is_structured(monkeypatch):
    def fail(*args, **kwargs):
        raise OSError("dns failed")

    monkeypatch.setattr(ip_core.socket, "getaddrinfo", fail)
    result = ip_core.measure_dns("invalid.example")
    assert result["ok"] is False
    assert result["addresses"] == []
    assert "dns failed" in result["error"]


def test_geoip_repository_initializes_once_under_concurrency(monkeypatch):
    package = ModuleType("geoip2fast")
    submodule = ModuleType("geoip2fast.geoip2fast")
    submodule.get_mem_usage = lambda: 0.0

    class FakeGeoIP:
        def __init__(self, **kwargs):
            time.sleep(0.05)

    package.geoip2fast = submodule
    package.GeoIP2Fast = FakeGeoIP
    monkeypatch.setitem(sys.modules, "geoip2fast", package)
    monkeypatch.setitem(sys.modules, "geoip2fast.geoip2fast", submodule)
    repository = ip_core.GeoIPRepository()
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: repository.available, range(16)))
    assert all(results)


def test_geoip_repository_treats_database_miss_as_no_result():
    class FakeResult:
        def to_dict(self):
            return {"country_code": "--", "country_name": "<not found in database>"}

    class FakeGeoIP:
        def lookup(self, ip):
            return FakeResult()

    repository = ip_core.GeoIPRepository()
    repository._tried = True
    repository._geo = FakeGeoIP()
    assert repository.lookup("2606:4700:4700::1111") is None
