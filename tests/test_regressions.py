# -*- coding: utf-8 -*-
"""针对 3.1.0 升级的回归测试：每个用例对应一个已确认并修复的缺陷。"""
import json
import threading
import time

import pytest

import ip_core
import ip_monitor
import ip_storage
from ip_core import IPInfo

# fixture 会在类级别替换 App.refresh，这里在导入期先留存真实实现
_REAL_REFRESH = ip_monitor.App.refresh


# ---------------------------------------------------------------- 数据正确性

def test_fallback_public_ip_reports_correct_version(monkeypatch):
    """回归：旧实现把 version 硬编码成 4，拿到 IPv6 也报 4。"""
    monkeypatch.setattr(ip_core, "_http_json", lambda url, timeout: {"ip": "2001:4860:4860::8888"})
    info = ip_core._fallback_public_ip()
    assert info.version == 6
    assert info.is_global is True


def test_fallback_public_ip_v4_still_version_4(monkeypatch):
    monkeypatch.setattr(ip_core, "_http_json", lambda url, timeout: {"ip": "8.8.8.8"})
    assert ip_core._fallback_public_ip().version == 4


def test_load_config_keeps_valid_fields_when_one_is_broken(tmp_path):
    """回归：旧实现一个字段解析失败就丢弃整份配置。"""
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"interval": "abc", "ping_host": "1.1.1.1", "topmost": False}),
                    encoding="utf-8")
    config = ip_storage.load_config(path)
    assert config.interval == 5          # 坏字段回退默认值
    assert config.ping_host == "1.1.1.1"  # 好字段必须保留
    assert config.topmost is False


def test_config_rejects_invalid_ping_host(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"ping_host": "not a host"}), encoding="utf-8")
    assert ip_storage.load_config(path).ping_host == "223.5.5.5"


def test_export_csv_includes_derived_columns(tmp_path):
    """回归：旧实现 CSV 比 JSON 少 location / network / risk_labels 三列。"""
    path = tmp_path / "out.csv"
    info = IPInfo(query="8.8.8.8", ip="8.8.8.8", country="美国", region="弗吉尼亚州",
                  city="Ashburn", asn="AS15169", isp="Google LLC", proxy=True, hosting=True)
    ip_storage.export_csv(path, [info])
    text = path.read_text(encoding="utf-8-sig")
    assert "location" in text and "network" in text and "risk_labels" in text
    assert "美国 · 弗吉尼亚州 · Ashburn" in text
    assert "代理、托管" in text


def test_export_csv_neutralizes_formula_injection(tmp_path):
    """回归：远端可控字段进入 Excel 时会被当成公式执行。"""
    path = tmp_path / "evil.csv"
    info = IPInfo(query="8.8.8.8", ip="8.8.8.8", isp="=cmd|'/c calc'!A1", org="+SUM(A1)")
    ip_storage.export_csv(path, [info])
    text = path.read_text(encoding="utf-8-sig")
    assert "'=cmd" in text
    assert "'+SUM" in text


def test_ipapi_parses_coordinates():
    info = ip_core._info_from_ipapi(
        {"status": "success", "query": "8.8.8.8", "lat": 39.03, "lon": -77.5}, 5)
    assert info.latitude == pytest.approx(39.03)
    assert info.longitude == pytest.approx(-77.5)


def test_coordinates_reject_non_numeric():
    info = ip_core._info_from_ipapi(
        {"status": "success", "query": "8.8.8.8", "lat": "abc", "lon": None}, 5)
    assert info.latitude is None and info.longitude is None
    who = ip_core._info_from_ipwhois(
        {"success": True, "ip": "8.8.8.8", "latitude": [], "longitude": {}}, 5)
    assert who.latitude is None and who.longitude is None


def test_geoip_splits_asn_and_keeps_coordinates():
    """回归：旧实现把整串 asn_name 塞进 asn，且丢掉城市经纬度。"""

    class FakeResult:
        def to_dict(self):
            return {
                "country_code": "US", "country_name": "United States",
                "asn_name": "AS15169 Google LLC",
                "city": {"name": "Mountain View", "subdivision_name": "California",
                         "latitude": 37.4, "longitude": -122.0},
            }

    class FakeGeoIP:
        def lookup(self, ip):
            return FakeResult()

    repo = ip_core.GeoIPRepository()
    repo._tried = True
    repo._geo = FakeGeoIP()
    info = repo.lookup("8.8.8.8")
    assert info.asn == "AS15169"
    assert info.org == "Google LLC"
    assert info.city == "Mountain View"
    assert info.latitude == pytest.approx(37.4)
    assert info.version == 4


def test_geoip_plain_asn_name_goes_to_org():
    class FakeResult:
        def to_dict(self):
            return {"country_code": "US", "country_name": "United States", "asn_name": "Google LLC"}

    class FakeGeoIP:
        def lookup(self, ip):
            return FakeResult()

    repo = ip_core.GeoIPRepository()
    repo._tried = True
    repo._geo = FakeGeoIP()
    info = repo.lookup("8.8.8.8")
    assert info.asn == ""
    assert info.org == "Google LLC"


# ---------------------------------------------------------------- 数据源与安全

def test_https_source_is_authoritative(monkeypatch):
    """回归：旧实现把明文 HTTP 的 ip-api.com 当主源，中间人可伪造国家 / ASN。"""
    calls = []

    def fake_http(url, timeout):
        calls.append(url)
        if "ipwho.is" in url:
            return {"success": True, "ip": "8.8.8.8", "country": "United States",
                    "connection": {"asn": 15169}}
        return {"status": "success", "query": "8.8.8.8", "country": "伪造国", "as": "AS666"}

    monkeypatch.setattr(ip_core, "_http_json", fake_http)
    info = ip_core._lookup_online_ip("8.8.8.8")
    # 身份字段来自 HTTPS 源，HTTP 源无法覆盖
    assert info.country == "United States"
    assert info.asn == "AS15169"
    assert "ipwho.is" in info.source


def test_http_source_only_fills_risk_flags(monkeypatch):
    def fake_http(url, timeout):
        if "ipwho.is" in url:
            return {"success": True, "ip": "8.8.8.8", "country": "United States"}
        return {"status": "success", "query": "8.8.8.8", "country": "伪造国",
                "proxy": True, "hosting": True, "mobile": False}

    monkeypatch.setattr(ip_core, "_http_json", fake_http)
    info = ip_core._lookup_online_ip("8.8.8.8")
    assert info.country == "United States"
    assert info.proxy is True and info.hosting is True
    assert info.source == "ipwho.is + ip-api.com"


def test_https_only_skips_plaintext_source(monkeypatch):
    calls = []

    def fake_http(url, timeout):
        calls.append(url)
        return {"success": True, "ip": "8.8.8.8", "country": "United States"}

    monkeypatch.setattr(ip_core, "_http_json", fake_http)
    ip_core._lookup_online_ip("8.8.8.8", allow_http=False)
    assert calls and all("ip-api.com" not in url for url in calls)


def test_https_only_returns_none_when_https_unavailable(monkeypatch):
    def fake_http(url, timeout):
        raise OSError("down")

    monkeypatch.setattr(ip_core, "_http_json", fake_http)
    assert ip_core._lookup_online_ip("8.8.8.8", allow_http=False) is None


def test_response_body_size_is_capped():
    class FakeResponse:
        def __init__(self, size):
            self._data = b"x" * size

        def read(self, n=-1):
            return self._data if n < 0 else self._data[:n]

    assert ip_core._read_limited(FakeResponse(10), limit=100) == b"x" * 10
    with pytest.raises(ValueError):
        ip_core._read_limited(FakeResponse(200), limit=100)


def test_http_json_rejects_non_object_payload(monkeypatch):
    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, n=-1):
            return b"[1, 2, 3]"

    monkeypatch.setattr(ip_core.urllib.request, "urlopen", lambda *a, **k: FakeResponse())
    with pytest.raises(TypeError):
        ip_core._http_json("https://example.com")


# ---------------------------------------------------------------- 超时与健壮性

def test_getaddrinfo_times_out(monkeypatch):
    """回归：socket.getaddrinfo 无超时，DNS 无响应会阻塞数十秒。"""
    release = threading.Event()

    def slow(*args, **kwargs):
        release.wait(5)
        return []

    monkeypatch.setattr(ip_core.socket, "getaddrinfo", slow)
    started = time.perf_counter()
    with pytest.raises(TimeoutError):
        ip_core._getaddrinfo("slow.example", timeout=0.2)
    assert time.perf_counter() - started < 2.0
    release.set()


def test_measure_dns_reports_timeout_as_structured_failure(monkeypatch):
    release = threading.Event()

    def slow(*args, **kwargs):
        release.wait(5)
        return []

    monkeypatch.setattr(ip_core.socket, "getaddrinfo", slow)
    result = ip_core.measure_dns("slow.example", timeout=0.2)
    assert result["ok"] is False
    assert result["addresses"] == []
    assert "超时" in result["error"]
    release.set()


def test_resolve_target_reports_dns_timeout(monkeypatch):
    release = threading.Event()

    def slow(*args, **kwargs):
        release.wait(5)
        return []

    monkeypatch.setattr(ip_core.socket, "getaddrinfo", slow)
    info = ip_core.lookup_online("slow.example", timeout=0.2)
    assert info.error
    release.set()


def test_measure_http_falls_back_to_next_probe_url(monkeypatch):
    """回归：旧实现只探测硬编码的百度，境外网络会误判。"""
    tried = []

    class FakeResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, n=-1):
            return b""

    def fake_urlopen(request, timeout=None):
        tried.append(request.full_url)
        if len(tried) == 1:
            raise OSError("first probe unreachable")
        return FakeResponse()

    monkeypatch.setattr(ip_core.urllib.request, "urlopen", fake_urlopen)
    result = ip_core.measure_http()
    assert result["ok"] is True
    assert len(tried) == 2
    assert tried[0] != tried[1]


def test_lookup_many_reports_progress():
    service = ip_core.IPLookupService(enable_local=False)
    seen = []
    results = service.lookup_many(["192.168.1.1", "192.168.1.2", "192.168.1.3"],
                                  progress=lambda done, total: seen.append((done, total)))
    assert len(results) == 3
    assert seen == [(1, 3), (2, 3), (3, 3)]


def test_lookup_many_survives_broken_progress_callback():
    service = ip_core.IPLookupService(enable_local=False)

    def boom(done, total):
        raise RuntimeError("ui gone")

    results = service.lookup_many(["192.168.1.1"], progress=boom)
    assert len(results) == 1 and not results[0].error


def test_atomic_write_is_durable(tmp_path, monkeypatch):
    """fsync 必须真的被调用，否则断电后 os.replace 可能提交空文件。"""
    calls = []
    real_fsync = ip_storage.os.fsync
    monkeypatch.setattr(ip_storage.os, "fsync", lambda fd: calls.append(fd) or real_fsync(fd))
    ip_storage.atomic_write_text(tmp_path / "a.json", "{}")
    assert calls


# ---------------------------------------------------------------- 界面状态机

@pytest.fixture
def app(tk_session_root, tmp_path, monkeypatch):
    for child in tk_session_root.winfo_children():
        child.destroy()
    tk_session_root.update_idletasks()
    monkeypatch.setattr(ip_monitor, "CONFIG_FILE", str(tmp_path / "config.json"))
    monkeypatch.setattr(ip_monitor, "HIST_FILE", str(tmp_path / "history.json"))
    monkeypatch.setattr(ip_monitor.App, "refresh", lambda self: None)
    monkeypatch.setattr(ip_monitor.App, "_start_v6_probe", lambda self, force=False: None)
    monkeypatch.setattr(tk_session_root, "after", lambda *args, **kwargs: None)
    monkeypatch.setattr(ip_core, "get_lan_ip", lambda: "192.168.1.20")
    monkeypatch.setattr(
        ip_core, "get_local_interfaces",
        lambda: [{"name": "Ethernet", "is_up": True, "speed_mbps": 1000,
                  "addresses": [{"family": "IPv4", "address": "192.168.1.20"}]}],
    )
    instance = ip_monitor.App(tk_session_root)
    yield instance
    for child in tk_session_root.winfo_children():
        child.destroy()
    tk_session_root.update_idletasks()


def test_ui_error_does_not_wedge_refresh_cycle(app, monkeypatch):
    """回归：_apply_pub 中途抛异常时 _done() 不会被调用，自动刷新会永久卡死。"""
    app._busy = True
    app._pending = 1
    monkeypatch.setattr(app, "_fit_pub", lambda: (_ for _ in ()).throw(RuntimeError("layout boom")))
    app._apply_pub(IPInfo(query="self", ip="8.8.8.8"))
    assert app._busy is False
    assert app._pending == 0


def test_ping_error_does_not_wedge_refresh_cycle(app, monkeypatch):
    app._busy = True
    app._pending = 1
    monkeypatch.setattr(app, "_update_net", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    app._apply_ping(12.0)
    assert app._busy is False


def test_ipv6_failure_backs_off(app):
    """回归：无 IPv6 时每次刷新都探测会阻塞数秒，需要指数退避。"""
    assert app._v6_interval() == pytest.approx(60.0)
    app._apply_v6(None)
    assert app._v6_failures == 1
    assert app._v6_interval() > 60.0
    for _ in range(10):
        app._apply_v6(None)
    assert app._v6_interval() == pytest.approx(app.V6_MAX_INTERVAL)


def test_ipv6_success_resets_backoff(app):
    app._apply_v6(None)
    app._apply_v6("2001:4860:4860::8888")
    assert app._v6_failures == 0
    assert app.latest_v6 == "2001:4860:4860::8888"


def test_refresh_does_not_probe_ipv6(app, monkeypatch):
    """回归：IPv6 探测曾被塞进刷新周期，拖慢整轮检测。"""
    started = []

    class RecordingThread:
        def __init__(self, target=None, args=(), daemon=None, **kwargs):
            started.append(getattr(target, "__name__", str(target)))

        def start(self):
            pass

    monkeypatch.setattr(ip_monitor.threading, "Thread", RecordingThread)
    monkeypatch.setattr(app, "_set_fetching", lambda: None)
    app._busy = False
    # fixture 把 App.refresh 换成了空实现，这里直接调用真实实现
    _REAL_REFRESH(app)
    assert app._pending == 2
    assert started == ["_t_pub", "_t_ping"]
    assert "_t_v6" not in started


def test_export_uses_raw_ipv6_not_ui_placeholder(app, tmp_path, monkeypatch):
    """回归：旧实现把「检测中…」这类界面文案写进了导出文件。"""
    app.latest_info = IPInfo(query="8.8.8.8", ip="8.8.8.8")
    app.v6_var.set("未检测到 IPv6（当前网络可能不支持）")
    app.latest_v6 = ""
    path = tmp_path / "report.json"
    monkeypatch.setattr(ip_monitor.filedialog, "asksaveasfilename", lambda **kwargs: str(path))
    app.export_current()
    assert json.loads(path.read_text(encoding="utf-8"))["public_ipv6"] == ""


def test_diagnostics_shows_dash_for_missing_latency(app, tk_session_root, monkeypatch):
    monkeypatch.setattr(ip_monitor.DiagnosticsWindow, "refresh", lambda self: None)
    window = ip_monitor.DiagnosticsWindow(tk_session_root, app)
    window._apply({
        "ping": {"host": "127.0.0.1", "sent": 4, "received": 0, "loss_percent": 100.0,
                 "min_ms": None, "avg_ms": None, "max_ms": None, "jitter_ms": 0.0,
                 "samples": [None] * 4},
        "dns": {"ok": False, "latency_ms": 0, "addresses": [], "error": "x"},
        "http": {"ok": False, "latency_ms": 0, "url": "https://example.com", "error": "x"},
        "interfaces": [],
    })
    text = window.text.get("1.0", "end")
    assert "None" not in text
    assert "— / — / — ms" in text
    window._close()


def test_cli_json_output_is_utf8(tmp_path, monkeypatch, capsys):
    """回归：--json 曾按控制台代码页（GBK）输出，下游脚本按 UTF-8 解析会失败。"""
    monkeypatch.setattr(ip_core, "IPLookupService", lambda *a, **k: _Utf8ProbeService())
    args = ip_monitor.build_arg_parser().parse_args(["--lookup", "8.8.8.8", "--json"])
    assert ip_monitor.run_cli(args) == 0
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["results"][0]["country"] == "美国"


class _Utf8ProbeService:
    def lookup(self, target="", allow_online=True):
        return IPInfo(query=target or "self", ip="8.8.8.8", country="美国", source="test")

    def lookup_many(self, targets, allow_online=True, max_workers=4, progress=None):
        return [self.lookup(t) for t in targets]


def test_data_dir_falls_back_when_program_dir_is_readonly(monkeypatch, tmp_path):
    """回归：exe 装在只读目录时配置每次保存都失败。"""
    monkeypatch.setattr(ip_monitor, "app_dir", lambda: str(tmp_path / "readonly"))
    expected = str(tmp_path / "roaming" / "IP检测Pro")
    monkeypatch.setattr(ip_monitor, "_is_writable", lambda path: path == expected)
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
    assert ip_monitor.data_dir() == expected


def test_data_dir_prefers_program_dir_when_writable(monkeypatch, tmp_path):
    monkeypatch.setattr(ip_monitor, "app_dir", lambda: str(tmp_path))
    assert ip_monitor.data_dir() == str(tmp_path)
