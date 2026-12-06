# -*- coding: utf-8 -*-
import json

import ip_core
import ip_monitor


class FakeService:
    def __init__(self, *args, **kwargs):
        self.allow_http = kwargs.get("allow_http", True)

    def lookup(self, target="", allow_online=True):
        return ip_core.IPInfo(query=target or "self", ip="8.8.8.8", country="美国",
                              asn="AS15169", source="test")

    def lookup_many(self, targets, allow_online=True, max_workers=4, progress=None):
        results = [ip_core.IPInfo(query=target, ip="8.8.8.8", source="test") for target in targets]
        if progress is not None:
            for index, _ in enumerate(results, 1):
                progress(index, len(results))
        return results


def test_cli_lookup_json_and_export(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(ip_core, "IPLookupService", FakeService)
    json_path = tmp_path / "result.json"
    csv_path = tmp_path / "result.csv"
    args = ip_monitor.build_arg_parser().parse_args([
        "--lookup", "8.8.8.8 1.1.1.1", "--json",
        "--export-json", str(json_path), "--export-csv", str(csv_path),
    ])
    assert ip_monitor.run_cli(args) == 0
    output = json.loads(capsys.readouterr().out)
    assert len(output["results"]) == 2
    exported = json.loads(json_path.read_text(encoding="utf-8"))
    assert exported["version"] == ip_monitor.APP_VERSION
    assert len(exported["results"]) == 2
    assert csv_path.exists()


def test_cli_diagnostics_only(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(ip_core, "IPLookupService", FakeService)
    monkeypatch.setattr(ip_core, "ping_stats", lambda host, count: {"host": host, "sent": count,
                                                                   "received": 0, "loss_percent": 100.0,
                                                                   "min_ms": None, "avg_ms": None,
                                                                   "max_ms": None, "jitter_ms": 0.0,
                                                                   "samples": [None] * count})
    monkeypatch.setattr(ip_core, "measure_dns", lambda host: {"host": host, "ok": False,
                                                              "latency_ms": 0, "addresses": [], "error": "x"})
    monkeypatch.setattr(ip_core, "measure_http", lambda: {"url": "https://example.com", "ok": False,
                                                          "status": None, "latency_ms": 0, "error": "x"})
    monkeypatch.setattr(ip_core, "get_local_interfaces", list)
    path = tmp_path / "diag.json"
    args = ip_monitor.build_arg_parser().parse_args([
        "--diagnostics", "--host", "127.0.0.1", "--json", "--export-json", str(path),
    ])
    # Ping 全丢包 + DNS 失败 + HTTPS 失败，诊断整体不可用，退出码必须是 1
    assert ip_monitor.run_cli(args) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["diagnostics"]["ping"]["host"] == "127.0.0.1"
    exported = json.loads(path.read_text(encoding="utf-8"))
    assert exported["diagnostics"]["ping"]["sent"] == 4


def test_cli_diagnostics_success_returns_zero(monkeypatch, capsys):
    monkeypatch.setattr(ip_core, "IPLookupService", FakeService)
    monkeypatch.setattr(ip_core, "ping_stats", lambda host, count: {"host": host, "sent": count,
                                                                   "received": count, "loss_percent": 0.0,
                                                                   "min_ms": 1.0, "avg_ms": 1.0,
                                                                   "max_ms": 1.0, "jitter_ms": 0.0,
                                                                   "samples": [1.0] * count})
    monkeypatch.setattr(ip_core, "measure_dns", lambda host: {"host": host, "ok": True,
                                                              "latency_ms": 1, "addresses": ["127.0.0.1"],
                                                              "error": ""})
    monkeypatch.setattr(ip_core, "measure_http", lambda: {"url": "https://example.com", "ok": True,
                                                          "status": 200, "latency_ms": 5, "error": ""})
    monkeypatch.setattr(ip_core, "get_local_interfaces", list)
    args = ip_monitor.build_arg_parser().parse_args(["--diagnostics", "--json"])
    assert ip_monitor.run_cli(args) == 0
    capsys.readouterr()


def test_cli_invalid_lookup_returns_failure(monkeypatch, capsys):
    monkeypatch.setattr(ip_core, "IPLookupService", FakeService)
    args = ip_monitor.build_arg_parser().parse_args(["--lookup", "bad_domain", "--json"])
    assert ip_monitor.run_cli(args) == 1
    captured = capsys.readouterr()
    assert "输入警告" in captured.err
    assert json.loads(captured.out)["version"] == ip_monitor.APP_VERSION


def test_cli_export_without_query_is_rejected(tmp_path, monkeypatch, capsys):
    """只给导出路径、不给任何查询操作时不应写文件，直接以参数错误退出。"""
    monkeypatch.setattr(ip_core, "IPLookupService", FakeService)
    path = tmp_path / "never.json"
    args = ip_monitor.build_arg_parser().parse_args(["--export-json", str(path)])
    assert ip_monitor.run_cli(args) == 2
    assert "未指定任何查询操作" in capsys.readouterr().err
    assert not path.exists()


def test_cli_export_csv_requires_query(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(ip_core, "IPLookupService", FakeService)
    path = tmp_path / "never.csv"
    args = ip_monitor.build_arg_parser().parse_args(["--diagnostics", "--export-csv", str(path)])
    assert ip_monitor.run_cli(args) == 2
    assert "--export-csv" in capsys.readouterr().err
    assert not path.exists()


def test_cli_https_only_disables_plaintext_source(monkeypatch, capsys):
    captured = {}

    class RecordingService(FakeService):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            captured["allow_http"] = self.allow_http

    monkeypatch.setattr(ip_core, "IPLookupService", RecordingService)
    args = ip_monitor.build_arg_parser().parse_args(["--self", "--https-only", "--json"])
    ip_monitor.run_cli(args)
    capsys.readouterr()
    assert captured["allow_http"] is False

