# -*- coding: utf-8 -*-
import json
import tkinter as tk

import pytest

import ip_core
import ip_monitor


@pytest.fixture
def tk_root(tk_session_root):
    for child in tk_session_root.winfo_children():
        child.destroy()
    tk_session_root.update_idletasks()
    yield tk_session_root
    for child in tk_session_root.winfo_children():
        child.destroy()
    tk_session_root.update_idletasks()


@pytest.fixture
def app(tk_root, tmp_path, monkeypatch):
    monkeypatch.setattr(ip_monitor, "CONFIG_FILE", str(tmp_path / "config.json"))
    monkeypatch.setattr(ip_monitor, "HIST_FILE", str(tmp_path / "history.json"))
    monkeypatch.setattr(ip_monitor.App, "refresh", lambda self: None)
    # 界面单测不应发起真实网络请求：屏蔽启动时的 IPv6 探测
    monkeypatch.setattr(ip_monitor.App, "_start_v6_probe", lambda self, force=False: None)
    monkeypatch.setattr(tk_root, "after", lambda *args, **kwargs: None)
    monkeypatch.setattr(ip_core, "get_lan_ip", lambda: "192.168.1.20")
    monkeypatch.setattr(
        ip_core,
        "get_local_interfaces",
        lambda: [{"name": "Ethernet", "is_up": True, "speed_mbps": 1000,
                  "addresses": [{"family": "IPv4", "address": "192.168.1.20"}]}],
    )
    return ip_monitor.App(tk_root)


def test_app_builds_and_persists_controls(app, tmp_path):
    assert app.root.title().startswith("实时 IP 检测 Pro")
    assert app.lan_var.get() == "192.168.1.20"
    app.cycle_interval()
    app.toggle_pause()
    app.toggle_top()
    config = json.loads((tmp_path / "config.json").read_text(encoding="utf-8"))
    assert config["interval"] == 10
    assert config["auto_refresh"] is False
    assert config["topmost"] is False


def test_app_exports_current_report(app, tmp_path, monkeypatch):
    app.latest_info = ip_core.IPInfo(query="8.8.8.8", ip="8.8.8.8", country="美国",
                                    asn="AS15169", source="ip-api.com")
    path = tmp_path / "report.json"
    monkeypatch.setattr(ip_monitor.filedialog, "asksaveasfilename", lambda **kwargs: str(path))
    app.export_current()
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["public_ip"]["ip"] == "8.8.8.8"
    assert data["version"] == ip_monitor.APP_VERSION


def test_intel_window_applies_results(app, tk_root):
    window = ip_monitor.IntelWindow(tk_root, app)
    window.input_text.delete("1.0", "end")
    window.input_text.insert("1.0", "8.8.8.8")
    infos = [ip_core.IPInfo(query="8.8.8.8", ip="8.8.8.8", country="美国",
                            asn="AS15169", source="ip-api.com", latency_ms=12)]
    window._apply_results(infos, [])
    assert len(window.tree.get_children()) == 1
    assert window.results[0].ip == "8.8.8.8"
    assert "1 成功" in window.status.cget("text")
    window._close()


def test_diagnostics_window_renders_summary(app, tk_root, monkeypatch):
    monkeypatch.setattr(ip_monitor.DiagnosticsWindow, "refresh", lambda self: None)
    window = ip_monitor.DiagnosticsWindow(tk_root, app)
    result = {
        "ping": {"host": "127.0.0.1", "sent": 4, "received": 4, "loss_percent": 0.0,
                 "min_ms": 1.0, "avg_ms": 1.5, "max_ms": 2.0, "jitter_ms": 0.5,
                 "samples": [1.0, 1.5, 2.0, 1.5]},
        "dns": {"ok": True, "latency_ms": 1, "addresses": ["127.0.0.1"], "error": ""},
        "http": {"ok": True, "latency_ms": 10, "url": "https://example.com", "error": ""},
        "interfaces": [{"name": "Loopback", "is_up": True,
                        "addresses": [{"family": "IPv4", "address": "127.0.0.1"}]}],
    }
    window._apply(result)
    text = window.text.get("1.0", "end")
    assert "== Ping 质量 ==" in text
    assert "== DNS ==" in text
    assert "Loopback" in text
    window._close()


def test_copy_text_updates_clipboard(app):
    app.copy_text("ip-monitor-test")
    assert app.root.clipboard_get() == "ip-monitor-test"


def test_long_metadata_expands_public_card(app):
    before = int(float(app.card_pub.cget("height")))
    app.pub_meta.config(text="很长归属地信息" * 80)
    app._fit_pub()
    assert int(float(app.card_pub.cget("height"))) > before


def test_secondary_windows_are_reused(app, tk_root, monkeypatch):
    monkeypatch.setattr(ip_monitor.DiagnosticsWindow, "refresh", lambda self: None)
    app.show_intel()
    first_intel = app._intel_window
    app.show_intel()
    assert app._intel_window is first_intel
    app.show_diagnostics()
    first_diag = app._diag_window
    app.show_diagnostics()
    assert app._diag_window is first_diag
    first_intel._close()
    first_diag._close()


def test_history_window_opens_with_existing_entries(app, tk_root):
    app.history = [{"t": "2026-01-01 00:00:00", "type": "first", "ip": "8.8.8.8"}]
    app.show_history()
    tk_root.update_idletasks()
    windows = [child for child in tk_root.winfo_children() if isinstance(child, tk.Toplevel)]
    history = next(window for window in windows if window.title() == "公网 IP 变化历史")
    text = history.winfo_children()[1].get("1.0", "end")
    assert "8.8.8.8" in text
    history.destroy()
