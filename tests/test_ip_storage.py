# -*- coding: utf-8 -*-
import csv
import json

import pytest

import ip_storage
from ip_core import IPInfo


def test_config_round_trip_and_normalization(tmp_path):
    path = tmp_path / "config.json"
    config = ip_storage.AppConfig(interval=30, topmost=False, ping_host="example.com", auto_refresh=False)
    ip_storage.save_config(path, config)
    loaded = ip_storage.load_config(path)
    assert loaded == config

    path.write_text(json.dumps({"interval": 999, "topmost": 1, "ping_host": ""}), encoding="utf-8")
    loaded = ip_storage.load_config(path)
    assert loaded.interval == 5
    assert loaded.topmost is True
    assert loaded.ping_host == "223.5.5.5"


def test_history_round_trip_and_limit(tmp_path):
    path = tmp_path / "history.json"
    items = [{"t": str(index), "type": "first", "ip": "8.8.8.8"} for index in range(120)]
    ip_storage.save_history(path, items, limit=100)
    loaded = ip_storage.load_history(path)
    assert len(loaded) == 100
    assert loaded[0]["t"] == "20"


def test_export_json_and_csv(tmp_path):
    info = IPInfo(query="8.8.8.8", ip="8.8.8.8", version=4, country="美国",
                  region="弗吉尼亚州", city="Ashburn", asn="AS15169", isp="Google LLC",
                  proxy=True, hosting=True, source="ip-api.com", latency_ms=12)
    json_path = tmp_path / "result.json"
    csv_path = tmp_path / "result.csv"
    ip_storage.export_json(json_path, [info.to_dict()])
    ip_storage.export_csv(csv_path, [info])

    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data[0]["risk_labels"] == ["代理", "托管"]
    with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 1
    assert rows[0]["ip"] == "8.8.8.8"
    assert rows[0]["asn"] == "AS15169"


def test_format_info_contains_key_fields():
    info = IPInfo(query="1.1.1.1", ip="1.1.1.1", country="澳大利亚", isp="Cloudflare",
                  asn="AS13335", source="ipwho.is")
    text = ip_storage.format_info(info)
    assert "1.1.1.1" in text
    assert "AS13335" in text
    assert "Cloudflare" in text


def test_corrupt_config_and_history_fall_back(tmp_path):
    config_path = tmp_path / "config.json"
    history_path = tmp_path / "history.json"
    config_path.write_text("{broken", encoding="utf-8")
    history_path.write_text("not json", encoding="utf-8")
    assert ip_storage.load_config(config_path) == ip_storage.AppConfig()
    assert ip_storage.load_history(history_path) == []


def test_config_rejects_non_boolean_strings(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(
        json.dumps({"topmost": "false", "auto_refresh": "false", "ping_host": 123}),
        encoding="utf-8",
    )
    config = ip_storage.load_config(path)
    assert config.topmost is True
    assert config.auto_refresh is True
    assert config.ping_host == "223.5.5.5"


def test_history_zero_limit_writes_empty_list(tmp_path):
    path = tmp_path / "history.json"
    ip_storage.save_history(path, [{"ip": "8.8.8.8"}], limit=0)
    assert ip_storage.load_history(path) == []


def test_csv_handles_commas_quotes_and_newlines(tmp_path):
    path = tmp_path / "special.csv"
    info = IPInfo(query="example.com", ip="8.8.8.8", country='A,"B"\nC', isp="Test, Inc.")
    ip_storage.export_csv(path, [info])
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0]["country"] == 'A,"B"\nC'
    assert rows[0]["isp"] == "Test, Inc."


def test_atomic_write_failure_cleans_temp_file(tmp_path, monkeypatch):
    target = tmp_path / "data.json"

    def fail_replace(*args, **kwargs):
        raise OSError("replace failed")

    monkeypatch.setattr(ip_storage.os, "replace", fail_replace)
    with pytest.raises(OSError):
        ip_storage.atomic_write_text(target, "{}")
    assert list(tmp_path.iterdir()) == []
