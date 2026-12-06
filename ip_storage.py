# -*- coding: utf-8 -*-
"""配置、历史记录与结果导出。"""
from __future__ import annotations

import csv
import io
import json
import logging
import os
import tempfile
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path

from ip_core import IPInfo, normalize_target

logger = logging.getLogger(__name__)
logger.addHandler(logging.NullHandler())

REFRESH_CHOICES = [5, 10, 30, 60]
DEFAULT_PING_HOST = "223.5.5.5"

# CSV 导出列；location / network / risk_labels 是 to_dict() 派生的展示字段，
# 必须一起导出，否则 CSV 会比 JSON 少三列关键信息。
CSV_FIELDS = [
    "checked_at", "query", "ip", "version", "hostname", "country", "country_code", "region", "city",
    "latitude", "longitude", "isp", "org", "asn", "domain", "timezone", "proxy", "hosting", "mobile",
    "vpn", "tor", "is_private", "is_global", "source", "latency_ms", "error",
    "location", "network", "risk_labels",
]


def _coerce_int(value, default: int) -> int:
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _coerce_bool(value, default: bool) -> bool:
    return value if isinstance(value, bool) else default


def _coerce_str(value, default: str) -> str:
    return value if isinstance(value, str) else default


@dataclass
class AppConfig:
    interval: int = 5
    topmost: bool = True
    ping_host: str = DEFAULT_PING_HOST
    auto_refresh: bool = True

    def normalized(self) -> AppConfig:
        ping_host = str(self.ping_host or "").strip()[:253]
        try:
            ping_host = normalize_target(ping_host) if ping_host else ""
        except ValueError:
            logger.debug("配置中的 ping_host 无效，已回退默认值：%r", self.ping_host)
            ping_host = ""
        return AppConfig(
            interval=self.interval if self.interval in REFRESH_CHOICES else 5,
            topmost=bool(self.topmost),
            ping_host=ping_host or DEFAULT_PING_HOST,
            auto_refresh=bool(self.auto_refresh),
        )


def atomic_write_text(path: str | os.PathLike[str], text: str) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(prefix=target.name + ".", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
            handle.flush()
            # os.replace 保证进程中断时不写坏文件；fsync 才能保证断电后内容已落盘
            os.fsync(handle.fileno())
        os.replace(temp_path, target)
    except Exception:
        try:
            os.unlink(temp_path)
        except OSError:
            pass
        raise


def load_config(path: str | os.PathLike[str]) -> AppConfig:
    """读取配置；单个字段损坏只回退该字段，不再丢弃整份配置。"""
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except Exception as exc:  # noqa: BLE001 - 文件缺失或损坏都回退默认配置
        logger.debug("读取配置失败 path=%s: %s", path, exc)
        return AppConfig()
    if not isinstance(data, dict):
        return AppConfig()
    return AppConfig(
        interval=_coerce_int(data.get("interval"), 5),
        topmost=_coerce_bool(data.get("topmost"), True),
        ping_host=_coerce_str(data.get("ping_host"), DEFAULT_PING_HOST),
        auto_refresh=_coerce_bool(data.get("auto_refresh"), True),
    ).normalized()


def save_config(path: str | os.PathLike[str], config: AppConfig) -> None:
    atomic_write_text(path, json.dumps(asdict(config.normalized()), ensure_ascii=False, indent=2))


def load_history(path: str | os.PathLike[str]) -> list[dict]:
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        return [item for item in data if isinstance(item, dict)] if isinstance(data, list) else []
    except Exception:  # noqa: BLE001
        return []


def save_history(path: str | os.PathLike[str], items: list[dict], limit: int = 100) -> None:
    limit = max(0, int(limit))
    selected = items[-limit:] if limit else []
    atomic_write_text(path, json.dumps(selected, ensure_ascii=False, indent=2))


def export_json(path: str | os.PathLike[str], data) -> None:
    atomic_write_text(path, json.dumps(data, ensure_ascii=False, indent=2))


def _info_dict(info: IPInfo | dict) -> dict:
    data = info.to_dict() if isinstance(info, IPInfo) else dict(info)
    labels = data.get("risk_labels")
    if isinstance(labels, list):
        # CSV 单元格不能直接存列表，转成顿号分隔文本
        data["risk_labels"] = "、".join(str(label) for label in labels)
    return data


# 归属地 / ISP 等字段来自远端不可信数据源，Excel 会把 = + - @ 开头的单元格当公式执行，
# 因此导出时统一加单引号前缀做中性化（OWASP CSV Injection 缓解措施）。
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _sanitize_cell(value):
    if isinstance(value, str) and value[:1] in _FORMULA_PREFIXES:
        return "'" + value
    return value


def export_csv(path: str | os.PathLike[str], infos: Iterable[IPInfo | dict]) -> None:
    rows = [_info_dict(info) for info in infos]
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDS, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({key: _sanitize_cell(value) for key, value in row.items()})
    atomic_write_text(path, "\ufeff" + buffer.getvalue())


def format_info(info: IPInfo) -> str:
    lines = [
        "查询目标：%s" % (info.query or info.ip or "—"),
        "IP 地址：%s" % (info.ip or "—"),
        "归属地：%s" % (info.location or "—"),
        "网络：%s" % (info.network or "—"),
        "时区：%s" % (info.timezone or "—"),
        "风险标记：%s" % ("、".join(info.risk_labels) or "未发现"),
        "数据源：%s" % (info.source or "—"),
        "检测时间：%s" % info.checked_at,
    ]
    if info.error:
        lines.append("错误：%s" % info.error)
    return "\n".join(lines)
