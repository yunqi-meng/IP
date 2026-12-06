# -*- coding: utf-8 -*-
"""IP 检测核心逻辑：输入解析、多源情报、GeoIP、Ping 与网卡信息。"""
from __future__ import annotations

import contextlib
import io
import ipaddress
import itertools
import json
import logging
import math
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field

APP_VERSION = "3.1.0"
USER_AGENT = "Mozilla/5.0 (IP-Monitor-Pro/%s)" % APP_VERSION
DEFAULT_PING_HOST = "223.5.5.5"
DNS_TIMEOUT = 5.0
MAX_RESPONSE_BYTES = 1 << 20  # 在线数据源响应体上限，防止异常/恶意响应撑爆内存

logger = logging.getLogger(__name__)
logger.addHandler(logging.NullHandler())

_TARGET_SPLIT = re.compile(r"[\s,，;；、]+")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z0-9-]{2,63}$")


@dataclass
class IPInfo:
    query: str = ""
    ip: str = ""
    version: int | None = None
    hostname: str = ""
    country: str = ""
    country_code: str = ""
    region: str = ""
    city: str = ""
    latitude: float | None = None
    longitude: float | None = None
    isp: str = ""
    org: str = ""
    asn: str = ""
    domain: str = ""
    timezone: str = ""
    proxy: bool | None = None
    hosting: bool | None = None
    mobile: bool | None = None
    vpn: bool | None = None
    tor: bool | None = None
    is_private: bool | None = None
    is_global: bool | None = None
    source: str = ""
    latency_ms: int | None = None
    error: str = ""
    checked_at: str = field(default_factory=lambda: time.strftime("%Y-%m-%d %H:%M:%S"))

    @property
    def location(self) -> str:
        return " · ".join(x for x in (self.country, self.region, self.city) if x)

    @property
    def network(self) -> str:
        return " · ".join(x for x in (self.asn, self.isp or self.org) if x)

    @property
    def risk_labels(self) -> list[str]:
        labels = []
        for label, value in (("代理", self.proxy), ("VPN", self.vpn), ("Tor", self.tor),
                             ("托管", self.hosting), ("移动网络", self.mobile)):
            if value is True:
                labels.append(label)
        return labels

    def to_dict(self) -> dict:
        data = asdict(self)
        data["location"] = self.location
        data["network"] = self.network
        data["risk_labels"] = self.risk_labels
        return data


def _to_float(value) -> float | None:
    """把数据源返回的经纬度等字段安全转为 float；非数值或非有限值返回 None。"""
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    # 同时排除 NaN 与 ±inf
    return number if math.isfinite(number) else None


def _read_limited(response, limit: int = MAX_RESPONSE_BYTES) -> bytes:
    """读取响应体并强制大小上限，超限抛出 ValueError。"""
    data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("响应体超过 %d 字节上限" % limit)
    return data


def _getaddrinfo(host: str, port=None, family: int = socket.AF_UNSPEC,
                 socktype: int = socket.SOCK_STREAM, timeout: float = DNS_TIMEOUT) -> list:
    """带超时的 getaddrinfo。

    socket.getaddrinfo 本身没有超时参数，DNS 服务器无响应时会阻塞数十秒，
    因此放到守护线程里执行并用 join(timeout) 限时；超时后线程仍在后台，
    但调用方可以立刻继续。
    """
    box: dict = {}

    def worker() -> None:
        try:
            box["value"] = socket.getaddrinfo(host, port, family, socktype)
        except Exception as exc:  # noqa: BLE001 - 原样回传给调用方
            box["error"] = exc

    thread = threading.Thread(target=worker, name="dns-%s" % host, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise TimeoutError("DNS 解析超时（%.1fs）：%s" % (timeout, host))
    if "error" in box:
        raise box["error"]
    return box.get("value", [])


def normalize_target(target: str) -> str:
    """把 IP、域名或 URL 归一化为查询目标；无效时抛出 ValueError。"""
    value = (target or "").strip().strip("[]()<>")
    if not value:
        raise ValueError("空目标")
    if "://" in value:
        value = urllib.parse.urlsplit(value).hostname or ""
    value = value.split("%", 1)[0]
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    try:
        domain = value.encode("idna").decode("ascii").lower().rstrip(".")
    except (UnicodeError, ValueError) as exc:
        raise ValueError("无效域名：%s" % target) from exc
    if domain != "localhost" and not _DOMAIN_RE.fullmatch(domain):
        raise ValueError("无效 IP 或域名：%s" % target)
    return domain


def parse_targets(text: str, limit: int = 100) -> tuple[list[str], list[str]]:
    """解析批量输入，去重并保留顺序；返回 (有效目标, 错误信息)。"""
    limit = max(0, int(limit))
    targets: list[str] = []
    errors: list[str] = []
    seen = set()
    for raw in _TARGET_SPLIT.split((text or "").strip()):
        if not raw:
            continue
        try:
            target = normalize_target(raw)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if target not in seen:
            seen.add(target)
            targets.append(target)
    if len(targets) > limit:
        errors.append("最多查询 %d 个目标，已忽略 %d 个。" % (limit, len(targets) - limit))
        targets = targets[:limit]
    return targets, errors


def resolve_target(target: str) -> tuple[str, str]:
    """返回 (IP, 原始域名)。域名解析失败时抛出 OSError。"""
    normalized = normalize_target(target)
    try:
        return str(ipaddress.ip_address(normalized)), ""
    except ValueError:
        infos = _getaddrinfo(normalized, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        for family, _, _, _, sockaddr in infos:
            if family in (socket.AF_INET, socket.AF_INET6):
                return sockaddr[0].split("%", 1)[0], normalized
        raise OSError("域名未解析出 IP 地址") from None


def _http_json(url: str, timeout: float = 5.0) -> dict:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})  # noqa: S310
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        data = _read_limited(response)
    payload = json.loads(data.decode("utf-8", "ignore"))
    if not isinstance(payload, dict):
        raise TypeError("响应不是 JSON 对象：%s" % url)
    return payload


def _http_text(url: str, timeout: float = 4.0) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        return _read_limited(response).decode("utf-8", "ignore").strip()


def _info_from_ipapi(data: dict, elapsed_ms: int) -> IPInfo | None:
    if data.get("status") != "success":
        return None
    try:
        ip = str(ipaddress.ip_address(str(data.get("query") or "")))
    except ValueError:
        return None
    asn_text = str(data.get("as") or "")
    asn = asn_text.split(" ", 1)[0] if asn_text.startswith("AS") else ""
    return IPInfo(
        query=ip, ip=ip,
        country=str(data.get("country") or ""), country_code=str(data.get("countryCode") or ""),
        region=str(data.get("regionName") or ""),
        city=str(data.get("city") or ""), isp=str(data.get("isp") or ""),
        org=str(data.get("org") or ""), asn=asn, timezone=str(data.get("timezone") or ""),
        latitude=_to_float(data.get("lat")), longitude=_to_float(data.get("lon")),
        proxy=data.get("proxy") if isinstance(data.get("proxy"), bool) else None,
        hosting=data.get("hosting") if isinstance(data.get("hosting"), bool) else None,
        mobile=data.get("mobile") if isinstance(data.get("mobile"), bool) else None,
        source="ip-api.com", latency_ms=elapsed_ms,
    )


def _info_from_ipwhois(data: dict, elapsed_ms: int) -> IPInfo | None:
    if data.get("success") is not True:
        return None
    try:
        ip = str(ipaddress.ip_address(str(data.get("ip") or "")))
    except ValueError:
        return None
    connection = data.get("connection") if isinstance(data.get("connection"), dict) else {}
    timezone = data.get("timezone") if isinstance(data.get("timezone"), dict) else {}
    return IPInfo(
        query=ip, ip=ip, country=str(data.get("country") or ""),
        country_code=str(data.get("country_code") or ""), region=str(data.get("region") or ""),
        city=str(data.get("city") or ""),
        latitude=_to_float(data.get("latitude")), longitude=_to_float(data.get("longitude")),
        isp=str(connection.get("isp") or ""), org=str(connection.get("org") or ""),
        asn=("AS%s" % connection["asn"]) if connection.get("asn") else "",
        domain=str(connection.get("domain") or ""), timezone=str(timezone.get("id") or ""),
        source="ipwho.is", latency_ms=elapsed_ms,
    )


# ipwho.is 走 HTTPS，是可信主源；ip-api.com 免费版只有明文 HTTP，
# 仅用于补充 ipwho.is 不提供的风险标记（proxy / hosting / mobile）。
_IPAPI_FIELDS = ("status,message,query,country,countryCode,regionName,city,isp,org,as,"
                 "mobile,proxy,hosting,timezone,lat,lon")
_RISK_FIELDS = ("proxy", "hosting", "mobile")


def _query_ipwhois(ip: str, timeout: float) -> IPInfo | None:
    started = time.perf_counter()
    try:
        data = _http_json("https://ipwho.is/%s" % urllib.parse.quote(ip, safe=":"), timeout)
        return _info_from_ipwhois(data, int((time.perf_counter() - started) * 1000))
    except Exception as exc:  # noqa: BLE001 - 任何失败都回退到下一个数据源
        logger.debug("ipwho.is 查询失败 ip=%s: %s", ip, exc)
        return None


def _query_ipapi(ip: str, timeout: float) -> IPInfo | None:
    started = time.perf_counter()
    path = urllib.parse.quote(ip, safe="") if ip else ""
    try:
        data = _http_json("http://ip-api.com/json/%s?lang=zh-CN&fields=%s" % (path, _IPAPI_FIELDS),
                          timeout)
        return _info_from_ipapi(data, int((time.perf_counter() - started) * 1000))
    except Exception as exc:  # noqa: BLE001
        logger.debug("ip-api.com 查询失败 ip=%s: %s", ip, exc)
        return None


def _merge_risk_flags(base: IPInfo, extra: IPInfo) -> None:
    """只把风险标记从明文 HTTP 源补进 HTTPS 主源记录，不覆盖身份字段。"""
    filled = False
    for key in _RISK_FIELDS:
        if getattr(base, key) is None and getattr(extra, key) is not None:
            setattr(base, key, getattr(extra, key))
            filled = True
    if filled:
        base.source = "%s + %s" % (base.source, extra.source)


def _lookup_online_ip(ip: str, timeout: float = 5.0, allow_http: bool = True) -> IPInfo | None:
    """在线查询单个 IP。

    默认以 HTTPS 的 ipwho.is 为准；ip-api.com（明文 HTTP）只用来补风险标记，
    这样中间人即使篡改 HTTP 响应，也最多影响风险标记，无法伪造国家 / ASN。
    allow_http=False 时完全不请求明文数据源。
    """
    base = _query_ipwhois(ip, timeout)
    if base is None:
        # HTTPS 主源不可用时退回 ip-api.com，保证可用性优先
        return _query_ipapi(ip, timeout) if allow_http else None
    if allow_http and any(getattr(base, key) is None for key in _RISK_FIELDS):
        extra = _query_ipapi(ip, timeout)
        if extra and not extra.error:
            _merge_risk_flags(base, extra)
    return base


def _fallback_public_ip() -> IPInfo | None:
    for url in ("https://api.ipify.org?format=json",
                "https://api64.ipify.org?format=json",
                "https://api6.ipify.org?format=json"):
        started = time.perf_counter()
        try:
            data = _http_json(url, 4)
            try:
                address = ipaddress.ip_address(str(data.get("ip") or ""))
            except ValueError:
                continue
            ip = str(address)
            return IPInfo(query=ip, ip=ip, version=address.version,
                          is_private=address.is_private, is_global=address.is_global,
                          source="ipify.org",
                          latency_ms=int((time.perf_counter() - started) * 1000))
        except Exception as exc:  # noqa: BLE001
            logger.debug("ipify 回退源失败 url=%s: %s", url, exc)
            continue
    return None


def lookup_online(target: str = "", timeout: float = 5.0, allow_http: bool = True) -> IPInfo | None:
    """在线查询单个目标；空目标表示当前公网 IP。"""
    started = time.perf_counter()
    if target:
        try:
            ip, hostname = resolve_target(target)
        except (ValueError, OSError, TimeoutError) as exc:
            return IPInfo(query=target, error=str(exc), checked_at=time.strftime("%Y-%m-%d %H:%M:%S"))
    else:
        ip, hostname = "", ""
    info = _lookup_online_ip(ip, timeout, allow_http)
    if info:
        info.query = target or info.ip
        info.hostname = hostname
        try:
            address = ipaddress.ip_address(info.ip)
            info.version = address.version
            info.is_private = address.is_private
            info.is_global = address.is_global
        except ValueError:
            pass
        return info
    if not target:
        info = _fallback_public_ip()
        if info:
            return info
        return IPInfo(query="当前公网 IP", error="所有在线检测源均不可用",
                      latency_ms=int((time.perf_counter() - started) * 1000))
    return IPInfo(query=target, ip=ip, hostname=hostname, error="在线查询失败，可检查网络或数据源限流",
                  latency_ms=int((time.perf_counter() - started) * 1000))


def get_public_info(timeout: float = 5.0) -> IPInfo | None:
    """兼容旧界面：返回当前公网 IP 信息。"""
    return lookup_online("", timeout)


class GeoIPRepository:
    """可选的 geoip2fast 适配器；未安装或加载失败时静默回退。"""

    def __init__(self, data_file: str | None = None) -> None:
        self._geo = None
        self._tried = False
        self._lock = threading.Lock()
        self.error = ""
        self.data_file = data_file

    def _load(self) -> None:
        if self._tried:
            return
        with self._lock:
            if self._tried:
                return
            try:
                from geoip2fast import geoip2fast as geo_module
                # GeoIP2Fast 在 Windows 上会先调用 ps 统计内存；仅用于展示，直接跳过该外部命令。
                if hasattr(geo_module, "get_mem_usage"):
                    geo_module.get_mem_usage = lambda: 0.0
                from geoip2fast import GeoIP2Fast
                options = {"verbose": False}
                if self.data_file:
                    options["geoip2fast_data_file"] = self.data_file
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self._geo = GeoIP2Fast(**options)
            except Exception as exc:  # noqa: BLE001
                self.error = str(exc)
            finally:
                self._tried = True

    @property
    def available(self) -> bool:
        self._load()
        return self._geo is not None

    def lookup(self, ip: str) -> IPInfo | None:
        self._load()
        if self._geo is None:
            return None
        try:
            result = self._geo.lookup(ip).to_dict()
            if (result.get("country_code") == "--" or
                    result.get("country_name") == "<not found in database>"):
                return None
            city = result.get("city") or {}
            if isinstance(city, dict):
                city_name = str(city.get("name") or "")
                region = str(city.get("subdivision_name") or "")
                latitude = _to_float(city.get("latitude"))
                longitude = _to_float(city.get("longitude"))
            else:
                city_name, region, latitude, longitude = str(city), "", None, None
            # geoip2fast 的 asn_name 可能是 "AS15169 Google LLC" 或纯名称，
            # 这里拆成标准 asn 字段与 org 字段，避免把整串塞进 asn。
            asn_raw = str(result.get("asn_name") or "").strip()
            asn, _, org = asn_raw.partition(" ")
            if not asn.upper().startswith("AS"):
                asn, org = "", asn_raw
            try:
                address = ipaddress.ip_address(ip)
                version, is_private, is_global = address.version, address.is_private, address.is_global
            except ValueError:
                version, is_private, is_global = None, bool(result.get("is_private")), None
            return IPInfo(
                query=ip, ip=ip, version=version,
                country=str(result.get("country_name") or ""),
                country_code=str(result.get("country_code") or ""), region=region, city=city_name,
                latitude=latitude, longitude=longitude,
                asn=asn, org=org, hostname=str(result.get("hostname") or ""),
                is_private=is_private, is_global=is_global,
                source="geoip2fast",
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("离线 GeoIP 查询失败 ip=%s: %s", ip, exc)
            return None


def _special_network_info(ip: str) -> IPInfo | None:
    address = ipaddress.ip_address(ip)
    if address.is_global and not address.is_multicast:
        return None
    if address.is_unspecified:
        label = "未指定地址"
    elif address.is_loopback:
        label = "回环地址"
    elif address.is_link_local:
        label = "链路本地地址"
    elif address.is_multicast:
        label = "组播地址"
    elif address.is_private:
        label = "私有网络"
    else:
        label = "保留 / 特殊网络"
    return IPInfo(query=ip, ip=ip, version=address.version, country=label,
                  is_private=address.is_private, is_global=False, source="本地分类")


class IPLookupService:
    """统一在线 / 离线查询入口，供界面和命令行共同使用。"""

    def __init__(self, enable_local: bool = True, geoip_data_file: str | None = None,
                 allow_http: bool = True) -> None:
        self.geoip = GeoIPRepository(geoip_data_file) if enable_local else None
        self.allow_http = allow_http

    def lookup(self, target: str = "", allow_online: bool = True) -> IPInfo:
        if not target:
            info = lookup_online("", allow_http=self.allow_http) if allow_online else None
            return info or IPInfo(query="当前公网 IP", error="无法获取当前公网 IP")
        try:
            ip, hostname = resolve_target(target)
        except (ValueError, OSError, TimeoutError) as exc:
            return IPInfo(query=target, error=str(exc))
        address = ipaddress.ip_address(ip)
        info = IPInfo(query=target, ip=ip, version=address.version, hostname=hostname,
                      is_private=address.is_private, is_global=address.is_global)
        special = _special_network_info(ip)
        if special:
            special.query, special.hostname = target, hostname
            return special
        online = lookup_online(ip, allow_http=self.allow_http) if allow_online else None
        local = self.geoip.lookup(ip) if self.geoip else None
        if online and not online.error:
            online.query, online.hostname = target, hostname
            online.version = address.version
            online.is_private, online.is_global = address.is_private, address.is_global
            if local:
                for key in ("country", "country_code", "region", "city", "asn", "org",
                            "latitude", "longitude"):
                    if not getattr(online, key) and getattr(local, key):
                        setattr(online, key, getattr(local, key))
            return online
        if local:
            local.query, local.hostname = target, hostname
            local.version = address.version
            local.is_private, local.is_global = address.is_private, address.is_global
            return local
        info.error = (online.error if online else "离线 GeoIP 数据不可用")
        return info

    def lookup_many(self, targets: Iterable[str], allow_online: bool = True,
                    max_workers: int = 4,
                    progress: Callable[[int, int], None] | None = None) -> list[IPInfo]:
        """并发查询多个目标；progress(已完成数, 总数) 可用于界面进度反馈。"""
        items = list(targets)
        if not items:
            return []

        def lookup_one(target: str) -> IPInfo:
            try:
                return self.lookup(target, allow_online)
            except Exception as exc:  # noqa: BLE001
                return IPInfo(query=target, error="查询异常：%s" % exc)

        total = len(items)
        results: list[IPInfo] = []
        with ThreadPoolExecutor(max_workers=max(1, min(max_workers, 8))) as pool:
            futures = [pool.submit(lookup_one, target) for target in items]
            for index, future in enumerate(futures, 1):
                results.append(future.result())
                if progress is not None:
                    try:
                        progress(index, total)
                    except Exception as exc:  # noqa: BLE001 - 进度回调不应影响查询
                        logger.debug("进度回调异常: %s", exc)
        return results


def get_lan_ip() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except socket.gaierror:
            return "无法获取"
    finally:
        sock.close()


def get_local_interfaces() -> list[dict]:
    """返回网卡接口列表；优先使用 psutil，否则回退标准库。"""
    try:
        import psutil
        interfaces = []
        all_stats = psutil.net_if_stats()
        for name, addresses in psutil.net_if_addrs().items():
            stats = all_stats.get(name)
            interfaces.append({
                "name": name,
                "is_up": bool(stats.is_up) if stats else None,
                "speed_mbps": getattr(stats, "speed", None) if stats else None,
                "addresses": [{"family": "IPv6" if a.family == socket.AF_INET6 else "IPv4",
                               "address": a.address.split("%", 1)[0]} for a in addresses
                              if a.family in (socket.AF_INET, socket.AF_INET6)],
            })
        return interfaces
    except Exception:  # noqa: BLE001, S110
        pass
    v4, v6 = get_local_ips()
    return [{"name": "系统", "is_up": True, "speed_mbps": None,
             "addresses": [{"family": "IPv4", "address": ip} for ip in v4 if ip != "未获取到"] +
                          [{"family": "IPv6", "address": ip} for ip in v6]}]


def get_local_ips() -> tuple[list[str], list[str]]:
    v4, v6 = set(), set()
    try:
        for info in _getaddrinfo(socket.gethostname(), None, socket.AF_UNSPEC):
            addr = info[4][0].split("%", 1)[0]
            if info[0] == socket.AF_INET and addr != "127.0.0.1":
                v4.add(addr)
            elif info[0] == socket.AF_INET6:
                low = addr.lower()
                if not low.startswith(("::1", "fe80", "fc", "fd")):
                    v6.add(addr)
    except Exception as exc:  # noqa: BLE001
        logger.debug("获取本机地址失败: %s", exc)
    return sorted(v4) or ["未获取到"], sorted(v6)


def get_public_ipv6(timeout: float = 4.0) -> str | None:
    for url in ("https://api6.ipify.org?format=json", "https://ipv6.icanhazip.com"):
        try:
            data = _http_json(url, timeout) if "format=json" in url else _http_text(url, timeout)
            value = str(data.get("ip") or "") if isinstance(data, dict) else data
            if value and ":" in value and ipaddress.ip_address(value).version == 6:
                return value
        except Exception:  # noqa: BLE001, S112
            continue
    return None


def ping_ms(host: str = DEFAULT_PING_HOST, timeout_ms: int = 1000) -> float | None:
    """执行一次系统 Ping，返回毫秒；失败返回 None。"""
    if os.name == "nt":
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), host]
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        encodings = ("gbk", "utf-8")
    else:
        # macOS 的 -W 单位是毫秒，Linux/BSD 是秒
        wait = str(timeout_ms) if sys.platform == "darwin" else str(max(1, timeout_ms // 1000))
        cmd = ["ping", "-c", "1", "-W", wait, host]
        flags = 0
        encodings = ("utf-8",)
    try:
        result = subprocess.run(cmd, check=False, capture_output=True, timeout=timeout_ms / 1000 + 3,  # noqa: S603
                                creationflags=flags)
        output = ""
        for encoding in encodings:
            try:
                output = result.stdout.decode(encoding)
                break
            except UnicodeDecodeError:
                continue
        else:
            # 所有候选编码都失败时用替换字符兜底，保证仍能匹配延迟数字
            output = result.stdout.decode(encodings[0], "replace")
        match = re.search(r"(?:time|时间)[=<]\s*(\d+(?:\.\d+)?)\s*ms", output, re.IGNORECASE)
        return round(float(match.group(1)), 2) if match else None
    except Exception as exc:  # noqa: BLE001
        logger.debug("Ping 失败 host=%s: %s", host, exc)
        return None


def ping_stats(host: str = DEFAULT_PING_HOST, count: int = 4,
               timeout_ms: int = 1000) -> dict:
    """多次 Ping 统计：最小 / 平均 / 最大延迟、抖动与丢包率。"""
    count = max(1, min(int(count), 10))
    samples = [ping_ms(host, timeout_ms) for _ in range(count)]
    received = [value for value in samples if value is not None]
    jitter = (sum(abs(b - a) for a, b in itertools.pairwise(received)) / (len(received) - 1)
              if len(received) > 1 else 0.0)
    return {
        "host": host,
        "sent": count,
        "received": len(received),
        "loss_percent": round((count - len(received)) * 100 / count, 1),
        "min_ms": round(min(received), 2) if received else None,
        "avg_ms": round(sum(received) / len(received), 2) if received else None,
        "max_ms": round(max(received), 2) if received else None,
        "jitter_ms": round(jitter, 2),
        "samples": samples,
    }


def measure_dns(host: str, timeout: float = DNS_TIMEOUT) -> dict:
    started = time.perf_counter()
    try:
        infos = _getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM, timeout)
        addresses = sorted({item[4][0].split("%", 1)[0] for item in infos})
        return {"host": host, "ok": bool(addresses), "latency_ms": int((time.perf_counter() - started) * 1000),
                "addresses": addresses, "error": ""}
    except Exception as exc:  # noqa: BLE001 - 失败也要返回结构化结果
        return {"host": host, "ok": False, "latency_ms": int((time.perf_counter() - started) * 1000),
                "addresses": [], "error": str(exc)}


# HTTPS 探测目标按顺序尝试，避免单点（尤其境外不可达站点）导致误判网络异常
HTTP_PROBE_URLS = (
    "https://www.baidu.com/favicon.ico",
    "https://www.qq.com/favicon.ico",
    "https://www.cloudflare.com/favicon.ico",
)


def measure_http(url: str = "", timeout: float = 5.0) -> dict:
    """测量 HTTPS 握手 + 首字节耗时；url 为空时依次尝试内置探测目标。"""
    urls = (url,) if url else HTTP_PROBE_URLS
    started = time.perf_counter()
    last_error = ""
    for target in urls:
        try:
            request = urllib.request.Request(target, headers={"User-Agent": USER_AGENT, "Range": "bytes=0-0"})  # noqa: S310
            with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
                response.read(1)
                status = response.status
            return {"url": target, "ok": 200 <= status < 400, "status": status,
                    "latency_ms": int((time.perf_counter() - started) * 1000), "error": ""}
        except Exception as exc:  # noqa: BLE001
            last_error = str(exc)
            logger.debug("HTTPS 探测失败 url=%s: %s", target, exc)
    return {"url": urls[0], "ok": False, "status": None,
            "latency_ms": int((time.perf_counter() - started) * 1000), "error": last_error}


def reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:  # noqa: BLE001
        return ""
