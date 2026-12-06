# AI生成
# -*- coding: utf-8 -*-
"""实时 IP 检测工具 Pro —— 多源情报 / 批量查询 / 网络诊断 / 深色卡片 UI

功能：
  · 公网 IPv4 + 归属地 / 运营商 / ASN / 风险标记（多源自动切换）
  · 公网 IPv6 检测
  · 局域网 IP + 本机全部网卡地址（IPv4 / 全局 IPv6）
  · 网络状况：Ping 延迟 + 在线状态指示灯
  · 批量 IP 情报：IPv4 / IPv6 / 域名并发查询，JSON / CSV 导出
  · 网络诊断：多次 Ping、抖动、丢包率、DNS 与 HTTP 延迟
  · 公网 IP 变化历史（本地持久化保存，弹窗查看）
  · 配置持久化、自动刷新暂停、刷新间隔可调、窗口置顶开关
  · 可选 geoip2fast 离线 GeoIP / psutil 网卡增强
  · 深色现代界面，支持 Windows 高分屏缩放与深色标题栏
"""
import argparse
import ctypes
import json
import logging
import os
import sys
import tempfile
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

import ip_core
import ip_storage

try:
    import winsound
except ImportError:
    winsound = None

logger = logging.getLogger("ip_monitor")
logger.addHandler(logging.NullHandler())

APP_VERSION = ip_core.APP_VERSION
REFRESH_CHOICES = ip_storage.REFRESH_CHOICES

# ---------- 配色 ----------
BG        = "#0d1320"   # 背景
BG_GRAD   = "#1d2a45"   # 顶部渐变起点
CARD      = "#161f2e"   # 卡片
CARD_HI   = "#223048"   # 卡片高亮 / 按钮
LINE      = "#26344d"   # 描边
TEXT      = "#eaf1fb"   # 主文字
SUB       = "#8ea1bd"   # 次要文字
ACCENT    = "#4ea1ff"   # 强调色
ACCENT_HV = "#6db6ff"
ACCENT_FG = "#0a1524"
BTN_HV    = "#2c3d5c"
GREEN     = "#3ddc97"
RED       = "#ff7269"
AMBER     = "#ffc857"
AMBER_DIM = "#6b5a2a"


def _enable_dpi_awareness():
    """让界面在高分屏（125%/150% 缩放）下保持清晰"""
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:  # noqa: BLE001
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:  # noqa: BLE001, S110
            pass


_enable_dpi_awareness()


def enable_dark_titlebar(win):
    """Windows 10+ 深色标题栏（不支持时静默跳过）"""
    try:
        win.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(win.winfo_id())
        for attr in (20, 19):  # DWMWA_USE_IMMERSIVE_DARK_MODE
            val = ctypes.c_int(1)
            if ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(val), 4) == 0:
                break
    except Exception:  # noqa: BLE001, S110
        pass


def app_dir():
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def _is_writable(path: str) -> bool:
    """探测目录是否可写；只读目录（如 Program Files）返回 False。"""
    try:
        os.makedirs(path, exist_ok=True)
        probe = os.path.join(path, ".ip-monitor-write-probe")
        with open(probe, "w", encoding="utf-8"):
            pass
        os.remove(probe)
        return True
    except OSError:
        return False


def data_dir() -> str:
    """配置文件落地目录。

    优先用程序自身目录；若该目录只读（装在 Program Files 等位置），
    依次回退到 %APPDATA%/IP检测Pro、用户主目录、临时目录，
    避免配置和历史记录每次都保存失败。
    """
    primary = app_dir()
    if _is_writable(primary):
        return primary
    for candidate in (os.environ.get("APPDATA"), os.path.expanduser("~")):
        if not candidate:
            continue
        target = os.path.join(candidate, "IP检测Pro")
        if _is_writable(target):
            logger.warning("程序目录只读，配置改存到 %s", target)
            return target
    fallback = os.path.join(tempfile.gettempdir(), "IP检测Pro")
    logger.warning("未找到可写目录，配置改存到临时目录 %s", fallback)
    return fallback


# ---------- 历史记录与配置持久化 ----------
HIST_FILE = os.path.join(data_dir(), "ip_history.json")
CONFIG_FILE = os.path.join(data_dir(), "ip_monitor_config.json")


def load_history():
    return ip_storage.load_history(HIST_FILE)


def save_history(items):
    try:
        ip_storage.save_history(HIST_FILE, items)
    except Exception:  # noqa: BLE001, S110
        pass


# ---------- 网络检测兼容入口 ----------
get_lan_ip = ip_core.get_lan_ip
get_local_ips = ip_core.get_local_ips
get_public_info = ip_core.get_public_info
get_public_ipv6 = ip_core.get_public_ipv6
ping_ms = ip_core.ping_ms


# ---------- 绘图辅助 ----------
def _round_rect(cv, x1, y1, x2, y2, r, **kw):
    pts = [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2,
           x2 - r, y2, x1 + r, y2, x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]
    return cv.create_polygon(pts, smooth=True, **kw)


def _hex_rgb(c):
    return tuple(int(c[i:i + 2], 16) for i in (1, 3, 5))


def _rgb_hex(r, g, b):
    return "#%02x%02x%02x" % (r, g, b)


def _lerp_hex(c1, c2, f):
    a, b = _hex_rgb(c1), _hex_rgb(c2)
    return _rgb_hex(*[int(x + (y - x) * f) for x, y in zip(a, b, strict=True)])


class Header(tk.Canvas):
    """顶部：渐变背景 + 标题 + 网络状态胶囊"""

    def __init__(self, master, app, height):
        super().__init__(master, height=height, bg=BG, highlightthickness=0)
        self.app = app
        self._status = (AMBER, "检测中")
        self.bind("<Configure>", lambda e: self._draw())

    def set_status(self, color, text):
        self._status = (color, text)
        self._draw()

    def set_dot(self, color):
        self._status = (color, self._status[1])
        self._draw()

    def _draw(self):
        self.delete("all")
        w, h = self.winfo_width(), max(self.winfo_height(), 1)
        if w < 10:
            return
        app, S = self.app, self.app.S
        for i in range(int(h)):  # 垂直渐变
            self.create_line(0, i, w, i, fill=_lerp_hex(BG_GRAD, BG, i / max(h - 1, 1)))
        y = S(14)
        self.create_text(S(16), y, anchor="nw", text="IP 检测 Pro",
                         font=app.F_TITLE, fill=TEXT)
        self.create_text(S(16), y + app.ls(app.F_TITLE) + S(3), anchor="nw",
                         text="实时网络信息 · v%s" % APP_VERSION, font=app.F_SUB, fill=SUB)
        # 右侧状态胶囊
        color, label = self._status
        pw = app.F_SUB.measure(label) + S(36)
        ph = S(26)
        x2, y1 = w - S(14), S(18)
        _round_rect(self, x2 - pw, y1, x2, y1 + ph, ph / 2, fill=CARD_HI, outline=LINE)
        d = S(8)
        cx, cy = x2 - pw + S(14), y1 + ph / 2
        self.create_oval(cx - d / 2, cy - d / 2, cx + d / 2, cy + d / 2,
                         fill=color, outline="")
        self.create_text(cx + d / 2 + S(7), cy, text=label,
                         font=app.F_SUB, fill=TEXT, anchor="w")


class Card(tk.Canvas):
    """圆角卡片容器"""

    def __init__(self, master, app, width, height, bg=CARD):
        super().__init__(master, width=width, height=height, bg=BG, highlightthickness=0)
        self.app = app
        self._bg = bg
        self.bind("<Configure>", lambda e: self._paint())

    def _paint(self):
        self.delete("bg")
        w, h = max(self.winfo_width(), 1), max(self.winfo_height(), 1)
        _round_rect(self, 1, 1, w - 2, h - 2, self.app.S(14),
                    fill=self._bg, outline=LINE, tags="bg")

    def set_height(self, h):
        try:
            cur = int(float(self.cget("height")))
        except Exception:  # noqa: BLE001
            cur = 0
        if abs(cur - h) > 1:
            self.config(height=h)


class App:
    def __init__(self, root):
        self.root = root
        self.config = ip_storage.load_config(CONFIG_FILE)
        root.title("实时 IP 检测 Pro v%s" % APP_VERSION)
        root.configure(bg=BG)
        root.resizable(False, False)
        root.attributes("-topmost", self.config.topmost)
        self.topmost = self.config.topmost
        root.protocol("WM_DELETE_WINDOW", self.on_close)

        # DPI 缩放（所有像素常量按此缩放，高分屏不变形）
        self.scale = max(root.winfo_fpixels("1i") / 96.0, 1.0)

        # 字体（pt 由 tk 按 DPI 自动换算）
        self.F_TITLE = tkfont.Font(family="Microsoft YaHei UI", size=16, weight="bold")
        self.F_H2    = tkfont.Font(family="Microsoft YaHei UI", size=12, weight="bold")
        self.F_SUB   = tkfont.Font(family="Microsoft YaHei UI", size=9)
        self.F_LABEL = tkfont.Font(family="Microsoft YaHei UI", size=9, weight="bold")
        self.F_IP4   = tkfont.Font(family="Consolas", size=18, weight="bold")
        self.F_IP6   = tkfont.Font(family="Consolas", size=11)
        self.F_LAN   = tkfont.Font(family="Consolas", size=14, weight="bold")
        self.F_SMALL = tkfont.Font(family="Microsoft YaHei UI", size=9)
        self.F_BTN   = tkfont.Font(family="Microsoft YaHei UI", size=9)
        self.F_STAT  = tkfont.Font(family="Microsoft YaHei UI", size=8)

        # 运行状态
        self._closing = False
        self._busy = False
        self._busy_since = 0.0
        self._paused = not self.config.auto_refresh
        self.interval = self.config.interval
        self.ping_host = self.config.ping_host
        self._next_at = None
        self._pending = 0
        self._blink_on = True
        self._flash_until = 0.0
        self._flash_msg = ""
        self._flash_warn = False
        self.last_pub_ip = None
        self.last_pub_time = ""
        self.api_ms = None
        self.ping_v = None
        self.pub_ok = None
        self.all_text = ""
        self.history = load_history()
        self.latest_info = None
        self.latest_v6 = ""
        # IPv6 检测独立于刷新周期：无 IPv6 时探测会超时数秒，
        # 放在刷新周期里会让状态长期停在「检测中」，因此单独调度并做指数退避。
        self._v6_busy = False
        self._v6_failures = 0
        self._next_v6_at = 0.0
        self.allow_http = True
        geoip_file = next((os.path.join(app_dir(), name) for name in (
            "geoip2fast-asn-ipv6.dat.gz", "geoip2fast-asn.dat.gz",
            "geoip2fast-city-asn-ipv6.dat.gz", "geoip2fast-ipv6.dat.gz", "geoip2fast.dat.gz",
        ) if os.path.isfile(os.path.join(app_dir(), name))), None)
        self.service = ip_core.IPLookupService(geoip_data_file=geoip_file,
                                               allow_http=self.allow_http)
        self._intel_window = None
        self._diag_window = None

        self._build_ui()
        self._make_icon()
        enable_dark_titlebar(root)

        root.update_idletasks()
        w, h = root.winfo_reqwidth(), root.winfo_reqheight()
        root.geometry("%dx%d" % (w, h))
        self._center(w, h)

        self.refresh_lan()
        self.refresh()
        self._start_v6_probe()
        root.after(1000, self._tick)

    # ---------- 布局辅助 ----------
    def S(self, v):
        return round(v * self.scale)

    def ls(self, f):
        return f.metrics("linespace")

    @staticmethod
    def _format_ms(value):
        return str(int(value)) if float(value).is_integer() else ("%.1f" % value)

    def _section(self, card, text):
        card.create_window(self.S(16), self.S(12), anchor="nw",
                           window=tk.Label(card, text=text, font=self.F_LABEL,
                                           bg=card._bg, fg=SUB))

    def _copyable(self, master, bg, font, var, fg=TEXT, wrap=0):
        """点击即复制的文本标签"""
        lbl = tk.Label(master, textvariable=var, font=font, bg=bg, fg=fg,
                       wraplength=wrap, justify="left", cursor="hand2")
        lbl._base_fg = fg

        def _copy(_e=None):
            self.copy_text(var.get())
            lbl.config(fg=GREEN)
            lbl.after(900, lambda: lbl.winfo_exists() and lbl.config(fg=lbl._base_fg))

        lbl.bind("<Button-1>", _copy)
        lbl.bind("<Enter>", lambda e: lbl.config(fg=ACCENT))
        lbl.bind("<Leave>", lambda e: lbl.config(fg=lbl._base_fg))
        return lbl

    def _btn(self, master, text, cmd, primary=False):
        bg = ACCENT if primary else CARD_HI
        fg = ACCENT_FG if primary else TEXT
        hv = ACCENT_HV if primary else BTN_HV
        b = tk.Label(master, text=text, bg=bg, fg=fg, font=self.F_BTN,
                     padx=self.S(12), pady=self.S(6), cursor="hand2")
        b.bind("<Enter>", lambda e: b.config(bg=hv))
        b.bind("<Leave>", lambda e: b.config(bg=bg))
        b.bind("<Button-1>", lambda e: cmd())
        return b

    def _build_ui(self):
        S = self.S
        self.CARD_W = S(448)
        IW = self.CARD_W - S(32)  # 卡片内容宽度
        pad = tk.Frame(self.root, bg=BG)
        pad.pack(fill="both", expand=True, padx=S(16), pady=S(6))

        # 顶部标题
        header_h = self.ls(self.F_TITLE) + self.ls(self.F_SUB) + S(32)
        self.header = Header(pad, self, header_h)
        self.header.pack(fill="x")

        # —— 公网 IPv4 卡片 ——
        self.card_pub = Card(pad, self, self.CARD_W,
                             S(12) + self.ls(self.F_LABEL) + S(6) + self.ls(self.F_IP4)
                             + S(8) + self.ls(self.F_SMALL) + S(14))
        self.card_pub.pack(fill="x", pady=(S(12), 0))
        self._section(self.card_pub, "公网 IP（IPv4）")
        self.pub_var = tk.StringVar(value="检测中…")
        self.pub_lbl = self._copyable(self.card_pub, CARD, self.F_IP4, self.pub_var)
        y = S(12) + self.ls(self.F_LABEL) + S(6)
        self.card_pub.create_window(S(16), y, anchor="nw", window=self.pub_lbl)
        self.card_pub.create_window(self.CARD_W - S(14), y + self.ls(self.F_IP4) // 2,
                                    anchor="e", window=self._btn(self.card_pub, "复制",
                                    lambda: self.copy_text(self.pub_var.get())))
        self.pub_meta = tk.Label(self.card_pub, text="", font=self.F_SMALL,
                                 bg=CARD, fg=SUB, wraplength=IW, justify="left")
        self.card_pub.create_window(S(16), y + self.ls(self.F_IP4) + S(8),
                                    anchor="nw", window=self.pub_meta, width=IW)

        # —— 公网 IPv6 卡片 ——
        self.card_v6 = Card(pad, self, self.CARD_W,
                            S(12) + self.ls(self.F_LABEL) + S(6) + 2 * self.ls(self.F_IP6) + S(14))
        self.card_v6.pack(fill="x", pady=(S(10), 0))
        self._section(self.card_v6, "公网 IP（IPv6）")
        self.v6_var = tk.StringVar(value="检测中…")
        self.v6_lbl = self._copyable(self.card_v6, CARD, self.F_IP6, self.v6_var,
                                     wrap=IW - S(76))
        y = S(12) + self.ls(self.F_LABEL) + S(6)
        self.card_v6.create_window(S(16), y, anchor="nw", window=self.v6_lbl)
        self.card_v6.create_window(self.CARD_W - S(14), y + self.ls(self.F_IP6) // 2,
                                   anchor="e", window=self._btn(self.card_v6, "复制",
                                   lambda: self.copy_text(self.v6_var.get())))

        # —— 局域网卡片 ——
        self.card_lan = Card(pad, self, self.CARD_W,
                             S(12) + self.ls(self.F_LABEL) + S(6) + self.ls(self.F_LAN)
                             + S(8) + 2 * self.ls(self.F_SMALL) + S(14))
        self.card_lan.pack(fill="x", pady=(S(10), 0))
        self._section(self.card_lan, "局域网 IP")
        self.lan_var = tk.StringVar(value="检测中…")
        self.lan_lbl = self._copyable(self.card_lan, CARD, self.F_LAN, self.lan_var)
        y = S(12) + self.ls(self.F_LABEL) + S(6)
        self.card_lan.create_window(S(16), y, anchor="nw", window=self.lan_lbl)
        self.card_lan.create_window(self.CARD_W - S(14), y + self.ls(self.F_LAN) // 2,
                                    anchor="e", window=self._btn(self.card_lan, "复制",
                                    lambda: self.copy_text(self.lan_var.get())))
        self.lan_all = tk.StringVar(value="全部网卡：检测中…")
        self.lan_all_lbl = self._copyable(self.card_lan, CARD, self.F_SMALL,
                                          self.lan_all, fg=SUB, wrap=IW)
        self.card_lan.create_window(S(16), y + self.ls(self.F_LAN) + S(8),
                                    anchor="nw", window=self.lan_all_lbl, width=IW)

        # —— 网络状况卡片 ——
        self.card_net = Card(pad, self, self.CARD_W,
                             S(12) + self.ls(self.F_LABEL) + S(6) + self.ls(self.F_SMALL) + S(14))
        self.card_net.pack(fill="x", pady=(S(10), 0))
        self._section(self.card_net, "网络状况")
        self.net_lbl = tk.Label(self.card_net, text="等待检测…", font=self.F_SMALL,
                                bg=CARD, fg=SUB)
        self.card_net.create_window(S(16), S(12) + self.ls(self.F_LABEL) + S(6),
                                    anchor="nw", window=self.net_lbl)

        # —— 工具栏 ——
        bar = tk.Frame(pad, bg=BG)
        bar.pack(fill="x", pady=(S(14), 0))
        self._btn(bar, "立即刷新", self.manual_refresh, primary=True).pack(side="left")
        self._btn(bar, "复制全部", self.copy_all).pack(side="left", padx=(S(8), 0))
        self._btn(bar, "历史记录", self.show_history).pack(side="left", padx=(S(8), 0))
        self._btn(bar, "IP 情报", self.show_intel).pack(side="left", padx=(S(8), 0))

        bar2 = tk.Frame(pad, bg=BG)
        bar2.pack(fill="x", pady=(S(8), 0))
        self._btn(bar2, "网络诊断", self.show_diagnostics).pack(side="left")
        self._btn(bar2, "导出", self.export_current).pack(side="left", padx=(S(8), 0))
        self._btn(bar2, "Ping 目标", self.set_ping_host).pack(side="left", padx=(S(8), 0))
        right = tk.Frame(bar2, bg=BG)
        right.pack(side="right")
        self.btn_top = self._btn(right, "置顶 开" if self.topmost else "置顶 关", self.toggle_top)
        self.btn_top.pack(side="left", padx=(S(8), 0))
        self.btn_iv = self._btn(right, "间隔 %ds" % self.interval, self.cycle_interval)
        self.btn_iv.pack(side="left", padx=(S(8), 0))
        self.btn_pause = self._btn(right, "继续" if self._paused else "暂停", self.toggle_pause)
        self.btn_pause.pack(side="left", padx=(S(8), 0))

        # —— 底部状态栏 ——
        self.foot = tk.Label(pad, text="准备中…", font=self.F_STAT, bg=BG, fg=SUB, anchor="w")
        self.foot.pack(fill="x", pady=(S(8), S(4)))

        self.pub_var.set("检测中…")
        self._update_footer(self.interval)

    def _make_icon(self):
        """程序图标：渐变底 + 白色圆点"""
        try:
            n = 32
            img = tk.PhotoImage(master=self.root, width=n, height=n)
            for y in range(n):
                col = _lerp_hex("#3f7fe0", "#17335e", y / (n - 1))
                img.put("{" + " ".join([col] * n) + "}", to=(0, y, n, y + 1))
            r = 7
            for yy in range(-r, r + 1):
                dx = int((r * r - yy * yy) ** 0.5)
                img.put("{" + " ".join(["#ffffff"] * (2 * dx)) + "}",
                        to=(16 - dx, 16 + yy, 16 + dx, 17 + yy))
            self.root.iconphoto(True, img)
            self._icon = img  # 保持引用防止被回收
        except Exception:  # noqa: BLE001, S110
            pass

    def _center(self, w, h):
        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        self.root.geometry("+%d+%d" % (max((sw - w) // 2, 0), max((sh - h) // 2 - 40, 0)))

    # ---------- 自适应卡片高度（文本换行时不被裁切） ----------
    def _fit_pub(self):
        self.root.update_idletasks()
        self.card_pub.set_height(self.S(12) + self.ls(self.F_LABEL) + self.S(6)
                                 + self.ls(self.F_IP4) + self.S(8)
                                 + self.pub_meta.winfo_reqheight() + self.S(14))

    def _fit_v6(self):
        self.root.update_idletasks()
        self.card_v6.set_height(self.S(12) + self.ls(self.F_LABEL) + self.S(6)
                                + max(2 * self.ls(self.F_IP6), self.v6_lbl.winfo_reqheight())
                                + self.S(14))

    def _fit_lan(self):
        self.root.update_idletasks()
        self.card_lan.set_height(self.S(12) + self.ls(self.F_LABEL) + self.S(6)
                                 + self.ls(self.F_LAN) + self.S(8)
                                 + self.lan_all_lbl.winfo_reqheight() + self.S(14))

    # ---------- 局域网 ----------
    def refresh_lan(self):
        self.lan_var.set(ip_core.get_lan_ip())
        parts = []
        for interface in ip_core.get_local_interfaces():
            addresses = [item["address"] for item in interface.get("addresses", [])]
            if addresses:
                parts.append("%s：%s" % (interface.get("name") or "网卡", ", ".join(addresses)))
        self.all_text = " · ".join(parts) or "未获取到"
        self.lan_all.set("全部网卡：" + self.all_text)
        self._fit_lan()

    # ---------- 检测主流程 ----------
    def manual_refresh(self):
        self.refresh()
        self._start_v6_probe(force=True)

    def refresh(self):
        if self._closing or self._busy:
            return
        self._busy = True
        self._busy_since = time.time()
        self._pending = 2
        self._set_fetching()
        threading.Thread(target=self._t_pub, daemon=True).start()
        threading.Thread(target=self._t_ping, daemon=True).start()

    def _safe(self, fn):
        if self._closing:
            return
        try:
            self.root.after(0, fn)
        except tk.TclError:
            pass

    def _t_pub(self):
        try:
            info = self.service.lookup("")
        except Exception as exc:
            logger.exception("公网 IP 检测异常")
            info = ip_core.IPInfo(query="当前公网 IP", error="检测异常：%s" % exc)
        self._safe(lambda: self._apply_pub(info))

    def _t_ping(self):
        try:
            ms = ip_core.ping_ms(self.ping_host)
        except Exception:
            logger.exception("Ping 检测异常")
            ms = None
        self._safe(lambda: self._apply_ping(ms))

    # ---------- IPv6 独立探测（带指数退避） ----------
    V6_BASE_INTERVAL = 60.0
    V6_MAX_INTERVAL = 600.0

    def _v6_interval(self) -> float:
        if self._v6_failures <= 0:
            return self.V6_BASE_INTERVAL
        return min(self.V6_BASE_INTERVAL * (2 ** self._v6_failures), self.V6_MAX_INTERVAL)

    def _start_v6_probe(self, force: bool = False) -> None:
        if self._closing or self._v6_busy:
            return
        if not force and time.time() < self._next_v6_at:
            return
        self._v6_busy = True
        threading.Thread(target=self._t_v6, daemon=True).start()

    def _t_v6(self):
        try:
            v6 = ip_core.get_public_ipv6()
        except Exception:
            logger.exception("IPv6 检测异常")
            v6 = None
        self._safe(lambda: self._apply_v6(v6))

    def _set_fetching(self):
        self.header.set_status(AMBER, "检测中")
        self.pub_var.set("检测中…")
        self.pub_lbl._base_fg = SUB
        self.pub_lbl.config(fg=SUB)
        self.pub_meta.config(text="")
        self.net_lbl.config(text="正在检测网络状况…", fg=SUB)
        self._blink_on = True
        self._blink()

    def _blink(self):
        if self._closing or not self._busy:
            return
        self.header.set_dot(AMBER if self._blink_on else AMBER_DIM)
        self._blink_on = not self._blink_on
        try:
            self.root.after(450, self._blink)
        except tk.TclError:
            pass

    def _apply_pub(self, info):
        if self._closing:
            return
        try:
            self.latest_info = info
            if info and info.ip and not info.error:
                self.pub_var.set(info.ip)
                self.pub_lbl._base_fg = TEXT
                self.pub_lbl.config(fg=TEXT)
                details = [item for item in (info.location, info.network, info.timezone) if item]
                if info.risk_labels:
                    details.append("标记：" + "、".join(info.risk_labels))
                if info.source:
                    details.append("源：" + info.source)
                self.pub_meta.config(text=" · ".join(details) or "归属地信息不可用", fg=SUB)
                self.api_ms = info.latency_ms
                self._record_history(info.ip)
                self.pub_ok = True
            else:
                self.pub_var.set("获取失败")
                self.pub_lbl._base_fg = RED
                self.pub_lbl.config(fg=RED)
                self.pub_meta.config(
                    text=(info.error if info and info.error else "网络不可用或检测接口超时"), fg=SUB)
                self.api_ms = None
                self.pub_ok = False
            self._fit_pub()
            self._update_net()
        except Exception:
            # 界面更新失败不能吞掉 _done()，否则 _pending 永不归零、自动刷新永久卡死
            logger.exception("应用公网 IP 结果失败")
        finally:
            self._done()

    def _apply_v6(self, v6):
        if self._closing:
            return
        try:
            if v6:
                self.latest_v6 = v6
                self._v6_failures = 0
                self.v6_var.set(v6)
                self.v6_lbl._base_fg = TEXT
                self.v6_lbl.config(fg=TEXT)
            else:
                self.latest_v6 = ""
                self._v6_failures = min(self._v6_failures + 1, 6)
                self.v6_var.set("未检测到 IPv6（当前网络可能不支持）")
                self.v6_lbl._base_fg = SUB
                self.v6_lbl.config(fg=SUB)
            self._fit_v6()
        except Exception:
            logger.exception("应用 IPv6 结果失败")
        finally:
            self._v6_busy = False
            self._next_v6_at = time.time() + self._v6_interval()

    def _apply_ping(self, ms):
        if self._closing:
            return
        try:
            self.ping_v = ms
            self._update_net()
        except Exception:
            logger.exception("应用 Ping 结果失败")
        finally:
            self._done()

    def _update_net(self):
        state = ("公网正常" if self.pub_ok else
                 "公网不可达" if self.pub_ok is False else "检测中")
        parts = [state,
                 "Ping：%s ms" % self._format_ms(self.ping_v) if self.ping_v is not None else "Ping：超时"]
        if self.api_ms is not None:
            parts.append("接口响应 %d ms" % self.api_ms)
        fg = TEXT if self.pub_ok else (RED if self.pub_ok is False else SUB)
        self.net_lbl.config(text="　｜　".join(parts), fg=fg)

    def _done(self):
        self._pending = max(self._pending - 1, 0)
        if self._pending > 0:
            return
        self._busy = False
        self.header.set_status(GREEN if self.pub_ok else RED,
                               "在线" if self.pub_ok else "离线")
        self._next_at = time.time() + self.interval
        self._update_footer()

    def _record_history(self, ip):
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        self.last_pub_time = now
        if self.last_pub_ip is None:
            if not any(e.get("type") == "first" for e in self.history):
                self._add_hist({"t": now, "type": "first", "ip": ip})
        elif ip != self.last_pub_ip:
            self._add_hist({"t": now, "type": "change",
                            "ip": "%s → %s" % (self.last_pub_ip, ip)})
            self.flash("⚠ 公网 IP 已变化：%s" % ip, warn=True)
            if winsound:
                try:
                    winsound.MessageBeep()
                except Exception:  # noqa: BLE001, S110
                    pass
        self.last_pub_ip = ip

    def _add_hist(self, entry):
        self.history.insert(0, entry)
        del self.history[100:]
        save_history(self.history)

    # ---------- 定时 / 状态栏 ----------
    BUSY_WATCHDOG = 90.0

    def _tick(self):
        if self._closing:
            return
        try:
            # 看门狗：任何异常路径导致 _busy 卡住时强制复位，避免自动刷新永久停摆
            if self._busy and time.time() - self._busy_since > self.BUSY_WATCHDOG:
                logger.warning("检测状态超时未完成，强制复位（pending=%s）", self._pending)
                self._pending = 0
                self._busy = False
                self._next_at = time.time() + self.interval
            self._start_v6_probe()
            if self._paused:
                self.foot.config(text="自动刷新已暂停", fg=SUB)
            elif self._busy:
                self.foot.config(text="正在检测网络…", fg=SUB)
            else:
                rem = max(int(self._next_at - time.time()), 0) if self._next_at else self.interval
                if rem <= 0:
                    self.refresh()
                else:
                    self._update_footer(rem)
        finally:
            try:
                self.root.after(1000, self._tick)
            except tk.TclError:
                pass

    def _update_footer(self, rem=None):
        if time.time() < self._flash_until:
            self.foot.config(text=self._flash_msg,
                             fg=AMBER if self._flash_warn else GREEN)
            return
        last = "上次检测 %s" % self.last_pub_time if self.last_pub_time else "等待首次检测"
        if rem is None:
            rem = self.interval if not self._next_at else max(int(self._next_at - time.time()), 0)
        self.foot.config(text="自动刷新 · 下次 %ds　｜　%s" % (rem, last), fg=SUB)

    def flash(self, msg, warn=False):
        self._flash_msg = msg
        self._flash_warn = warn
        self._flash_until = time.time() + 1.6
        self._update_footer()

    # ---------- 功能按钮 ----------
    def _save_config(self):
        self.config = ip_storage.AppConfig(
            interval=self.interval, topmost=self.topmost, ping_host=self.ping_host,
            auto_refresh=not self._paused,
        )
        try:
            ip_storage.save_config(CONFIG_FILE, self.config)
        except Exception as exc:  # noqa: BLE001
            self.flash("配置保存失败：%s" % exc, warn=True)

    def toggle_pause(self):
        self._paused = not self._paused
        self.btn_pause.config(text="继续" if self._paused else "暂停")
        if not self._paused and not self._busy:
            self._next_at = time.time() + self.interval
        self._save_config()
        self._update_footer(self.interval)

    def cycle_interval(self):
        i = (REFRESH_CHOICES.index(self.interval) + 1) % len(REFRESH_CHOICES)
        self.interval = REFRESH_CHOICES[i]
        self.btn_iv.config(text="间隔 %ds" % self.interval)
        if not self._paused and not self._busy:
            self._next_at = time.time() + self.interval
        self._save_config()
        self._update_footer(self.interval)

    def toggle_top(self):
        self.topmost = not self.topmost
        self.root.attributes("-topmost", self.topmost)
        self.btn_top.config(text="置顶 开" if self.topmost else "置顶 关")
        self._save_config()

    def set_ping_host(self):
        value = simpledialog.askstring("Ping 目标", "请输入 IP 或域名：", initialvalue=self.ping_host,
                                       parent=self.root)
        if value is None:
            return
        try:
            self.ping_host = ip_core.normalize_target(value)
        except ValueError as exc:
            messagebox.showerror("无法设置", str(exc), parent=self.root)
            return
        self._save_config()
        self.flash("✓ Ping 目标已设置为 %s" % self.ping_host)
        if not self._busy:
            self.refresh()

    def export_current(self):
        if not self.latest_info or not self.latest_info.ip:
            messagebox.showwarning("暂无可导出结果", "请先完成一次公网 IP 检测。", parent=self.root)
            return
        path = filedialog.asksaveasfilename(
            parent=self.root, title="导出检测结果", defaultextension=".json",
            initialfile="ip_report_%s.json" % time.strftime("%Y%m%d_%H%M%S"),
            filetypes=[("JSON 文件", "*.json"), ("CSV 文件", "*.csv"), ("所有文件", "*.*")],
        )
        if not path:
            return
        report = {
            "app": "IP 检测 Pro", "version": APP_VERSION,
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "public_ip": self.latest_info.to_dict(),
            "public_ipv6": self.latest_v6,
            "lan_ip": self.lan_var.get(),
            "interfaces": ip_core.get_local_interfaces(),
            "network_status": self.net_lbl.cget("text"),
        }
        try:
            if Path(path).suffix.lower() == ".csv":
                ip_storage.export_csv(path, [self.latest_info])
            else:
                ip_storage.export_json(path, report)
            self.flash("✓ 已导出：%s" % os.path.basename(path))
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("导出失败", str(exc), parent=self.root)

    def show_intel(self):
        if self._intel_window is not None and self._intel_window.win.winfo_exists():
            self._intel_window.win.lift()
            return
        self._intel_window = IntelWindow(self.root, self)

    def show_diagnostics(self):
        if self._diag_window is not None and self._diag_window.win.winfo_exists():
            self._diag_window.win.lift()
            return
        self._diag_window = DiagnosticsWindow(self.root, self)

    # ---------- 复制 ----------
    def copy_text(self, text):
        if not text:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.flash("✓ 已复制到剪贴板")

    def copy_all(self):
        lines = ["公网 IPv4：%s" % self.pub_var.get()]
        if self.pub_meta.cget("text"):
            lines.append("　　详情：%s" % self.pub_meta.cget("text"))
        lines += [
            "公网 IPv6：%s" % self.v6_var.get(),
            "局域网 IP：%s" % self.lan_var.get(),
            "全部网卡：%s" % (self.all_text or "—"),
            "网络状况：%s" % self.net_lbl.cget("text"),
            "时间：%s" % time.strftime("%Y-%m-%d %H:%M:%S"),
        ]
        self.copy_text("\n".join(lines))

    # ---------- 历史记录窗口 ----------
    def show_history(self):
        win = tk.Toplevel(self.root, bg=BG)
        win.title("公网 IP 变化历史")
        win.resizable(False, False)
        win.transient(self.root)
        enable_dark_titlebar(win)
        head = tk.Frame(win, bg=BG)
        head.pack(fill="x", padx=self.S(14), pady=(self.S(12), self.S(8)))
        tk.Label(head, text="公网 IP 变化历史", font=self.F_H2, bg=BG, fg=TEXT).pack(side="left")
        txt = tk.Text(win, bg=CARD, fg=TEXT, font=("Consolas", 10), relief="flat",
                      padx=self.S(12), pady=self.S(10), width=54, height=15,
                      wrap="word", insertwidth=0, highlightthickness=1,
                      highlightbackground=LINE, selectbackground=CARD_HI)
        txt.pack(fill="both", expand=True, padx=self.S(14))

        def refresh_txt():
            txt.config(state="normal")
            txt.delete("1.0", "end")
            if not self.history:
                txt.insert("end", "暂无记录\n检测到公网 IP 变化时会自动记录在这里（最多 100 条）。")
            for e in self.history:
                mark = "●" if e.get("type") == "first" else "→"
                txt.insert("end", "%s %s   %s\n" % (mark, e.get("t", ""), e.get("ip", "")))
            txt.config(state="disabled")

        def clear_all():
            self.history.clear()
            save_history(self.history)
            refresh_txt()

        bar = tk.Frame(win, bg=BG)
        bar.pack(fill="x", padx=self.S(14), pady=self.S(12))
        self._btn(bar, "清空记录", clear_all).pack(side="left")
        self._btn(bar, "关闭", win.destroy).pack(side="left", padx=(self.S(8), 0))
        refresh_txt()
        try:
            win.grab_set()
        except tk.TclError:
            logger.debug("历史窗口 grab_set 失败，改为非模态", exc_info=True)

    def on_close(self):
        self._closing = True
        self._save_config()
        self.root.destroy()


class IntelWindow:
    """批量 IP / 域名情报查询窗口。"""

    def __init__(self, master, app):
        self.master = master
        self.app = app
        self.win = tk.Toplevel(master, bg=BG)
        self.win.title("批量 IP 情报")
        self.win.transient(master)
        self.win.geometry("960x560")
        self.win.minsize(760, 420)
        self.win.protocol("WM_DELETE_WINDOW", self._close)
        enable_dark_titlebar(self.win)
        self.results = []
        self._row_map = {}
        self._querying = False
        self._build_ui()
        self._configure_style()

    def _configure_style(self):
        style = ttk.Style(self.win)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Dark.Treeview", background=CARD, foreground=TEXT, fieldbackground=CARD,
                        rowheight=28, borderwidth=0)
        style.map("Dark.Treeview", background=[("selected", CARD_HI)], foreground=[("selected", TEXT)])
        style.configure("Dark.Treeview.Heading", background=CARD_HI, foreground=TEXT, borderwidth=0)
        style.configure("Dark.Vertical.TScrollbar", background=CARD_HI, troughcolor=BG,
                        arrowcolor=TEXT, bordercolor=BG)

    def _build_ui(self):
        S = self.app.S
        wrap = tk.Frame(self.win, bg=BG)
        wrap.pack(fill="both", expand=True, padx=S(16), pady=S(14))
        tk.Label(wrap, text="批量 IP 情报", font=self.app.F_H2, bg=BG, fg=TEXT).pack(anchor="w")
        tk.Label(wrap, text="每行一个，或用空格 / 逗号分隔；支持 IPv4、IPv6、域名，最多 100 个。",
                 font=self.app.F_SMALL, bg=BG, fg=SUB).pack(anchor="w", pady=(S(4), S(8)))
        self.input_text = tk.Text(wrap, height=6, bg=CARD, fg=TEXT, font=("Consolas", 10),
                                  insertbackground=TEXT, selectbackground=CARD_HI, relief="flat",
                                  padx=S(10), pady=S(8), highlightthickness=1, highlightbackground=LINE)
        self.input_text.pack(fill="x")
        self.input_text.insert("1.0", "8.8.8.8\n1.1.1.1\n2606:4700:4700::1111")
        bar = tk.Frame(wrap, bg=BG)
        bar.pack(fill="x", pady=(S(10), S(8)))
        self.query_btn = self.app._btn(bar, "开始查询", self.start_query, primary=True)
        self.query_btn.pack(side="left")
        self.app._btn(bar, "清空", self.clear).pack(side="left", padx=(S(8), 0))
        self.app._btn(bar, "导出 JSON", lambda: self.export("json")).pack(side="left", padx=(S(8), 0))
        self.app._btn(bar, "导出 CSV", lambda: self.export("csv")).pack(side="left", padx=(S(8), 0))
        self.app._btn(bar, "复制选中", self.copy_selected).pack(side="left", padx=(S(8), 0))
        self.app._btn(bar, "关闭", self._close).pack(side="right")

        columns = ("target", "ip", "location", "network", "risk", "source", "ms")
        headings = ("查询目标", "IP 地址", "归属地", "ASN / 运营商", "风险标记", "数据源", "耗时")
        self.tree = ttk.Treeview(wrap, columns=columns, show="headings", style="Dark.Treeview")
        for name, heading, width in zip(columns, headings, (150, 170, 220, 250, 130, 110, 70), strict=True):
            self.tree.heading(name, text=heading)
            self.tree.column(name, width=width, anchor="w", stretch=(name == "location"))
        scroll = ttk.Scrollbar(wrap, orient="vertical", command=self.tree.yview, style="Dark.Vertical.TScrollbar")
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.status = tk.Label(wrap, text="就绪", font=self.app.F_STAT, bg=BG, fg=SUB, anchor="w")
        self.status.pack(fill="x", pady=(S(8), 0))

    def start_query(self):
        if self._querying:
            return
        targets, errors = ip_core.parse_targets(self.input_text.get("1.0", "end"))
        if not targets:
            messagebox.showwarning("没有有效目标", "\n".join(errors) or "请输入至少一个 IP 或域名。",
                                   parent=self.win)
            return
        self._querying = True
        self.query_btn.config(state="disabled")
        self.status.config(text="正在查询 %d 个目标…" % len(targets), fg=SUB)
        threading.Thread(target=self._query_worker, args=(targets, errors), daemon=True).start()

    def _query_worker(self, targets, errors):
        total = len(targets)

        def progress(done, _total):
            try:
                self.win.after(0, lambda: self._update_progress(done, total))
            except tk.TclError:
                pass

        try:
            infos = self.app.service.lookup_many(targets, progress=progress)
        except Exception as exc:
            logger.exception("批量查询异常")
            infos = [ip_core.IPInfo(query=target, error="批量查询异常：%s" % exc) for target in targets]
        try:
            self.win.after(0, lambda: self._apply_results(infos, errors))
        except tk.TclError:
            pass

    def _update_progress(self, done, total):
        if not self.win.winfo_exists():
            return
        percent = int(done * 100 / total) if total else 100
        self.status.config(text="正在查询… %d / %d（%d%%）" % (done, total, percent), fg=SUB)

    def _apply_results(self, infos, errors):
        if not self.win.winfo_exists():
            return
        self.results = infos
        self.tree.delete(*self.tree.get_children())
        self._row_map.clear()
        for info in infos:
            values = (info.query, info.ip or "—", info.location or info.error or "—",
                      info.network or "—", "、".join(info.risk_labels) or "—",
                      info.source or "—", info.latency_ms if info.latency_ms is not None else "—")
            row = self.tree.insert("", "end", values=values)
            self._row_map[row] = info
        self._querying = False
        self.query_btn.config(state="normal")
        ok = sum(1 for info in infos if info.ip and not info.error)
        self.status.config(text="完成：%d 成功 / %d 失败%s" % (
            ok, len(infos) - ok, ("；" + "；".join(errors)) if errors else ""), fg=TEXT)

    def clear(self):
        self.input_text.delete("1.0", "end")
        self.tree.delete(*self.tree.get_children())
        self.results.clear()
        self._row_map.clear()
        self.status.config(text="已清空", fg=SUB)

    def export(self, kind):
        if not self.results:
            messagebox.showwarning("暂无可导出结果", "请先执行一次查询。", parent=self.win)
            return
        extension = "json" if kind == "json" else "csv"
        path = filedialog.asksaveasfilename(
            parent=self.win, title="导出 IP 情报", defaultextension="." + extension,
            initialfile="ip_intel_%s.%s" % (time.strftime("%Y%m%d_%H%M%S"), extension),
            filetypes=[("%s 文件" % extension.upper(), "*." + extension)],
        )
        if not path:
            return
        try:
            if kind == "json":
                ip_storage.export_json(path, [info.to_dict() for info in self.results])
            else:
                ip_storage.export_csv(path, self.results)
            self.status.config(text="已导出：%s" % os.path.basename(path), fg=GREEN)
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("导出失败", str(exc), parent=self.win)

    def copy_selected(self):
        selection = self.tree.selection()
        if not selection:
            messagebox.showinfo("复制结果", "请先在表格中选中一行。", parent=self.win)
            return
        info = self._row_map.get(selection[0])
        if info:
            self.app.copy_text(ip_storage.format_info(info))

    def _close(self):
        self.app._intel_window = None
        self.win.destroy()


class DiagnosticsWindow:
    """网络质量与本机网卡诊断窗口。"""

    def __init__(self, master, app):
        self.master = master
        self.app = app
        self.win = tk.Toplevel(master, bg=BG)
        self.win.title("网络诊断")
        self.win.transient(master)
        self.win.geometry("820x560")
        self.win.minsize(640, 420)
        self.win.protocol("WM_DELETE_WINDOW", self._close)
        enable_dark_titlebar(self.win)
        self._running = False
        self._build_ui()
        self.refresh()

    def _build_ui(self):
        S = self.app.S
        wrap = tk.Frame(self.win, bg=BG)
        wrap.pack(fill="both", expand=True, padx=S(16), pady=S(14))
        head = tk.Frame(wrap, bg=BG)
        head.pack(fill="x")
        tk.Label(head, text="网络诊断", font=self.app.F_H2, bg=BG, fg=TEXT).pack(side="left")
        tk.Label(head, text="目标：%s" % self.app.ping_host, font=self.app.F_SMALL,
                 bg=BG, fg=SUB).pack(side="left", padx=(S(12), 0))
        self.app._btn(head, "重新检测", self.refresh, primary=True).pack(side="right")
        self.text = tk.Text(wrap, bg=CARD, fg=TEXT, font=("Consolas", 10), relief="flat",
                            padx=S(12), pady=S(10), wrap="word", insertwidth=0,
                            highlightthickness=1, highlightbackground=LINE,
                            selectbackground=CARD_HI)
        self.text.pack(fill="both", expand=True, pady=(S(10), 0))
        self.text.insert("end", "正在检测，请稍候…")
        self.text.config(state="disabled")
        bar = tk.Frame(wrap, bg=BG)
        bar.pack(fill="x", pady=(S(10), 0))
        self.app._btn(bar, "复制结果", self.copy_result).pack(side="left")
        self.app._btn(bar, "关闭", self._close).pack(side="right")
        self.result_text = ""

    def refresh(self):
        if self._running:
            return
        self._running = True
        self.text.config(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("end", "正在检测，请稍候…")
        self.text.config(state="disabled")
        threading.Thread(target=self._worker, daemon=True).start()

    def _worker(self):
        host = self.app.ping_host
        try:
            result = _diagnostics_report(host)
        except Exception as exc:
            logger.exception("网络诊断异常")
            message = str(exc)
            try:
                self.win.after(0, lambda: self._apply_error(message))
            except tk.TclError:
                pass
            return
        try:
            self.win.after(0, lambda: self._apply(result))
        except tk.TclError:
            pass

    def _apply_error(self, message):
        if not self.win.winfo_exists():
            return
        self._running = False
        self.result_text = "诊断失败：%s" % message
        self.text.config(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("end", self.result_text)
        self.text.config(state="disabled")

    @staticmethod
    def _fmt_ms(value) -> str:
        return "—" if value is None else ("%g" % value)

    def _apply(self, result):
        if not self.win.winfo_exists():
            return
        self._running = False
        ping = result["ping"]
        dns = result["dns"]
        http = result["http"]
        lines = [
            "== Ping 质量 ==",
            "目标：%s" % ping["host"],
            "发送 / 接收：%d / %d" % (ping["sent"], ping["received"]),
            "丢包率：%s%%" % ping["loss_percent"],
            "最小 / 平均 / 最大：%s / %s / %s ms" % (
                self._fmt_ms(ping["min_ms"]), self._fmt_ms(ping["avg_ms"]), self._fmt_ms(ping["max_ms"])),
            "抖动：%s ms" % self._fmt_ms(ping["jitter_ms"]),
            "逐次结果：%s" % ", ".join("超时" if value is None else "%g ms" % value
                                       for value in ping["samples"]),
            "",
            "== DNS ==",
            "状态：%s" % ("正常" if dns["ok"] else "失败"),
            "耗时：%d ms" % dns["latency_ms"],
            "解析地址：%s" % (", ".join(dns["addresses"]) or "—"),
            "",
            "== HTTPS ==",
            "状态：%s" % ("正常" if http["ok"] else "失败"),
            "耗时：%d ms" % http["latency_ms"],
            "地址：%s" % http["url"],
            "",
            "== 本机网卡 ==",
        ]
        for interface in result["interfaces"]:
            state = "启用" if interface.get("is_up") else "停用"
            addresses = ", ".join("%s %s" % (item["family"], item["address"])
                                  for item in interface.get("addresses", [])) or "无地址"
            lines.append("%s（%s）：%s" % (interface.get("name") or "网卡", state, addresses))
        if dns["error"]:
            lines.append("DNS 错误：%s" % dns["error"])
        if http["error"]:
            lines.append("HTTPS 错误：%s" % http["error"])
        self.result_text = "\n".join(lines)
        self.text.config(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("end", self.result_text)
        self.text.config(state="disabled")

    def copy_result(self):
        if self.result_text:
            self.app.copy_text(self.result_text)
        else:
            messagebox.showinfo("复制结果", "诊断尚未完成。", parent=self.win)

    def _close(self):
        self.app._diag_window = None
        self.win.destroy()


def build_arg_parser():
    parser = argparse.ArgumentParser(description="IP 检测 Pro：实时 IP、批量情报与网络诊断")
    parser.add_argument("--version", action="version", version="IP 检测 Pro v%s" % APP_VERSION)
    parser.add_argument("--self", dest="self_info", action="store_true", help="检测当前公网 IP")
    parser.add_argument("--lookup", action="append", default=[], metavar="TARGETS",
                        help="查询一个或多个 IP / 域名，可重复传入")
    parser.add_argument("--diagnostics", action="store_true", help="执行网络诊断")
    parser.add_argument("--host", default=ip_core.DEFAULT_PING_HOST, help="诊断目标 IP 或域名")
    parser.add_argument("--no-online", action="store_true", help="禁用在线数据源，仅使用本地 GeoIP")
    parser.add_argument("--https-only", action="store_true",
                        help="只使用 HTTPS 数据源，不请求明文 HTTP 的 ip-api.com（会缺少风险标记）")
    parser.add_argument("--workers", type=int, default=4, metavar="N",
                        help="批量查询并发数，1-8，默认 4")
    parser.add_argument("--json", action="store_true", help="以 JSON 输出")
    parser.add_argument("--export-json", metavar="PATH", help="将查询结果导出为 JSON")
    parser.add_argument("--export-csv", metavar="PATH", help="将查询结果导出为 CSV")
    parser.add_argument("--verbose", action="store_true", help="在标准错误输出调试日志")
    return parser


def _diagnostics_ok(diagnostics: dict) -> bool:
    """诊断是否整体可用：Ping 有回包、DNS 能解析、HTTPS 能连通。"""
    ping = diagnostics.get("ping") or {}
    dns = diagnostics.get("dns") or {}
    http = diagnostics.get("http") or {}
    return bool(ping.get("received")) and bool(dns.get("ok")) and bool(http.get("ok"))


def _diagnostics_report(host: str) -> dict:
    return {
        "ping": ip_core.ping_stats(host, count=4),
        "dns": ip_core.measure_dns(host),
        "http": ip_core.measure_http(),
        "interfaces": ip_core.get_local_interfaces(),
    }


def _print_json(payload: dict) -> None:
    """把 JSON 以固定 UTF-8 写到标准输出。

    Windows 控制台默认代码页是 GBK，直接 print 会让 `--json` 输出变成 GBK 字节，
    下游脚本按 UTF-8 解析必然失败。人类可读文本仍走控制台默认编码以保证中文正常显示。
    """
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure is not None:
        try:
            reconfigure(encoding="utf-8")
        except (ValueError, OSError):
            logger.debug("无法将标准输出重设为 UTF-8", exc_info=True)
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def run_cli(args) -> int:
    """执行命令行流程。

    退出码：0 = 至少一项查询或诊断成功；1 = 全部失败；2 = 参数组合无效。
    """
    if not (args.self_info or args.lookup or args.diagnostics):
        print("未指定任何查询操作（--self / --lookup / --diagnostics），没有可执行或可导出的内容。",
              file=sys.stderr)
        return 2
    if args.export_csv and not (args.self_info or args.lookup):
        print("--export-csv 需要配合 --self 或 --lookup 使用。", file=sys.stderr)
        return 2

    service = ip_core.IPLookupService(allow_http=not args.https_only)
    infos = []
    diagnostics = None
    if args.self_info:
        infos.append(service.lookup("", allow_online=not args.no_online))
    if args.lookup:
        targets, errors = ip_core.parse_targets("\n".join(args.lookup))
        infos.extend(service.lookup_many(targets, allow_online=not args.no_online,
                                         max_workers=max(1, min(args.workers, 8))))
        for error in errors:
            print("输入警告：%s" % error, file=sys.stderr)
    if args.diagnostics:
        diagnostics = _diagnostics_report(args.host)

    payload = {"version": APP_VERSION, "generated_at": time.strftime("%Y-%m-%d %H:%M:%S")}
    if infos:
        payload["results"] = [info.to_dict() for info in infos]
    if diagnostics is not None:
        payload["diagnostics"] = diagnostics

    if args.json:
        _print_json(payload)
    else:
        for info in infos:
            print(ip_storage.format_info(info))
            print("-" * 60)
        if diagnostics is not None:
            print(json.dumps(diagnostics, ensure_ascii=False, indent=2))

    if args.export_json:
        # 导出结构与 --json 输出保持一致，避免 diagnostics 混进 results 数组
        ip_storage.export_json(args.export_json, payload)
    if args.export_csv:
        ip_storage.export_csv(args.export_csv, infos)

    ok_query = any(info.ip and not info.error for info in infos)
    ok_diag = diagnostics is not None and _diagnostics_ok(diagnostics)
    return 0 if (ok_query or ok_diag) else 1


def main(argv=None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.verbose:
        logging.basicConfig(level=logging.DEBUG, stream=sys.stderr,
                            format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if not (args.self_info or args.lookup or args.diagnostics or args.export_json or args.export_csv):
        root = tk.Tk()
        App(root)
        root.mainloop()
        return 0
    return run_cli(args)


if __name__ == "__main__":
    raise SystemExit(main())
