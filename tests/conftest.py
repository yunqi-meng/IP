# -*- coding: utf-8 -*-
"""测试共享夹具。

整个测试会话只创建**一个** Tk 根窗口：多个模块各自创建 session 级 Tk 根时，
第二个 tk.Tk() 会与第一个的初始化/销毁时序竞争，表现为界面测试被随机跳过
（"Tk display is unavailable"）。这里集中定义，所有模块共用。
"""
import tkinter as tk

import pytest


@pytest.fixture(scope="session")
def tk_session_root():
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display is unavailable")
    root.withdraw()
    yield root
    try:
        root.destroy()
    except tk.TclError:
        pass
