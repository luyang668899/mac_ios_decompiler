#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""MacOS/iOS反编译工具主程序"""

import sys
import os
from PyQt5.QtWidgets import QApplication
from PyQt5.QtCore import Qt
from PyQt5.QtGui import QFont

# 添加项目根目录到Python路径
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.ui.main_window import MainWindow
from src.utils.helpers import setup_logger


def check_dependencies():
    """检查依赖是否安装"""
    try:
        import macholib
        import capstone
        from PyQt5 import QtWidgets, QtGui, QtCore
        return True
    except ImportError as e:
        print(f"错误: 缺少必要依赖 - {e}")
        print("请运行: pip install -r requirements.txt")
        return False


def main():
    """应用程序入口函数"""
    # 检查依赖
    if not check_dependencies():
        return 1
    
    # 创建应用程序实例
    app = QApplication(sys.argv)
    app.setApplicationName("MaciOS反编译工具")
    app.setOrganizationName("反编译工具团队")
    app.setApplicationVersion("1.0.0")
    
    # 设置应用程序样式
    app.setStyle("Fusion")
    
    # 设置全局字体
    font = QFont()
    font.setFamily("Monaco" if sys.platform == "darwin" else "Consolas" if sys.platform == "win32" else "DejaVu Sans Mono")
    font.setPointSize(10)
    app.setFont(font)
    
    # 初始化日志系统
    setup_logger()
    
    # 创建并显示主窗口
    main_window = MainWindow()
    main_window.show()
    
    # 启动应用程序事件循环
    return app.exec_()


if __name__ == "__main__":
    sys.exit(main())
