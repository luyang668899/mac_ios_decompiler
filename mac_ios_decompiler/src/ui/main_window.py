#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""主窗口组件"""

from PyQt5.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QPushButton, 
    QLabel, QFileDialog, QProgressBar, QTabWidget, QTextEdit, 
    QMessageBox, QGroupBox, QGridLayout, QSplitter, QAction, 
    QMenuBar, QMenu, QToolBar, QStatusBar
)
from PyQt5.QtCore import Qt, QThread, pyqtSignal
from PyQt5.QtGui import QFont, QIcon
import os
import sys

# 添加项目根目录到Python路径
sys.path.append(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from src.core.unpacker import MacAppUnpacker, iOSIpaUnpacker
from src.core.macho_parser import MachOParser
from src.core.disassembler import CapstoneDisassembler
from src.core.objc_extractor import ObjCExtractor
from src.utils.helpers import get_platform_info
from src.ui.result_viewer import ResultViewer
from src.ui.settings_dialog import SettingsDialog


class WorkerThread(QThread):
    """工作线程，用于执行耗时操作"""
    
    # 定义信号
    progress = pyqtSignal(int, str)
    finished = pyqtSignal(dict)
    error = pyqtSignal(str)
    
    def __init__(self, task_type, file_path, parent=None):
        super().__init__(parent)
        self.task_type = task_type
        self.file_path = file_path
        self.worker = None
    
    def run(self):
        """线程运行函数"""
        try:
            if self.task_type == "unpack_mac":
                # 解压macOS应用
                self.worker = MacAppUnpacker(self.file_path)
                self.worker.progress_callback = self.progress_callback
                result = self.worker.unpack()
                self.finished.emit(result)
                
            elif self.task_type == "unpack_ios":
                # 解压iOS应用
                self.worker = iOSIpaUnpacker(self.file_path)
                self.worker.progress_callback = self.progress_callback
                result = self.worker.unpack()
                self.finished.emit(result)
                
            elif self.task_type == "parse_macho":
                # 解析Mach-O文件
                self.worker = MachOParser(self.file_path)
                self.worker.progress_callback = self.progress_callback
                result = self.worker.parse()
                self.finished.emit(result)
                
            elif self.task_type == "disassemble":
                # 反汇编
                self.worker = CapstoneDisassembler(self.file_path)
                self.worker.progress_callback = self.progress_callback
                result = self.worker.disassemble()
                self.finished.emit(result)
                
            elif self.task_type == "extract_objc":
                # 提取Objective-C头文件
                self.worker = ObjCExtractor(self.file_path)
                self.worker.progress_callback = self.progress_callback
                result = self.worker.extract()
                self.finished.emit(result)
                
        except Exception as e:
            self.error.emit(str(e))
    
    def progress_callback(self, percent, message):
        """进度回调函数"""
        self.progress.emit(percent, message)
    
    def stop(self):
        """停止工作线程"""
        if self.worker:
            self.worker.stop()
        self.terminate()


class MainWindow(QMainWindow):
    """主窗口类"""
    
    def __init__(self):
        super().__init__()
        self.setWindowTitle("macOS/iOS 反编译工具")
        self.resize(1000, 700)
        
        # 应用状态
        self.current_file_path = None
        self.current_macho_path = None
        self.current_task = None
        self.worker_thread = None
        
        # 初始化UI
        self.init_ui()
        self.update_status_bar()
    
    def init_ui(self):
        """初始化UI组件"""
        # 创建菜单栏
        self.create_menu_bar()
        
        # 创建状态栏
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        
        # 创建中央窗口部件
        central_widget = QWidget()
        
        # 主布局
        main_layout = QVBoxLayout()
        
        # 文件选择组
        file_group = QGroupBox("文件选择")
        file_layout = QVBoxLayout()
        
        # 平台选择标签页
        self.tab_widget = QTabWidget()
        
        # macOS标签页
        mac_tab = QWidget()
        mac_layout = QVBoxLayout()
        
        self.mac_file_label = QLabel("未选择文件")
        self.mac_file_label.setStyleSheet("color: gray;")
        self.mac_file_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        
        mac_select_btn = QPushButton("选择 .app 文件")
        mac_select_btn.clicked.connect(lambda: self.select_file("mac"))
        
        mac_layout.addWidget(self.mac_file_label)
        mac_layout.addWidget(mac_select_btn)
        mac_tab.setLayout(mac_layout)
        
        # iOS标签页
        ios_tab = QWidget()
        ios_layout = QVBoxLayout()
        
        self.ios_file_label = QLabel("未选择文件")
        self.ios_file_label.setStyleSheet("color: gray;")
        self.ios_file_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        
        ios_select_btn = QPushButton("选择 .ipa 文件")
        ios_select_btn.clicked.connect(lambda: self.select_file("ios"))
        
        ios_layout.addWidget(self.ios_file_label)
        ios_layout.addWidget(ios_select_btn)
        ios_tab.setLayout(ios_layout)
        
        # 添加标签页
        self.tab_widget.addTab(mac_tab, "macOS")
        self.tab_widget.addTab(ios_tab, "iOS")
        
        file_layout.addWidget(self.tab_widget)
        file_group.setLayout(file_layout)
        
        # 操作按钮组
        action_group = QGroupBox("操作")
        action_layout = QGridLayout()
        
        # 拆包按钮
        self.unpack_btn = QPushButton("1. 拆包并提取Mach-O")
        self.unpack_btn.setEnabled(False)
        self.unpack_btn.clicked.connect(self.unpack_file)
        
        # 解析按钮
        self.parse_btn = QPushButton("2. 解析Mach-O文件")
        self.parse_btn.setEnabled(False)
        self.parse_btn.clicked.connect(lambda: self.run_task("parse_macho"))
        
        # 反汇编按钮
        self.disasm_btn = QPushButton("3. 反汇编")
        self.disasm_btn.setEnabled(False)
        self.disasm_btn.clicked.connect(lambda: self.run_task("disassemble"))
        
        # 提取Objective-C头文件按钮
        self.extract_btn = QPushButton("4. 提取Objective-C头文件")
        self.extract_btn.setEnabled(False)
        self.extract_btn.clicked.connect(lambda: self.run_task("extract_objc"))
        
        # 查看结果按钮
        self.view_btn = QPushButton("查看结果")
        self.view_btn.setEnabled(False)
        self.view_btn.clicked.connect(self.view_results)
        
        # 添加按钮到网格布局
        action_layout.addWidget(self.unpack_btn, 0, 0)
        action_layout.addWidget(self.parse_btn, 1, 0)
        action_layout.addWidget(self.disasm_btn, 0, 1)
        action_layout.addWidget(self.extract_btn, 1, 1)
        action_layout.addWidget(self.view_btn, 2, 0, 1, 2)
        
        action_group.setLayout(action_layout)
        
        # 进度条
        self.progress_label = QLabel("准备就绪")
        self.progress_bar = QProgressBar()
        self.progress_bar.setValue(0)
        self.progress_bar.setRange(0, 100)
        
        # 日志区域
        self.log_text = QTextEdit()
        self.log_text.setReadOnly(True)
        self.log_text.setMinimumHeight(150)
        
        # 添加组件到主布局
        main_layout.addWidget(file_group)
        main_layout.addWidget(action_group)
        main_layout.addWidget(self.progress_label)
        main_layout.addWidget(self.progress_bar)
        main_layout.addWidget(self.log_text)
        
        # 最后创建工具栏（确保所有按钮都已初始化）
        self.create_tool_bar()
        
        # 设置中央窗口部件
        central_widget.setLayout(main_layout)
        self.setCentralWidget(central_widget)
        
        # 结果查看器
        self.result_viewer = None
    
    def create_menu_bar(self):
        """创建菜单栏"""
        menu_bar = QMenuBar()
        
        # 文件菜单
        file_menu = menu_bar.addMenu("文件")
        
        # 选择macOS文件
        select_mac_action = QAction("选择macOS文件", self)
        select_mac_action.triggered.connect(lambda: self.select_file("mac"))
        file_menu.addAction(select_mac_action)
        
        # 选择iOS文件
        select_ios_action = QAction("选择iOS文件", self)
        select_ios_action.triggered.connect(lambda: self.select_file("ios"))
        file_menu.addAction(select_ios_action)
        
        file_menu.addSeparator()
        
        # 退出
        exit_action = QAction("退出", self)
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)
        
        # 工具菜单
        tool_menu = menu_bar.addMenu("工具")
        
        # 设置
        settings_action = QAction("设置", self)
        settings_action.triggered.connect(self.show_settings)
        tool_menu.addAction(settings_action)
        
        # 帮助菜单
        help_menu = menu_bar.addMenu("帮助")
        
        # 关于
        about_action = QAction("关于", self)
        about_action.triggered.connect(self.show_about)
        help_menu.addAction(about_action)
        
        self.setMenuBar(menu_bar)
    
    def create_tool_bar(self):
        """创建工具栏"""
        tool_bar = QToolBar("主工具栏")
        self.addToolBar(tool_bar)
        
        # 选择文件按钮
        select_mac_action = QAction("选择macOS文件", self)
        select_mac_action.triggered.connect(lambda: self.select_file("mac"))
        tool_bar.addAction(select_mac_action)
        
        select_ios_action = QAction("选择iOS文件", self)
        select_ios_action.triggered.connect(lambda: self.select_file("ios"))
        tool_bar.addAction(select_ios_action)
        
        tool_bar.addSeparator()
        
        # 操作按钮
        tool_bar.addAction(self.unpack_btn.text(), self.unpack_file)
        tool_bar.addAction(self.parse_btn.text(), lambda: self.run_task("parse_macho"))
        tool_bar.addAction(self.disasm_btn.text(), lambda: self.run_task("disassemble"))
        tool_bar.addAction(self.extract_btn.text(), lambda: self.run_task("extract_objc"))
    
    def select_file(self, platform):
        """选择文件"""
        if platform == "mac":
            # 选择macOS应用
            file_path = QFileDialog.getExistingDirectory(
                self, "选择macOS应用", "/Applications", 
                QFileDialog.ShowDirsOnly
            )
            
            if file_path and file_path.endswith('.app'):
                self.current_file_path = file_path
                self.current_macho_path = None
                self.mac_file_label.setText(file_path)
                self.mac_file_label.setStyleSheet("color: black;")
                self.ios_file_label.setText("未选择文件")
                self.ios_file_label.setStyleSheet("color: gray;")
                self.log(f"已选择macOS应用: {os.path.basename(file_path)}")
                self.update_buttons_state()
                self.tab_widget.setCurrentIndex(0)
                
        else:
            # 选择iOS IPA文件
            file_path, _ = QFileDialog.getOpenFileName(
                self, "选择iOS IPA文件", "~", 
                "IPA文件 (*.ipa);;所有文件 (*)"
            )
            
            if file_path:
                self.current_file_path = file_path
                self.current_macho_path = None
                self.ios_file_label.setText(file_path)
                self.ios_file_label.setStyleSheet("color: black;")
                self.mac_file_label.setText("未选择文件")
                self.mac_file_label.setStyleSheet("color: gray;")
                self.log(f"已选择iOS IPA文件: {os.path.basename(file_path)}")
                self.update_buttons_state()
                self.tab_widget.setCurrentIndex(1)
    
    def unpack_file(self):
        """拆包文件"""
        if not self.current_file_path:
            return
        
        # 确定文件类型
        is_mac = self.current_file_path.endswith('.app')
        
        # 禁用所有按钮
        self.disable_all_buttons()
        
        # 创建并启动工作线程
        self.worker_thread = WorkerThread(
            "unpack_mac" if is_mac else "unpack_ios",
            self.current_file_path
        )
        self.worker_thread.progress.connect(self.update_progress)
        self.worker_thread.finished.connect(self.on_unpack_finished)
        self.worker_thread.error.connect(self.on_task_error)
        self.worker_thread.start()
        
        self.log("开始拆包...")
    
    def run_task(self, task_type):
        """运行任务"""
        if not self.current_macho_path:
            QMessageBox.warning(self, "警告", "请先拆包并提取Mach-O文件")
            return
        
        # 禁用所有按钮
        self.disable_all_buttons()
        
        # 创建并启动工作线程
        self.worker_thread = WorkerThread(task_type, self.current_macho_path)
        self.worker_thread.progress.connect(self.update_progress)
        self.worker_thread.finished.connect(self.on_task_finished)
        self.worker_thread.error.connect(self.on_task_error)
        self.worker_thread.start()
        
        task_names = {
            "parse_macho": "解析Mach-O文件",
            "disassemble": "反汇编",
            "extract_objc": "提取Objective-C头文件"
        }
        
        self.log(f"开始{task_names.get(task_type, task_type)}...")
    
    def on_unpack_finished(self, result):
        """拆包完成回调"""
        self.worker_thread = None
        
        if result.get("success"):
            self.current_macho_path = result.get("macho_path")
            self.log(f"成功提取Mach-O文件: {os.path.basename(self.current_macho_path)}")
            self.log(f"架构信息: {result.get('architectures', '未知')}")
            self.update_buttons_state()
        else:
            self.log(f"拆包失败: {result.get('error', '未知错误')}")
        
        # 重置进度条
        self.reset_progress()
        # 启用按钮
        self.update_buttons_state()
    
    def on_task_finished(self, result):
        """任务完成回调"""
        self.worker_thread = None
        
        # 保存结果到实例变量
        if "disasm_code" in result:
            self.disasm_result = result
            self.log(f"反汇编完成，生成 {len(result['disasm_code'].split('\n'))} 行代码")
        elif "objc_headers" in result:
            self.objc_result = result
            self.log(f"Objective-C头文件提取完成，共{result.get('class_count', 0)}个类")
        elif "segments" in result:
            self.macho_result = result
            self.log(f"Mach-O文件解析完成，识别出{len(result.get('segments', []))}个段")
        
        # 重置进度条
        self.reset_progress()
        # 更新按钮状态
        self.update_buttons_state()
        # 启用查看结果按钮
        self.view_btn.setEnabled(True)
    
    def on_task_error(self, error_message):
        """任务错误回调"""
        self.worker_thread = None
        self.log(f"错误: {error_message}")
        QMessageBox.critical(self, "错误", error_message)
        # 重置进度条
        self.reset_progress()
        # 启用按钮
        self.update_buttons_state()
    
    def update_progress(self, percent, message):
        """更新进度条"""
        self.progress_bar.setValue(percent)
        self.progress_label.setText(message)
        self.log(f"进度: {percent}% - {message}")
    
    def reset_progress(self):
        """重置进度条"""
        self.progress_bar.setValue(0)
        self.progress_label.setText("准备就绪")
    
    def log(self, message):
        """记录日志"""
        self.log_text.append(message)
        self.log_text.verticalScrollBar().setValue(
            self.log_text.verticalScrollBar().maximum()
        )
    
    def update_buttons_state(self):
        """更新按钮状态"""
        # 拆包按钮
        self.unpack_btn.setEnabled(bool(self.current_file_path))
        
        # 其他操作按钮
        has_macho = bool(self.current_macho_path)
        self.parse_btn.setEnabled(has_macho)
        self.disasm_btn.setEnabled(has_macho)
        self.extract_btn.setEnabled(has_macho)
        
        # 查看结果按钮
        self.view_btn.setEnabled(has_macho)
    
    def disable_all_buttons(self):
        """禁用所有按钮"""
        self.unpack_btn.setEnabled(False)
        self.parse_btn.setEnabled(False)
        self.disasm_btn.setEnabled(False)
        self.extract_btn.setEnabled(False)
        self.view_btn.setEnabled(False)
    
    def view_results(self):
        """查看结果"""
        if not self.result_viewer:
            self.result_viewer = ResultViewer(self)
        
        # 更新结果内容
        if hasattr(self, 'disasm_result'):
            self.result_viewer.update_disasm_content(self.disasm_result['disasm_code'])
        
        if hasattr(self, 'objc_result'):
            self.result_viewer.update_objc_headers_content(self.objc_result['objc_headers'])
        
        if hasattr(self, 'macho_result'):
            # 格式化Mach-O信息
            info_text = self.format_macho_info(self.macho_result)
            self.result_viewer.update_macho_info_content(info_text)
        
        # 显示结果窗口
        self.result_viewer.show()
    
    def format_macho_info(self, result):
        """格式化Mach-O信息"""
        info_lines = []
        
        # 基本信息
        info_lines.append("Mach-O 文件信息")
        info_lines.append("=" * 50)
        info_lines.append(f"文件名: {os.path.basename(self.current_macho_path)}")
        info_lines.append(f"架构: {', '.join(result.get('architectures', ['未知']))}")
        info_lines.append(f"入口点: 0x{result.get('entry_point', 0):x}")
        info_lines.append("")
        
        # 段信息
        info_lines.append("段信息")
        info_lines.append("-" * 50)
        for segment in result.get('segments', []):
            info_lines.append(f"段名: {segment['name']}")
            info_lines.append(f"  虚拟地址: 0x{segment['vmaddr']:x}")
            info_lines.append(f"  大小: 0x{segment['vmsize']:x} ({segment['vmsize']} bytes)")
            info_lines.append(f"  文件偏移: 0x{segment['fileoff']:x}")
            info_lines.append(f"  文件大小: 0x{segment['filesize']:x}")
            
            # 节信息
            for section in segment.get('sections', []):
                info_lines.append(f"  节: {section['name']}")
                info_lines.append(f"    虚拟地址: 0x{section['addr']:x}")
                info_lines.append(f"    大小: 0x{section['size']:x}")
                info_lines.append(f"    偏移: 0x{section['offset']:x}")
            
            info_lines.append("")
        
        # 符号信息
        symbol_count = result.get('symbol_count', 0)
        info_lines.append(f"符号表: {symbol_count} 个符号")
        
        return '\n'.join(info_lines)
    
    def show_settings(self):
        """显示设置对话框"""
        dialog = SettingsDialog(self)
        if dialog.exec_():
            # 应用设置
            settings = dialog.get_settings()
            self.log("设置已更新")
    
    def show_about(self):
        """显示关于对话框"""
        about_text = "macOS/iOS 反编译工具 v1.0.0\n\n"
        about_text += "用于学习和研究目的的反编译工具\n"
        about_text += "支持macOS和未加密的iOS应用\n\n"
        about_text += "注意: 仅用于分析自己开发的应用程序"
        
        QMessageBox.about(self, "关于", about_text)
    
    def update_status_bar(self):
        """更新状态栏"""
        platform_info = get_platform_info()
        self.status_bar.showMessage(f"平台: {platform_info}")
    
    def closeEvent(self, event):
        """窗口关闭事件"""
        # 停止工作线程
        if self.worker_thread:
            self.worker_thread.stop()
        
        event.accept()


# 确保导入正确
import sys
