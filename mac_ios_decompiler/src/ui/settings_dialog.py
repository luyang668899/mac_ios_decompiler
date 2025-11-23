#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""设置对话框组件"""

from PyQt5.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QGroupBox, 
    QLabel, QComboBox, QSpinBox, QCheckBox, 
    QPushButton, QFileDialog, QTabWidget, QWidget
)
from PyQt5.QtCore import Qt
from PyQt5.QtGui import QFont
import os


class SettingsDialog(QDialog):
    """设置对话框类"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("设置")
        self.setModal(True)
        self.resize(500, 400)
        
        # 设置默认配置
        self.settings = {
            "interface": {
                "font_size": 10,
                "theme": "light"
            },
            "decompilation": {
                "max_disasm_lines": 10000,
                "show_addresses": True,
                "show_bytes": False
            },
            "output": {
                "output_directory": os.path.expanduser("~"),
                "auto_save": False
            }
        }
        
        # 初始化UI
        self.init_ui()
        # 加载当前设置
        self.load_settings()
    
    def init_ui(self):
        """初始化UI组件"""
        # 创建主布局
        main_layout = QVBoxLayout()
        
        # 创建标签页
        self.tab_widget = QTabWidget()
        
        # 创建各个标签页内容
        self.interface_tab = self.create_interface_tab()
        self.decompilation_tab = self.create_decompilation_tab()
        self.output_tab = self.create_output_tab()
        
        # 添加标签页到标签控件
        self.tab_widget.addTab(self.interface_tab, "界面")
        self.tab_widget.addTab(self.decompilation_tab, "反编译")
        self.tab_widget.addTab(self.output_tab, "输出")
        
        # 创建按钮布局
        button_layout = QHBoxLayout()
        button_layout.addStretch()
        
        # 确定按钮
        self.ok_button = QPushButton("确定")
        self.ok_button.clicked.connect(self.accept)
        button_layout.addWidget(self.ok_button)
        
        # 取消按钮
        self.cancel_button = QPushButton("取消")
        self.cancel_button.clicked.connect(self.reject)
        button_layout.addWidget(self.cancel_button)
        
        # 添加标签页和按钮到主布局
        main_layout.addWidget(self.tab_widget)
        main_layout.addLayout(button_layout)
        
        # 设置布局
        self.setLayout(main_layout)
    
    def create_interface_tab(self):
        """创建界面设置标签页"""
        tab = QWidget()
        layout = QVBoxLayout()
        
        # 字体设置组
        font_group = QGroupBox("字体设置")
        font_layout = QVBoxLayout()
        
        # 字体大小
        size_layout = QHBoxLayout()
        size_label = QLabel("字体大小:")
        self.font_size_spin = QSpinBox()
        self.font_size_spin.setRange(8, 20)
        self.font_size_spin.setSingleStep(1)
        
        size_layout.addWidget(size_label)
        size_layout.addWidget(self.font_size_spin)
        size_layout.addStretch()
        
        font_layout.addLayout(size_layout)
        font_group.setLayout(font_layout)
        
        # 主题设置组
        theme_group = QGroupBox("主题设置")
        theme_layout = QVBoxLayout()
        
        # 主题选择
        theme_select_layout = QHBoxLayout()
        theme_label = QLabel("主题:")
        self.theme_combo = QComboBox()
        self.theme_combo.addItems(["浅色", "深色"])
        
        theme_select_layout.addWidget(theme_label)
        theme_select_layout.addWidget(self.theme_combo)
        theme_select_layout.addStretch()
        
        theme_layout.addLayout(theme_select_layout)
        theme_group.setLayout(theme_layout)
        
        layout.addWidget(font_group)
        layout.addWidget(theme_group)
        layout.addStretch()
        
        tab.setLayout(layout)
        return tab
    
    def create_decompilation_tab(self):
        """创建反编译设置标签页"""
        tab = QWidget()
        layout = QVBoxLayout()
        
        # 反汇编设置组
        disasm_group = QGroupBox("反汇编设置")
        disasm_layout = QVBoxLayout()
        
        # 最大反汇编行数
        max_lines_layout = QHBoxLayout()
        max_lines_label = QLabel("最大反汇编行数:")
        self.max_lines_spin = QSpinBox()
        self.max_lines_spin.setRange(100, 100000)
        self.max_lines_spin.setSingleStep(100)
        self.max_lines_spin.setSuffix(" 行")
        
        max_lines_layout.addWidget(max_lines_label)
        max_lines_layout.addWidget(self.max_lines_spin)
        max_lines_layout.addStretch()
        
        # 显示地址
        self.show_addresses_check = QCheckBox("显示地址")
        self.show_addresses_check.setToolTip("在反汇编结果中显示内存地址")
        
        # 显示原始字节
        self.show_bytes_check = QCheckBox("显示原始字节")
        self.show_bytes_check.setToolTip("在反汇编结果中显示原始机器码字节")
        
        disasm_layout.addLayout(max_lines_layout)
        disasm_layout.addWidget(self.show_addresses_check)
        disasm_layout.addWidget(self.show_bytes_check)
        disasm_group.setLayout(disasm_layout)
        
        layout.addWidget(disasm_group)
        layout.addStretch()
        
        tab.setLayout(layout)
        return tab
    
    def create_output_tab(self):
        """创建输出设置标签页"""
        tab = QWidget()
        layout = QVBoxLayout()
        
        # 输出目录设置组
        output_group = QGroupBox("输出设置")
        output_layout = QVBoxLayout()
        
        # 输出目录
        dir_layout = QHBoxLayout()
        dir_label = QLabel("输出目录:")
        self.dir_label = QLabel()
        self.dir_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.dir_label.setMinimumWidth(200)
        
        browse_button = QPushButton("浏览...")
        browse_button.clicked.connect(self.browse_output_directory)
        
        dir_layout.addWidget(dir_label)
        dir_layout.addWidget(self.dir_label)
        dir_layout.addWidget(browse_button)
        
        # 自动保存
        self.auto_save_check = QCheckBox("自动保存结果")
        self.auto_save_check.setToolTip("自动将反编译结果保存到文件")
        
        output_layout.addLayout(dir_layout)
        output_layout.addWidget(self.auto_save_check)
        output_group.setLayout(output_layout)
        
        layout.addWidget(output_group)
        layout.addStretch()
        
        tab.setLayout(layout)
        return tab
    
    def browse_output_directory(self):
        """浏览输出目录"""
        directory = QFileDialog.getExistingDirectory(
            self, "选择输出目录", 
            self.settings["output"]["output_directory"]
        )
        
        if directory:
            self.dir_label.setText(directory)
            self.settings["output"]["output_directory"] = directory
    
    def load_settings(self):
        """加载设置到UI"""
        # 界面设置
        self.font_size_spin.setValue(self.settings["interface"]["font_size"])
        theme_index = 1 if self.settings["interface"]["theme"] == "dark" else 0
        self.theme_combo.setCurrentIndex(theme_index)
        
        # 反编译设置
        self.max_lines_spin.setValue(self.settings["decompilation"]["max_disasm_lines"])
        self.show_addresses_check.setChecked(self.settings["decompilation"]["show_addresses"])
        self.show_bytes_check.setChecked(self.settings["decompilation"]["show_bytes"])
        
        # 输出设置
        self.dir_label.setText(self.settings["output"]["output_directory"])
        self.auto_save_check.setChecked(self.settings["output"]["auto_save"])
    
    def save_settings(self):
        """保存UI设置"""
        # 界面设置
        self.settings["interface"]["font_size"] = self.font_size_spin.value()
        self.settings["interface"]["theme"] = "dark" if self.theme_combo.currentIndex() == 1 else "light"
        
        # 反编译设置
        self.settings["decompilation"]["max_disasm_lines"] = self.max_lines_spin.value()
        self.settings["decompilation"]["show_addresses"] = self.show_addresses_check.isChecked()
        self.settings["decompilation"]["show_bytes"] = self.show_bytes_check.isChecked()
        
        # 输出设置
        self.settings["output"]["auto_save"] = self.auto_save_check.isChecked()
    
    def accept(self):
        """接受设置"""
        self.save_settings()
        super().accept()
    
    def get_settings(self):
        """获取设置"""
        return self.settings
    
    def set_settings(self, settings):
        """设置配置"""
        self.settings.update(settings)
        self.load_settings()
