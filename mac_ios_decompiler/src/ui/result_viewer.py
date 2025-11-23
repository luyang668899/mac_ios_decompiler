#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""结果查看器窗口组件"""

from PyQt5.QtWidgets import (
    QMainWindow, QTabWidget, QTextEdit, QSplitter, QTreeWidget, 
    QTreeWidgetItem, QVBoxLayout, QWidget, QMenu, QAction, 
    QInputDialog, QMessageBox, QFileDialog, QLabel
)
from PyQt5.QtCore import Qt, pyqtSignal, QObject, QPoint
from PyQt5.QtGui import QFont, QColor


class ResultViewer(QMainWindow):
    """结果查看器主窗口"""
    
    # 定义信号
    address_selected = pyqtSignal(str)  # 地址选择信号
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("反编译结果查看器")
        self.resize(1000, 700)
        
        # 设置字体
        self.code_font = QFont("Monaco", 10) if sys.platform == "darwin" else QFont("Consolas", 10)
        
        # 初始化UI
        self.init_ui()
    
    def init_ui(self):
        """初始化UI组件"""
        # 创建主分割器
        main_splitter = QSplitter(Qt.Horizontal)
        
        # 左侧：导航面板
        self.nav_widget = QWidget()
        nav_layout = QVBoxLayout()
        
        # 导航标签
        nav_label = QLabel("文件结构")
        nav_label.setStyleSheet("font-weight: bold; padding: 5px")
        nav_layout.addWidget(nav_label)
        
        # 导航树
        self.nav_tree = QTreeWidget()
        self.nav_tree.setHeaderHidden(True)
        self.nav_tree.itemDoubleClicked.connect(self.on_nav_item_double_clicked)
        nav_layout.addWidget(self.nav_tree)
        
        self.nav_widget.setLayout(nav_layout)
        
        # 右侧：标签页显示结果
        self.tab_widget = QTabWidget()
        
        # 创建各个标签页
        self.disasm_text = self.create_code_text_edit()
        self.objc_headers_text = self.create_code_text_edit()
        self.macho_info_text = self.create_code_text_edit()
        
        self.tab_widget.addTab(self.disasm_text, "反汇编代码")
        self.tab_widget.addTab(self.objc_headers_text, "Objective-C头文件")
        self.tab_widget.addTab(self.macho_info_text, "Mach-O信息")
        
        # 添加上下文菜单
        self.setup_context_menus()
        
        # 将组件添加到分割器
        main_splitter.addWidget(self.nav_widget)
        main_splitter.addWidget(self.tab_widget)
        
        # 设置分割器比例
        main_splitter.setSizes([250, 750])
        
        # 设置中央窗口部件
        self.setCentralWidget(main_splitter)
    
    def create_code_text_edit(self):
        """创建代码文本编辑区"""
        text_edit = QTextEdit()
        text_edit.setFont(self.code_font)
        text_edit.setReadOnly(True)
        text_edit.setLineWrapMode(QTextEdit.NoWrap)
        text_edit.setStyleSheet("background-color: #f5f5f5;")
        return text_edit
    
    def setup_context_menus(self):
        """设置上下文菜单"""
        # 为各个文本编辑区设置上下文菜单
        for text_edit in [self.disasm_text, self.objc_headers_text, self.macho_info_text]:
            text_edit.setContextMenuPolicy(Qt.CustomContextMenu)
            text_edit.customContextMenuRequested.connect(self.show_context_menu)
    
    def show_context_menu(self, position):
        """显示上下文菜单"""
        # 获取触发菜单的文本编辑区
        sender = self.sender()
        
        # 创建菜单
        menu = QMenu()
        
        # 添加复制操作
        copy_action = QAction("复制", self)
        copy_action.triggered.connect(sender.copy)
        copy_action.setEnabled(sender.textCursor().hasSelection())
        
        # 添加全选操作
        select_all_action = QAction("全选", self)
        select_all_action.triggered.connect(sender.selectAll)
        
        # 添加查找操作
        find_action = QAction("查找...", self)
        find_action.triggered.connect(lambda: self.find_text(sender))
        
        # 添加保存操作
        save_action = QAction("保存内容...", self)
        save_action.triggered.connect(lambda: self.save_content(sender))
        
        # 添加菜单项
        menu.addAction(copy_action)
        menu.addAction(select_all_action)
        menu.addSeparator()
        menu.addAction(find_action)
        menu.addSeparator()
        menu.addAction(save_action)
        
        # 显示菜单
        menu.exec_(sender.mapToGlobal(position))
    
    def find_text(self, text_edit):
        """查找文本"""
        text, ok = QInputDialog.getText(self, "查找", "输入要查找的文本:")
        if ok and text:
            # 查找文本
            cursor = text_edit.find(text)
            if not cursor.hasSelection():
                QMessageBox.information(self, "查找结果", f"未找到 '{text}'")
    
    def save_content(self, text_edit):
        """保存文本内容到文件"""
        filename, _ = QFileDialog.getSaveFileName(
            self, "保存文件", "", "文本文件 (*.txt);;所有文件 (*)"
        )
        
        if filename:
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    f.write(text_edit.toPlainText())
                QMessageBox.information(self, "保存成功", f"内容已保存到 '{filename}'")
            except Exception as e:
                QMessageBox.critical(self, "保存失败", f"保存文件时出错: {str(e)}")
    
    def on_nav_item_double_clicked(self, item, column):
        """导航树项双击事件处理"""
        # 获取项的数据
        item_type = item.data(0, Qt.UserRole)
        item_data = item.data(0, Qt.UserRole + 1)
        
        if item_type == "address":
            # 选中了一个地址，发送信号
            self.address_selected.emit(item_data)
            # 查找并高亮显示该地址
            if self.disasm_text.find(item_data):
                self.tab_widget.setCurrentWidget(self.disasm_text)
    
    def update_disasm_content(self, content):
        """更新反汇编内容"""
        self.disasm_text.setPlainText(content)
        # 更新导航树
        self.update_navigation_tree(content, "反汇编代码")
    
    def update_objc_headers_content(self, content):
        """更新Objective-C头文件内容"""
        self.objc_headers_text.setPlainText(content)
        # 更新导航树
        self.update_navigation_tree(content, "Objective-C头文件")
    
    def update_macho_info_content(self, content):
        """更新Mach-O信息内容"""
        self.macho_info_text.setPlainText(content)
    
    def update_navigation_tree(self, content, node_type):
        """更新导航树"""
        # 查找根节点
        root = None
        for i in range(self.nav_tree.topLevelItemCount()):
            item = self.nav_tree.topLevelItem(i)
            if item.text(0) == node_type:
                root = item
                break
        
        # 如果不存在，则创建
        if not root:
            root = QTreeWidgetItem([node_type])
            self.nav_tree.addTopLevelItem(root)
        else:
            # 清除现有子项
            root.takeChildren()
        
        # 根据内容类型解析并添加子项
        if node_type == "反汇编代码":
            self._parse_disasm_for_navigation(content, root)
        elif node_type == "Objective-C头文件":
            self._parse_objc_headers_for_navigation(content, root)
        
        # 展开根节点
        root.setExpanded(True)
    
    def _parse_disasm_for_navigation(self, disasm_content, root):
        """解析反汇编内容构建导航项"""
        lines = disasm_content.split('\n')
        
        # 尝试提取函数名和地址
        current_function = None
        function_item = None
        
        for line in lines:
            # 匹配地址行
            if line.strip().startswith('0x'):
                parts = line.strip().split(':', 1)
                if len(parts) >= 1:
                    address = parts[0].strip()
                    
                    # 检查是否包含函数名信息
                    if 'main' in line or '_' in line.split(':')[-1]:
                        # 创建函数项
                        func_name = line.split(':')[-1].strip().split()[0]
                        if func_name.startswith('_'):
                            func_name = func_name[1:]  # 移除下划线前缀
                        
                        current_function = func_name
                        function_item = QTreeWidgetItem([f"{func_name}"])
                        function_item.setData(0, Qt.UserRole, "function")
                        function_item.setData(0, Qt.UserRole + 1, address)
                        root.addChild(function_item)
                    
                    # 添加地址项
                    addr_item = QTreeWidgetItem([address])
                    addr_item.setData(0, Qt.UserRole, "address")
                    addr_item.setData(0, Qt.UserRole + 1, address)
                    
                    # 如果在函数内，添加为函数的子项
                    if function_item:
                        function_item.addChild(addr_item)
                    else:
                        root.addChild(addr_item)
    
    def _parse_objc_headers_for_navigation(self, headers_content, root):
        """解析Objective-C头文件内容构建导航项"""
        lines = headers_content.split('\n')
        
        current_class = None
        class_item = None
        
        for line in lines:
            line = line.strip()
            
            # 匹配类定义
            if line.startswith('@interface'):
                parts = line.split()
                if len(parts) >= 2:
                    class_name = parts[1].split('<')[0].split(':')[0]  # 提取类名
                    current_class = class_name
                    class_item = QTreeWidgetItem([f"{class_name}"])
                    class_item.setData(0, Qt.UserRole, "class")
                    root.addChild(class_item)
            
            # 匹配协议定义
            elif line.startswith('@protocol'):
                parts = line.split()
                if len(parts) >= 2:
                    protocol_name = parts[1]
                    protocol_item = QTreeWidgetItem([f"{protocol_name}"])
                    protocol_item.setData(0, Qt.UserRole, "protocol")
                    root.addChild(protocol_item)
    
    def highlight_text(self, text, color=None):
        """高亮显示指定文本"""
        if not text:
            return
        
        # 获取当前活动的文本编辑区
        current_text = self.tab_widget.currentWidget()
        
        if current_text:
            # 查找所有匹配项
            cursor = current_text.textCursor()
            current_text.moveCursor(cursor.Start)
            
            if color is None:
                color = QColor(255, 255, 0)  # 默认黄色
            
            # 使用黄色高亮所有匹配项
            format_ = current_text.currentCharFormat()
            format_.setBackground(color)
            
            while current_text.find(text):
                cursor = current_text.textCursor()
                cursor.mergeCharFormat(format_)


# 添加必要的导入
import sys
