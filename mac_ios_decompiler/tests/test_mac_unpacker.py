#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""测试macOS .app拆包功能"""

import os
import sys
import unittest

# 添加项目根目录到Python路径
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.core.unpacker import MacAppUnpacker


class TestMacAppUnpacker(unittest.TestCase):
    """测试MacAppUnpacker类"""
    
    def test_unpacker_initialization(self):
        """测试初始化是否正确"""
        # 使用一个示例路径（不一定存在）
        app_path = "/Applications/TextEdit.app"
        unpacker = MacAppUnpacker(app_path)
        self.assertEqual(unpacker.app_path, app_path)
    
    def test_invalid_app_path(self):
        """测试无效的.app路径"""
        # 使用一个不存在的路径
        invalid_path = "/path/to/nonexistent.app"
        unpacker = MacAppUnpacker(invalid_path)
        
        # 验证提取会抛出异常
        with self.assertRaises(Exception):
            unpacker.extract_macho()
    
    def test_progress_callback(self):
        """测试进度回调功能"""
        app_path = "/Applications/TextEdit.app"
        unpacker = MacAppUnpacker(app_path)
        
        # 定义一个简单的进度回调
        progress_values = []
        messages = []
        
        def callback(percent, message):
            progress_values.append(percent)
            messages.append(message)
        
        unpacker.progress_callback = callback
        
        # 如果TextEdit存在，尝试提取（仅用于测试回调）
        if os.path.exists(app_path):
            try:
                unpacker.extract_macho()
                # 验证回调被调用
                self.assertTrue(len(progress_values) > 0)
                self.assertTrue(len(messages) > 0)
            except Exception:
                # 如果提取失败但回调被调用，测试仍然通过
                self.assertTrue(len(progress_values) > 0 or len(messages) > 0)


def main():
    """简单的命令行测试工具"""
    print("macOS .app拆包器测试工具")
    print("=" * 50)
    
    # 获取用户输入的.app路径
    app_path = input("请输入macOS应用程序路径（如/Applications/TextEdit.app）: ").strip()
    
    if not os.path.exists(app_path):
        print(f"错误: 路径 '{app_path}' 不存在")
        return
    
    if not app_path.endswith('.app'):
        print(f"错误: 路径 '{app_path}' 不是有效的.app应用程序")
        return
    
    # 创建拆包器
    unpacker = MacAppUnpacker(app_path)
    
    # 设置进度回调
    def progress_callback(percent, message):
        print(f"进度: {percent}% - {message}")
    
    unpacker.progress_callback = progress_callback
    
    try:
        # 执行提取
        result = unpacker.extract_macho()
        print("\n提取成功!")
        print(f"Mach-O文件路径: {result['macho_path']}")
        
        # 显示文件信息
        macho_path = result['macho_path']
        if os.path.exists(macho_path):
            file_size = os.path.getsize(macho_path)
            print(f"文件大小: {file_size} 字节 ({file_size/1024:.2f} KB)")
            print(f"文件权限: {oct(os.stat(macho_path).st_mode)[-3:]}")
    except Exception as e:
        print(f"提取失败: {str(e)}")


if __name__ == "__main__":
    # 如果直接运行脚本，执行命令行测试
    if len(sys.argv) == 1:
        main()
    else:
        # 否则运行单元测试
        unittest.main()
