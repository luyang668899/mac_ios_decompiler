#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""测试Mach-O解析功能"""

import os
import sys
import unittest

# 添加项目根目录到Python路径
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.core.macho_parser import MachOParser
from src.utils.helpers import validate_macho_file


class TestMachoParser(unittest.TestCase):
    """测试MachoParser类"""
    
    def test_parser_initialization(self):
        """测试初始化是否正确"""
        parser = MachOParser()
        self.assertIsNotNone(parser.logger)
    
    def test_open_valid_macho(self):
        """测试打开有效的Mach-O文件"""
        macho_path = "/bin/ls"  # macOS系统自带的二进制文件
        parser = MachOParser()
        
        if os.path.exists(macho_path):
            result = parser.open(macho_path)
            self.assertTrue(result)
    
    def test_open_invalid_macho(self):
        """测试打开无效的Mach-O文件"""
        # 使用一个不存在的路径
        invalid_path = "/path/to/nonexistent/file"
        parser = MachOParser()
        
        result = parser.open(invalid_path)
        self.assertFalse(result)
    
    def test_progress_callback(self):
        """测试进度回调功能"""
        macho_path = "/bin/ls"  # macOS系统自带的二进制文件
        parser = MachOParser()
        
        # 定义一个简单的进度回调
        progress_values = []
        
        def callback(percent):
            progress_values.append(percent)
        
        parser.set_progress_callback(callback)
        
        # 如果文件存在，尝试打开
        if os.path.exists(macho_path):
            try:
                parser.open(macho_path)
                # 验证回调被调用
                self.assertTrue(len(progress_values) > 0)
            except Exception:
                # 如果打开失败但回调被调用，测试仍然通过
                self.assertTrue(len(progress_values) > 0)


if __name__ == "__main__":
    unittest.main()