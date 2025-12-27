#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""测试反汇编功能"""

import os
import sys
import unittest

# 添加项目根目录到Python路径
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.core.disassembler import CapstoneDisassembler
from src.utils.helpers import validate_macho_file


class TestDisassembler(unittest.TestCase):
    """测试CapstoneDisassembler类"""
    
    def test_disassembler_initialization(self):
        """测试初始化是否正确"""
        # 使用一个示例路径（不一定存在）
        macho_path = "/bin/ls"  # macOS系统自带的二进制文件
        disassembler = CapstoneDisassembler(macho_path)
        self.assertEqual(disassembler.macho_path, macho_path)
    
    def test_progress_callback(self):
        """测试进度回调功能"""
        macho_path = "/bin/ls"  # macOS系统自带的二进制文件
        disassembler = CapstoneDisassembler(macho_path)
        
        # 定义一个简单的进度回调
        progress_values = []
        messages = []
        
        def callback(percent, message=""):
            progress_values.append(percent)
            if message:
                messages.append(message)
        
        disassembler.set_progress_callback(callback)
        
        # 验证回调设置成功
        self.assertIsNotNone(disassembler._progress_callback)


if __name__ == "__main__":
    unittest.main()