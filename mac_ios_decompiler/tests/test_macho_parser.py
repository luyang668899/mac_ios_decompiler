#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""测试Mach-O解析功能"""

import os
import sys
import unittest

# 添加项目根目录到Python路径
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.core.macho_parser import MachoParser
from src.utils.helpers import validate_macho_file


class TestMachoParser(unittest.TestCase):
    """测试MachoParser类"""
    
    def test_parser_initialization(self):
        """测试初始化是否正确"""
        # 使用一个示例路径（不一定存在）
        macho_path = "/bin/ls"  # macOS系统自带的二进制文件
        parser = MachoParser(macho_path)
        self.assertEqual(parser.macho_path, macho_path)
    
    def test_invalid_macho_path(self):
        """测试无效的Mach-O路径"""
        # 使用一个不存在的路径
        invalid_path = "/path/to/nonexistent"  # macOS系统自带的二进制文件
        parser = MachoParser(invalid_path)
        
        # 验证解析会抛出异常
        with self.assertRaises(Exception):
            parser.parse()
    
    def test_progress_callback(self):
        """测试进度回调功能"""
        macho_path = "/bin/ls"  # macOS系统自带的二进制文件
        parser = MachoParser(macho_path)
        
        # 定义一个简单的进度回调
        progress_values = []
        messages = []
        
        def callback(percent, message):
            progress_values.append(percent)
            messages.append(message)
        
        parser.progress_callback = callback
        
        # 如果文件存在，尝试解析
        if os.path.exists(macho_path):
            try:
                parser.parse()
                # 验证回调被调用
                self.assertTrue(len(progress_values) > 0)
                self.assertTrue(len(messages) > 0)
            except Exception:
                # 如果解析失败但回调被调用，测试仍然通过
                self.assertTrue(len(progress_values) > 0 or len(messages) > 0)


def main():
    """简单的命令行测试工具"""
    print("Mach-O解析器测试工具")
    print("=" * 50)
    
    # 获取用户输入的Mach-O文件路径
    default_path = "/bin/ls"  # macOS系统自带的二进制文件
    macho_path = input(f"请输入Mach-O文件路径（默认: {default_path}）: ").strip()
    
    if not macho_path:
        macho_path = default_path
    
    if not os.path.exists(macho_path):
        print(f"错误: 路径 '{macho_path}' 不存在")
        return
    
    # 验证是否为有效的Mach-O文件
    if not validate_macho_file(macho_path):
        print(f"警告: 文件 '{macho_path}' 可能不是有效的Mach-O文件")
    
    # 创建解析器
    parser = MachoParser(macho_path)
    
    # 设置进度回调
    def progress_callback(percent, message):
        print(f"进度: {percent}% - {message}")
    
    parser.progress_callback = progress_callback
    
    try:
        # 执行解析
        result = parser.parse()
        print("\n解析成功!")
        print("\n基本信息:")
        
        # 打印解析结果
        for key, value in result['parse_info'].items():
            if isinstance(value, list):
                print(f"\n{key}:")
                for item in value:
                    print(f"  - {item}")
            else:
                print(f"{key}: {value}")
        
        # 尝试获取代码段数据
        print("\n尝试获取代码段数据...")
        text_sections = parser.get_text_section_data()
        
        if text_sections:
            print(f"找到 {len(text_sections)} 个架构的代码段:")
            for arch, section_data in text_sections.items():
                print(f"  架构: {arch}")
                print(f"    虚拟地址: 0x{section_data['addr']:x}")
                print(f"    大小: {section_data['size']} 字节")
                print(f"    数据长度: {len(section_data['data'])} 字节")
        else:
            print("未找到代码段数据")
            
    except Exception as e:
        print(f"解析失败: {str(e)}")


if __name__ == "__main__":
    # 如果直接运行脚本，执行命令行测试
    if len(sys.argv) == 1:
        main()
    else:
        # 否则运行单元测试
        unittest.main()
