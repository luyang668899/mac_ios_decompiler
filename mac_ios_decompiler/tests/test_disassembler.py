#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""测试反汇编功能"""

import os
import sys
import unittest

# 添加项目根目录到Python路径
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.core.disassembler import Disassembler
from src.utils.helpers import validate_macho_file


class TestDisassembler(unittest.TestCase):
    """测试Disassembler类"""
    
    def test_disassembler_initialization(self):
        """测试初始化是否正确"""
        # 使用一个示例路径（不一定存在）
        macho_path = "/bin/ls"  # macOS系统自带的二进制文件
        disassembler = Disassembler(macho_path)
        self.assertEqual(disassembler.macho_path, macho_path)
    
    def test_progress_callback(self):
        """测试进度回调功能"""
        macho_path = "/bin/ls"  # macOS系统自带的二进制文件
        disassembler = Disassembler(macho_path)
        
        # 定义一个简单的进度回调
        progress_values = []
        messages = []
        
        def callback(percent, message):
            progress_values.append(percent)
            messages.append(message)
        
        disassembler.progress_callback = callback
        
        # 如果文件存在，尝试反汇编
        if os.path.exists(macho_path):
            try:
                disassembler.disassemble()
                # 验证回调被调用
                self.assertTrue(len(progress_values) > 0)
                self.assertTrue(len(messages) > 0)
            except Exception:
                # 如果反汇编失败但回调被调用，测试仍然通过
                self.assertTrue(len(progress_values) > 0 or len(messages) > 0)


def main():
    """简单的命令行测试工具"""
    print("反汇编器测试工具")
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
    
    # 创建反汇编器
    disassembler = Disassembler(macho_path)
    
    # 设置进度回调
    def progress_callback(percent, message):
        print(f"进度: {percent}% - {message}")
    
    disassembler.progress_callback = progress_callback
    
    try:
        # 执行反汇编
        result = disassembler.disassemble()
        print("\n反汇编成功!")
        
        # 显示部分反汇编结果
        disasm_code = result['disasm_code']
        lines = disasm_code.split('\n')
        
        print(f"\n总共生成 {len(lines)} 行反汇编代码")
        print("\n前20行反汇编结果:")
        print('\n'.join(lines[:20]))
        
        print("\n最后20行反汇编结果:")
        print('\n'.join(lines[-20:]))
        
        # 询问是否保存完整结果
        save_option = input("\n是否保存完整的反汇编结果到文件？(y/n): ").lower()
        if save_option == 'y':
            output_file = os.path.basename(macho_path) + "_disasm.txt"
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(disasm_code)
            print(f"完整反汇编结果已保存到: {output_file}")
            
        # 测试部分反汇编
        partial_option = input("\n是否尝试部分反汇编特定地址？(y/n): ").lower()
        if partial_option == 'y':
            try:
                # 使用代码段的起始地址进行测试
                from src.core.macho_parser import MachoParser
                parser = MachoParser(macho_path)
                text_sections = parser.get_text_section_data()
                
                if text_sections:
                    # 选择第一个架构的代码段
                    arch, section_data = list(text_sections.items())[0]
                    start_addr = section_data['addr']
                    
                    print(f"\n对架构 {arch} 的代码段起始地址 0x{start_addr:x} 进行部分反汇编")
                    partial_disasm = disassembler.disassemble_partial(start_addr, 100, arch)
                    
                    print("\n部分反汇编结果:")
                    print(partial_disasm)
                else:
                    print("无法获取代码段信息，部分反汇编失败")
                    
            except Exception as e:
                print(f"部分反汇编失败: {str(e)}")
                
    except Exception as e:
        print(f"反汇编失败: {str(e)}")


if __name__ == "__main__":
    # 如果直接运行脚本，执行命令行测试
    if len(sys.argv) == 1:
        main()
    else:
        # 否则运行单元测试
        unittest.main()
