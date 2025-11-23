#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""补充功能模块：代码格式化和符号还原等"""

import os
import re
import subprocess
import logging
from typing import Dict, Optional, List, Tuple
from collections import defaultdict

logger = logging.getLogger(__name__)


class CodeFormatter:
    """代码格式化工具类"""
    
    @staticmethod
    def format_assembly(code: str) -> str:
        """
        格式化汇编代码，提高可读性
        
        Args:
            code: 原始汇编代码
            
        Returns:
            格式化后的汇编代码
        """
        lines = code.splitlines()
        formatted_lines = []
        
        # 识别地址和指令，进行对齐
        for line in lines:
            line = line.strip()
            if not line:
                formatted_lines.append('')
                continue
                
            # 匹配常见的汇编格式: 地址: 指令 操作数
            match = re.match(r'^(0x[0-9a-fA-F]+):\s*([a-zA-Z0-9]+)\s*(.*)$', line)
            if match:
                address = match.group(1)
                instruction = match.group(2)
                operands = match.group(3)
                
                # 格式化对齐
                formatted_line = f"{address}:  {instruction:<10} {operands}"
                formatted_lines.append(formatted_line)
            else:
                # 非标准行保持原样
                formatted_lines.append(line)
        
        return '\n'.join(formatted_lines)
    
    @staticmethod
    def format_oc_header(header_content: str) -> str:
        """
        格式化Objective-C头文件
        
        Args:
            header_content: Objective-C头文件内容
            
        Returns:
            格式化后的头文件内容
        """
        # 尝试使用clang-format（如果可用）
        try:
            result = subprocess.run(
                ['clang-format', '-style=llvm', '-'],
                input=header_content.encode('utf-8'),
                capture_output=True,
                text=True,
                check=False
            )
            
            if result.returncode == 0:
                logger.info("使用clang-format格式化Objective-C头文件")
                return result.stdout
        except Exception as e:
            logger.warning(f"clang-format不可用或执行失败: {e}")
        
        # 备用格式化方法
        lines = header_content.splitlines()
        formatted_lines = []
        indent_level = 0
        indent_size = 4
        
        for line in lines:
            stripped = line.strip()
            if not stripped:
                formatted_lines.append('')
                continue
            
            # 减少缩进级别（对于结束括号）
            if stripped.startswith('}') or stripped.startswith('@end'):
                indent_level = max(0, indent_level - 1)
            
            # 添加缩进
            formatted_line = ' ' * (indent_level * indent_size) + stripped
            formatted_lines.append(formatted_line)
            
            # 增加缩进级别（对于开始括号和指令）
            if stripped.endswith('{') or stripped.startswith('@interface') or \
               stripped.startswith('@implementation') or stripped.startswith('@protocol'):
                indent_level += 1
        
        return '\n'.join(formatted_lines)
    
    @staticmethod
    def find_clang_format() -> Optional[str]:
        """
        查找clang-format工具
        
        Returns:
            clang-format工具路径，如果未找到返回None
        """
        try:
            # 使用which命令查找
            result = subprocess.run(
                ['which', 'clang-format'],
                capture_output=True,
                text=True,
                check=False
            )
            
            if result.returncode == 0:
                clang_path = result.stdout.strip()
                # 验证是否可执行
                if os.access(clang_path, os.X_OK):
                    return clang_path
        except Exception as e:
            logger.warning(f"查找clang-format失败: {e}")
        
        # 检查常见路径
        common_paths = [
            '/usr/local/bin/clang-format',
            '/opt/homebrew/bin/clang-format',
            '/usr/bin/clang-format'
        ]
        
        for path in common_paths:
            if os.path.exists(path) and os.access(path, os.X_OK):
                return path
        
        return None


class SymbolResolver:
    """符号还原工具类"""
    
    def __init__(self, dsym_path: Optional[str] = None):
        """
        初始化符号解析器
        
        Args:
            dsym_path: dSYM文件或目录路径
        """
        self.dsym_path = dsym_path
        self.symbols: Dict[int, str] = {}
        self.load_symbols()
    
    def load_symbols(self) -> bool:
        """
        从dSYM文件加载符号
        
        Returns:
            是否加载成功
        """
        if not self.dsym_path:
            logger.info("未指定dSYM文件，无法加载调试符号")
            return False
        
        if not os.path.exists(self.dsym_path):
            logger.error(f"dSYM文件或目录不存在: {self.dsym_path}")
            return False
        
        try:
            # 使用dsymutil和nm工具提取符号
            if os.path.isdir(self.dsym_path):
                # 查找dSYM包中的可执行文件
                for root, _, files in os.walk(self.dsym_path):
                    for file in files:
                        file_path = os.path.join(root, file)
                        if os.access(file_path, os.X_OK) and not os.path.isdir(file_path):
                            self._extract_symbols_from_file(file_path)
            else:
                self._extract_symbols_from_file(self.dsym_path)
            
            logger.info(f"成功加载 {len(self.symbols)} 个符号")
            return len(self.symbols) > 0
            
        except Exception as e:
            logger.error(f"加载符号失败: {e}")
            return False
    
    def _extract_symbols_from_file(self, file_path: str):
        """
        从可执行文件提取符号
        
        Args:
            file_path: 可执行文件路径
        """
        try:
            # 使用nm命令提取符号
            result = subprocess.run(
                ['nm', '-n', file_path],
                capture_output=True,
                text=True,
                check=False
            )
            
            if result.returncode != 0:
                logger.warning(f"nm命令执行失败: {result.stderr}")
                return
            
            # 解析nm输出
            for line in result.stdout.splitlines():
                parts = line.strip().split(' ', 2)
                if len(parts) >= 2:
                    try:
                        # 提取地址和符号名
                        if parts[0] and parts[0] != 'U':  # 非未定义符号
                            address = int(parts[0], 16)
                            if len(parts) == 3:
                                symbol_type = parts[1]
                                symbol_name = parts[2]
                                # 主要关注函数符号 (T - 文本段符号)
                                if symbol_type in ('T', 't'):
                                    self.symbols[address] = symbol_name
                    except ValueError:
                        continue
                        
        except Exception as e:
            logger.error(f"从文件提取符号失败: {e}")
    
    def resolve_address(self, address: int, default: str = "") -> str:
        """
        解析地址对应的符号名
        
        Args:
            address: 内存地址
            default: 默认返回值
            
        Returns:
            符号名或默认值
        """
        # 精确匹配
        if address in self.symbols:
            return self.symbols[address]
        
        # 查找最接近的符号（小于等于给定地址）
        closest_addr = None
        for addr in self.symbols:
            if addr <= address and (closest_addr is None or addr > closest_addr):
                closest_addr = addr
        
        if closest_addr is not None:
            offset = address - closest_addr
            return f"{self.symbols[closest_addr]}+0x{offset:x}"
        
        return default
    
    def annotate_assembly(self, assembly_code: str) -> str:
        """
        为汇编代码添加符号注释
        
        Args:
            assembly_code: 汇编代码
            
        Returns:
            添加了符号注释的汇编代码
        """
        if not self.symbols:
            return assembly_code
        
        lines = assembly_code.splitlines()
        annotated_lines = []
        
        for line in lines:
            # 匹配包含地址的行
            match = re.search(r'(0x[0-9a-fA-F]+)', line)
            if match:
                try:
                    address = int(match.group(1), 16)
                    symbol = self.resolve_address(address)
                    if symbol:
                        # 在行末添加符号注释
                        line = f"{line:<60} // {symbol}"
                except ValueError:
                    pass
            
            annotated_lines.append(line)
        
        return '\n'.join(annotated_lines)


class AnalysisHelper:
    """代码分析辅助类"""
    
    @staticmethod
    def identify_functions(assembly_code: str) -> List[Tuple[int, str]]:
        """
        识别汇编代码中的函数（基于常见的函数序言模式）
        
        Args:
            assembly_code: 汇编代码
            
        Returns:
            函数地址和名称的列表
        """
        functions = []
        lines = assembly_code.splitlines()
        
        # x86_64函数序言模式: push rbp; mov rbp, rsp
        x86_64_prologue_pattern = re.compile(r'push\s+rbp\s*$')
        # ARM64函数序言模式: stp x29, x30, [sp, #-...]; mov x29, sp
        arm64_prologue_pattern = re.compile(r'stp\s+x29,\s*x30,\s*\[sp')
        
        current_func_addr = None
        current_func_lines = []
        
        for i, line in enumerate(lines):
            # 提取地址
            addr_match = re.match(r'^(0x[0-9a-fA-F]+):', line)
            if addr_match:
                addr = int(addr_match.group(1), 16)
                
                # 检查函数序言
                if x86_64_prologue_pattern.search(line):
                    # 如果找到新的函数序言，保存前一个函数
                    if current_func_addr is not None:
                        func_name = f"sub_{current_func_addr:x}"
                        functions.append((current_func_addr, func_name))
                    
                    current_func_addr = addr
                    current_func_lines = [line]
                    
                elif arm64_prologue_pattern.search(line):
                    # ARM64函数序言
                    if current_func_addr is not None:
                        func_name = f"sub_{current_func_addr:x}"
                        functions.append((current_func_addr, func_name))
                    
                    current_func_addr = addr
                    current_func_lines = [line]
                
                # 检查函数结束条件（下一个函数开始或ret指令）
                elif current_func_addr is not None:
                    current_func_lines.append(line)
                    if 'ret' in line or i == len(lines) - 1:
                        func_name = f"sub_{current_func_addr:x}"
                        functions.append((current_func_addr, func_name))
                        current_func_addr = None
                        current_func_lines = []
        
        logger.info(f"识别到 {len(functions)} 个潜在函数")
        return functions
    
    @staticmethod
    def find_api_calls(assembly_code: str) -> Dict[str, List[int]]:
        """
        识别常见的API调用模式
        
        Args:
            assembly_code: 汇编代码
            
        Returns:
            API名称到调用地址列表的映射
        """
        api_calls = defaultdict(list)
        lines = assembly_code.splitlines()
        
        # 常见的API调用模式（x86_64）
        # 1. call指令直接调用
        call_pattern = re.compile(r'(0x[0-9a-fA-F]+):\s*call\s+(0x[0-9a-fA-F]+|\w+)')
        
        # 2. 通过PLT/GOT表调用（间接调用）
        plt_pattern = re.compile(r'(0x[0-9a-fA-F]+):.*call.*@plt')
        
        for line in lines:
            # 检查直接调用
            match = call_pattern.search(line)
            if match:
                addr = int(match.group(1), 16)
                target = match.group(2)
                # 尝试从注释中提取函数名
                comment_match = re.search(r'//\s*(\w+)', line)
                if comment_match:
                    api_name = comment_match.group(1)
                    api_calls[api_name].append(addr)
                else:
                    # 使用目标作为API名
                    api_calls[target].append(addr)
            
            # 检查PLT调用
            match = plt_pattern.search(line)
            if match:
                addr = int(match.group(1), 16)
                # 尝试从注释或行内容中提取函数名
                comment_match = re.search(r'//\s*(\w+)', line)
                if comment_match:
                    api_name = comment_match.group(1)
                else:
                    # 提取PLT后的函数名
                    plt_match = re.search(r'@plt\s*//\s*(\w+)', line)
                    if plt_match:
                        api_name = plt_match.group(1)
                    else:
                        api_name = "unknown_plt_call"
                
                api_calls[api_name].append(addr)
        
        logger.info(f"识别到 {len(api_calls)} 种不同的API调用")
        return dict(api_calls)
    
    @staticmethod
    def generate_summary(assembly_code: str, oc_headers: Dict[str, str]) -> Dict[str, any]:
        """
        生成分析摘要
        
        Args:
            assembly_code: 汇编代码
            oc_headers: Objective-C头文件字典
            
        Returns:
            分析摘要信息
        """
        summary = {}
        
        # 统计汇编代码行数
        assembly_lines = assembly_code.splitlines()
        summary['assembly_lines_count'] = len(assembly_lines)
        
        # 统计Objective-C信息
        if oc_headers:
            summary['oc_headers_count'] = len(oc_headers)
            
            # 统计类、方法和属性数量
            class_count = 0
            method_count = 0
            property_count = 0
            
            for header_content in oc_headers.values():
                # 统计类和协议
                class_count += len(re.findall(r'@interface\s+\w+', header_content))
                class_count += len(re.findall(r'@implementation\s+\w+', header_content))
                class_count += len(re.findall(r'@protocol\s+\w+', header_content))
                
                # 统计方法
                method_count += len(re.findall(r'-\s*\(.*\)\s*\w+', header_content))
                method_count += len(re.findall(r'\+\s*\(.*\)\s*\w+', header_content))
                
                # 统计属性
                property_count += len(re.findall(r'@property', header_content))
            
            summary['oc_class_count'] = class_count
            summary['oc_method_count'] = method_count
            summary['oc_property_count'] = property_count
        else:
            summary['oc_headers_count'] = 0
            summary['oc_class_count'] = 0
            summary['oc_method_count'] = 0
            summary['oc_property_count'] = 0
        
        # 识别函数
        functions = AnalysisHelper.identify_functions(assembly_code)
        summary['identified_functions_count'] = len(functions)
        summary['top_functions'] = functions[:10]  # 返回前10个函数
        
        # 识别API调用
        api_calls = AnalysisHelper.find_api_calls(assembly_code)
        summary['api_calls_count'] = len(api_calls)
        
        # 找出调用次数最多的API
        top_apis = sorted(api_calls.items(), key=lambda x: len(x[1]), reverse=True)[:10]
        summary['top_api_calls'] = [(api, len(addresses)) for api, addresses in top_apis]
        
        return summary


# 测试代码
if __name__ == "__main__":
    # 简单测试格式化功能
    test_assembly = """
0x100000f00: push rbp
0x100000f01: mov rbp, rsp
0x100000f04: sub rsp, 0x20
0x100000f08: call 0x100001000
    """
    
    formatter = CodeFormatter()
    print("原始汇编代码:")
    print(test_assembly)
    print("\n格式化后:")
    print(formatter.format_assembly(test_assembly))
    
    # 测试函数识别
    functions = AnalysisHelper.identify_functions(test_assembly)
    print(f"\n识别到的函数: {functions}")
    
    # 测试API调用识别
    api_calls = AnalysisHelper.find_api_calls(test_assembly)
    print(f"识别到的API调用: {api_calls}")
