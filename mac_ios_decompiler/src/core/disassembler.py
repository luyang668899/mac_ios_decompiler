#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
反汇编器模块
使用Capstone引擎将机器码转换为汇编语言
支持x86_64和ARM64架构
"""

import os
import sys
import time
from typing import Dict, List, Optional, Tuple, Any

# 添加项目根目录到Python路径
sys.path.append(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import capstone

from src.utils.helpers import setup_logger, format_bytes
from src.core.macho_parser import MachOParser


class CapstoneDisassembler:
    """
    Capstone反汇编器
    使用Capstone引擎将机器码转换为汇编语言
    支持x86_64和ARM64架构
    """
    
    def __init__(self, macho_path=None, logger=None):
        """
        初始化反汇编器
        
        Args:
            macho_path: Mach-O文件路径（可选）
            logger: 日志记录器，如果为None则创建新的
        """
        self.macho_path = macho_path
        self.logger = logger if logger else setup_logger()
        self._progress_callback = None
        self._cs_engine = None
        self._arch = None
        self._mode = None
        self._initialized = False
        self.macho_parser = None
    
    def set_progress_callback(self, callback):
        """
        设置进度回调函数
        
        Args:
            callback: 进度回调函数，接收0-100的进度值
        """
        self._progress_callback = callback
    
    def _update_progress(self, progress, message=None):
        """
        更新进度并触发回调
        
        Args:
            progress: 进度值（0-100）
            message: 可选的进度消息
        """
        if self._progress_callback:
            try:
                if message:
                    self._progress_callback(progress, message)
                else:
                    self._progress_callback(progress)
            except Exception as e:
                self.logger.error(f"进度回调失败: {e}")
    
    def initialize(self, arch: str, mode: str = None) -> bool:
        """
        初始化反汇编引擎
        
        Args:
            arch: 架构名称，支持 'x86_64', 'x86', 'arm64', 'arm'
            mode: 模式，可选值取决于架构，如 '32bit', '64bit', 'arm', 'thumb'
        
        Returns:
            bool: 是否初始化成功
        """
        try:
            # 选择架构
            if arch.lower() == 'x86_64':
                self._arch = capstone.CS_ARCH_X86
                self._mode = capstone.CS_MODE_64
            elif arch.lower() == 'x86':
                self._arch = capstone.CS_ARCH_X86
                self._mode = capstone.CS_MODE_32
            elif arch.lower() == 'arm64' or arch.lower() == 'aarch64':
                self._arch = capstone.CS_ARCH_ARM64
                self._mode = capstone.CS_MODE_ARM
            elif arch.lower() == 'arm':
                self._arch = capstone.CS_ARCH_ARM
                if mode and mode.lower() == 'thumb':
                    self._mode = capstone.CS_MODE_THUMB
                else:
                    self._mode = capstone.CS_MODE_ARM
            else:
                self.logger.error(f"不支持的架构: {arch}")
                return False
            
            # 创建反汇编引擎实例
            self._cs_engine = capstone.Cs(self._arch, self._mode)
            
            # 设置反汇编引擎选项
            self._cs_engine.detail = True  # 启用详细信息
            self._cs_engine.skipdata = True  # 跳过非指令数据
            
            self._initialized = True
            self.logger.info(f"成功初始化Capstone反汇编器: {arch} {capstone.Cs.__version__}")
            return True
            
        except Exception as e:
            self.logger.error(f"初始化反汇编器失败: {e}")
            self._initialized = False
            return False
    
    def get_supported_architectures(self) -> List[str]:
        """
        获取支持的架构列表
        
        Returns:
            list: 支持的架构名称列表
        """
        return ['x86_64', 'x86', 'arm64', 'arm']
    
    def disassemble_bytes(self, code: bytes, address: int = 0x100000000,
                         count: int = 0) -> List[Dict[str, Any]]:
        """
        反汇编字节码
        
        Args:
            code: 要反汇编的机器码字节
            address: 起始地址（虚拟地址）
            count: 要反汇编的指令数量，0表示反汇编所有
        
        Returns:
            list: 指令列表，每个指令包含地址、助记符、操作数等信息
        """
        if not self._initialized or not self._cs_engine:
            self.logger.error("反汇编器未初始化")
            return []
        
        if not code:
            return []
        
        instructions = []
        total_bytes = len(code)
        processed_bytes = 0
        last_progress_update = 0
        
        try:
            self.logger.info(f"开始反汇编: 代码长度={format_bytes(total_bytes)}, 起始地址=0x{address:x}")
            
            # 反汇编代码
            for insn in self._cs_engine.disasm(code, address, count):
                instruction = {
                    "address": insn.address,
                    "address_hex": f"0x{insn.address:016x}",
                    "size": insn.size,
                    "mnemonic": insn.mnemonic,
                    "op_str": insn.op_str,
                    "bytes_hex": " ".join(f"{b:02x}" for b in insn.bytes)
                }
                
                # 添加详细信息
                if self._cs_engine.detail:
                    details = {
                        "registers_read": [],
                        "registers_write": [],
                        "groups": []
                    }
                    
                    # 获取读取的寄存器
                    for reg_id in insn.regs_read:
                        reg_name = self._cs_engine.reg_name(reg_id)
                        details["registers_read"].append(reg_name)
                    
                    # 获取写入的寄存器
                    for reg_id in insn.regs_write:
                        reg_name = self._cs_engine.reg_name(reg_id)
                        details["registers_write"].append(reg_name)
                    
                    # 获取指令组
                    for group_id in insn.groups:
                        group_name = self._cs_engine.group_name(group_id)
                        details["groups"].append(group_name)
                    
                    instruction["details"] = details
                
                instructions.append(instruction)
                processed_bytes += insn.size
                
                # 更新进度
                current_progress = int((processed_bytes / total_bytes) * 90)
                if current_progress - last_progress_update >= 5:
                    self._update_progress(current_progress)
                    last_progress_update = current_progress
            
            self._update_progress(100)
            self.logger.info(f"反汇编完成: 成功解析 {len(instructions)} 条指令")
            
        except Exception as e:
            self.logger.error(f"反汇编过程中出错: {e}")
            # 返回已成功解析的指令
            self.logger.warning(f"返回部分结果: {len(instructions)} 条指令")
        
        return instructions
    
    def disassemble_file(self, file_path: str, address: int = 0x100000000,
                        count: int = 0, arch: str = None) -> List[Dict[str, Any]]:
        """
        从文件中读取数据并反汇编
        
        Args:
            file_path: 包含机器码的文件路径
            address: 起始地址（虚拟地址）
            count: 要反汇编的指令数量，0表示反汇编所有
            arch: 架构名称，如果提供则重新初始化反汇编器
        
        Returns:
            list: 指令列表
        """
        # 检查文件是否存在
        if not os.path.isfile(file_path):
            self.logger.error(f"文件不存在: {file_path}")
            return []
        
        # 如果提供了架构，则重新初始化反汇编器
        if arch and not self.initialize(arch):
            return []
        
        try:
            # 读取文件内容
            file_size = os.path.getsize(file_path)
            self.logger.info(f"读取文件: {file_path} ({format_bytes(file_size)})")
            
            with open(file_path, 'rb') as f:
                code = f.read()
            
            # 反汇编
            return self.disassemble_bytes(code, address, count)
            
        except Exception as e:
            self.logger.error(f"反汇编文件失败: {e}")
            return []
    
    def format_instructions(self, instructions: List[Dict[str, Any]], 
                           show_bytes: bool = True, 
                           show_details: bool = False) -> str:
        """
        格式化指令列表为可读的字符串
        
        Args:
            instructions: 指令列表
            show_bytes: 是否显示原始字节
            show_details: 是否显示详细信息
        
        Returns:
            str: 格式化后的字符串
        """
        if not instructions:
            return "没有指令"
        
        lines = []
        
        for insn in instructions:
            line = f"{insn['address_hex']}: {insn['mnemonic']:<8} {insn['op_str']}"
            
            if show_bytes:
                line = f"{line:<60} {insn['bytes_hex']}"
            
            lines.append(line)
            
            # 添加详细信息
            if show_details and 'details' in insn:
                details = insn['details']
                
                if details['registers_read']:
                    lines.append(f"        读寄存器: {', '.join(details['registers_read'])}")
                if details['registers_write']:
                    lines.append(f"        写寄存器: {', '.join(details['registers_write'])}")
                if details['groups']:
                    lines.append(f"        指令组: {', '.join(details['groups'])}")
        
        return '\n'.join(lines)
    
    def disassemble_macho(self):
        """
        反汇编Mach-O文件
        
        Returns:
            dict: 包含反汇编结果的字典
        """
        if not self.macho_path:
            raise ValueError("未设置Mach-O文件路径")
        
        try:
            self._update_progress(10, "初始化反汇编器...")
            
            # 初始化Mach-O解析器
            self.macho_parser = MachOParser(self.macho_path, self.logger)
            self.macho_parser.set_progress_callback(
                lambda p: self._update_progress(p * 0.3, f"解析Mach-O: {p}%")
            )
            
            # 解析Mach-O文件
            if not self.macho_parser.parse():
                raise ValueError("解析Mach-O文件失败")
            
            # 获取基本信息
            info = self.macho_parser.get_macho_info()
            archs = info.get('architectures', [])
            
            # 获取代码段数据
            self._update_progress(40, "提取代码段数据...")
            text_sections = self.macho_parser.get_text_sections()
            
            if not text_sections:
                raise ValueError("未找到可反汇编的代码段")
            
            # 反汇编每个架构的代码
            results = {}
            formatted_results = []
            total_archs = len(text_sections)
            
            for i, (arch_name, section_data) in enumerate(text_sections.items()):
                arch_progress = 40 + (i + 1) * 50 / total_archs
                self._update_progress(int(arch_progress), f"反汇编 {arch_name} 架构...")
                
                # 初始化反汇编器
                self.initialize(arch_name)
                
                # 反汇编代码
                instructions = self.disassemble_bytes(
                    section_data['data'], 
                    section_data['address'], 
                    0
                )
                
                # 保存指令数据
                results[arch_name] = instructions
                
                # 格式化输出
                arch_header = f"""/*
 * 架构: {arch_name}
 * 虚拟地址: 0x{section_data['address']:x}
 * 代码大小: {format_bytes(section_data['size'])}
 * 指令数量: {len(instructions)}
 */

"""
                
                formatted_code = self.format_instructions(instructions)
                formatted_results.append(arch_header + formatted_code)
            
            # 合并所有架构的反汇编结果
            full_disasm = "\n" + "="*80 + "\n\n".join(formatted_results)
            
            self._update_progress(100, "反汇编完成")
            
            return {
                'disasm_code': full_disasm,
                'instructions': results,
                'info': info
            }
            
        except Exception as e:
            self._update_progress(0, f"反汇编失败: {str(e)}")
            self.logger.error(f"反汇编Mach-O文件失败: {e}")
            raise
    
    def _create_capstone_engine(self, arch):
        """根据架构创建Capstone引擎"""
        # 这个方法现在已被initialize方法替代，但保留用于向后兼容
        self.initialize(arch)
        return self._cs_engine
    
    def batch_disassemble(self, code_segments: List[Tuple[bytes, int, str]], 
                         max_instructions: int = 10000) -> Dict[str, List[Dict[str, Any]]]:
        """
        批量反汇编多个代码段
        
        Args:
            code_segments: 代码段列表，每个元素是 (code_bytes, address, arch_name) 元组
            max_instructions: 每个段最大反汇编指令数
        
        Returns:
            dict: 以架构名称为键，指令列表为值的字典
        """
        results = {}
        total_segments = len(code_segments)
        
        for i, (code, address, arch_name) in enumerate(code_segments):
            segment_start = i * 100 / total_segments
            
            # 初始化反汇编器
            if not self.initialize(arch_name):
                results[arch_name] = []
                continue
            
            # 调整进度回调的基值
            old_callback = self._progress_callback
            
            def adjusted_callback(progress):
                adjusted_progress = segment_start + (progress / total_segments)
                if old_callback:
                    old_callback(adjusted_progress)
            
            self._update_progress(segment_start, f"处理段 {i+1}/{total_segments}")
            self._progress_callback = adjusted_callback
            
            # 反汇编
            self.logger.info(f"处理段 {i+1}/{total_segments}: {arch_name}, 地址=0x{address:x}")
            
            # 限制最大指令数，避免处理时间过长
            instructions = self.disassemble_bytes(
                code, address, min(max_instructions, len(code) * 2)
            )
            
            results[arch_name] = instructions
            
            # 恢复原始回调
            self._progress_callback = old_callback
        
        return results
    
    def analyze_instruction_patterns(self, instructions: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        分析指令模式和统计信息
        
        Args:
            instructions: 指令列表
        
        Returns:
            dict: 包含统计信息的字典
        """
        if not instructions:
            return {"error": "没有指令可分析"}
        
        stats = {
            "total_instructions": len(instructions),
            "mnemonics": {},
            "register_usage": {},
            "instruction_size_distribution": {},
            "unique_operations": set(),
            "total_bytes": sum(insn["size"] for insn in instructions)
        }
        
        for insn in instructions:
            # 统计助记符
            mnemonic = insn["mnemonic"]
            stats["mnemonics"][mnemonic] = stats["mnemonics"].get(mnemonic, 0) + 1
            
            # 统计指令大小分布
            size = insn["size"]
            stats["instruction_size_distribution"][size] = \
                stats["instruction_size_distribution"].get(size, 0) + 1
            
            # 统计寄存器使用情况
            if "details" in insn:
                details = insn["details"]
                
                for reg in details["registers_read"]:
                    stats["register_usage"][reg] = stats["register_usage"].get(reg, {})
                    stats["register_usage"][reg]["read"] = \
                        stats["register_usage"][reg].get("read", 0) + 1
                
                for reg in details["registers_write"]:
                    stats["register_usage"][reg] = stats["register_usage"].get(reg, {})
                    stats["register_usage"][reg]["write"] = \
                        stats["register_usage"][reg].get("write", 0) + 1
            
            # 记录唯一操作
            operation = f"{insn['mnemonic']} {insn['op_str']}"
            stats["unique_operations"].add(operation)
        
        # 转换集合为列表
        stats["unique_operations"] = list(stats["unique_operations"])
        stats["unique_operations_count"] = len(stats["unique_operations"])
        
        # 计算平均指令大小
        stats["average_instruction_size"] = stats["total_bytes"] / len(instructions)
        
        # 找出最常用的助记符
        if stats["mnemonics"]:
            stats["top_mnemonics"] = sorted(
                stats["mnemonics"].items(), key=lambda x: x[1], reverse=True
            )[:10]  # 前10个
        
        return stats
    
    def disassemble_partial(self, address, size, architecture=None):
        """
        部分反汇编 - 从指定地址开始反汇编指定大小的代码
        
        Args:
            address: 起始地址
            size: 要反汇编的大小（字节）
            architecture: 架构名称（可选）
            
        Returns:
            str: 格式化的反汇编结果
        """
        try:
            # 初始化Mach-O解析器（如果尚未初始化）
            if not self.macho_parser and self.macho_path:
                self.macho_parser = MachOParser(self.macho_path, self.logger)
                if not self.macho_parser.parse():
                    raise ValueError("解析Mach-O文件失败")
            
            # 获取代码段数据
            text_sections = self.macho_parser.get_text_sections(architecture)
            
            if not text_sections:
                raise ValueError("未找到可反汇编的代码段")
            
            # 查找包含指定地址的代码段
            target_section = None
            target_arch = None
            
            for arch, section_data in text_sections.items():
                section_start = section_data['address']
                section_end = section_start + section_data['size']
                
                if section_start <= address < section_end:
                    target_section = section_data
                    target_arch = arch
                    break
            
            if not target_section:
                raise ValueError(f"地址 0x{address:x} 不在任何代码段中")
            
            # 初始化反汇编器
            if not self.initialize(target_arch):
                raise ValueError(f"无法初始化 {target_arch} 架构的反汇编器")
            
            # 计算在代码段中的偏移量
            offset = address - target_section['address']
            
            # 确保大小不超过代码段剩余部分
            actual_size = min(size, target_section['size'] - offset)
            
            # 提取要反汇编的代码
            code_to_disasm = target_section['data'][offset:offset + actual_size]
            
            # 反汇编
            instructions = self.disassemble_bytes(code_to_disasm, address)
            
            return self.format_instructions(instructions)
            
        except Exception as e:
            self.logger.error(f"部分反汇编失败: {e}")
            raise ValueError(f"部分反汇编失败: {str(e)}")


# 测试代码
if __name__ == "__main__":
    import argparse
    import json
    
    parser = argparse.ArgumentParser(description="Capstone反汇编器工具")
    parser.add_argument("file_path", help="要反汇编的二进制文件路径")
    parser.add_argument("-a", "--arch", required=True, 
                       choices=['x86_64', 'x86', 'arm64', 'arm'],
                       help="目标架构")
    parser.add_argument("-o", "--output", help="输出文件路径")
    parser.add_argument("-s", "--start-address", type=lambda x: int(x, 16),
                       default=0x100000000, help="起始地址 (十六进制)")
    parser.add_argument("-c", "--count", type=int, default=0,
                       help="要反汇编的指令数量，0表示全部")
    parser.add_argument("--json", action="store_true", help="以JSON格式输出")
    parser.add_argument("--details", action="store_true", help="显示详细信息")
    parser.add_argument("--analyze", action="store_true", help="分析指令模式")
    
    args = parser.parse_args()
    
    # 创建反汇编器
    disassembler = CapstoneDisassembler(logger=setup_logger())
    
    # 进度回调
    def progress_callback(progress, message=None):
        if message:
            print(f"进度: {progress}% - {message}")
        else:
            print(f"进度: {progress}%")
    
    disassembler.set_progress_callback(progress_callback)
    
    # 初始化反汇编器
    if not disassembler.initialize(args.arch):
        print("初始化反汇编器失败")
        sys.exit(1)
    
    # 反汇编文件
    start_time = time.time()
    instructions = disassembler.disassemble_file(
        args.file_path, args.start_address, args.count
    )
    end_time = time.time()
    
    print(f"反汇编完成，耗时: {end_time - start_time:.2f} 秒")
    print(f"共解析 {len(instructions)} 条指令")
    
    # 分析指令模式
    if args.analyze:
        print("\n指令分析:")
        stats = disassembler.analyze_instruction_patterns(instructions)
        print(f"总指令数: {stats['total_instructions']}")
        print(f"总字节数: {format_bytes(stats['total_bytes'])}")
        print(f"平均指令大小: {stats['average_instruction_size']:.2f} 字节")
        print(f"唯一操作数: {stats['unique_operations_count']}")
        
        print("\n最常用助记符:")
        for mnemonic, count in stats.get("top_mnemonics", []):
            percentage = (count / stats['total_instructions']) * 100
            print(f"  {mnemonic}: {count} ({percentage:.1f}%)")
    
    # 输出结果
    output_data = ""
    
    if args.json:
        # JSON格式
        result = {
            "file_path": args.file_path,
            "architecture": args.arch,
            "start_address": args.start_address,
            "instruction_count": len(instructions),
            "instructions": instructions
        }
        
        if args.analyze:
            result["analysis"] = stats
        
        output_data = json.dumps(result, indent=2, ensure_ascii=False)
    else:
        # 格式化文本
        output_data = disassembler.format_instructions(
            instructions[:100],  # 限制输出数量
            show_bytes=True,
            show_details=args.details
        )
        
        if len(instructions) > 100:
            output_data += f"\n\n... 还有 {len(instructions) - 100} 条指令未显示 ..."
    
    if args.output:
        with open(args.output, 'w', encoding='utf-8') as f:
            f.write(output_data)
        print(f"\n输出已保存到: {args.output}")
    else:
        print("\n" + output_data)
