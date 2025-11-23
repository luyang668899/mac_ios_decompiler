#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Mach-O文件解析模块
用于解析Mach-O文件结构，提取代码段和符号表
"""

import os
import sys
import struct
from typing import Dict, List, Optional, Tuple, Any

# 添加项目根目录到Python路径
sys.path.append(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from macholib.MachO import MachO
from macholib.mach_o import *

from src.utils.helpers import (
    setup_logger, validate_macho_file, format_bytes
)


class MachOParser:
    """
    Mach-O文件解析器
    负责解析Mach-O文件结构，提取代码段和符号表信息
    """
    
    def __init__(self, logger=None):
        """
        初始化解析器
        
        Args:
            logger: 日志记录器，如果为None则创建新的
        """
        self.logger = logger if logger else setup_logger()
        self._current_progress = 0
        self._progress_callback = None
        self._macho = None  # Mach-O对象
        self._file_path = None  # 文件路径
    
    def set_progress_callback(self, callback):
        """
        设置进度回调函数
        
        Args:
            callback: 进度回调函数，接收0-100的进度值
        """
        self._progress_callback = callback
    
    def _update_progress(self, progress):
        """
        更新进度并触发回调
        
        Args:
            progress: 进度值（0-100）
        """
        self._current_progress = progress
        if self._progress_callback:
            try:
                self._progress_callback(progress)
            except Exception as e:
                self.logger.error(f"进度回调失败: {e}")
    
    def open(self, file_path: str) -> bool:
        """
        打开并验证Mach-O文件
        
        Args:
            file_path: Mach-O文件路径
        
        Returns:
            bool: 是否成功打开
        """
        try:
            # 验证文件是否为有效的Mach-O文件
            validation = validate_macho_file(file_path)
            if not validation["valid"]:
                self.logger.error(f"无效的Mach-O文件: {validation['message']}")
                return False
            
            self._file_path = file_path
            self._macho = MachO(file_path)
            self.logger.info(f"成功打开Mach-O文件: {file_path}")
            return True
            
        except Exception as e:
            self.logger.error(f"打开Mach-O文件失败: {e}")
            self._macho = None
            self._file_path = None
            return False
    
    def get_header_info(self) -> List[Dict[str, Any]]:
        """
        获取Mach-O文件头信息
        
        Returns:
            list: 头信息列表（多架构时会有多个头）
        """
        headers = []
        
        if not self._macho:
            self.logger.error("未打开Mach-O文件")
            return headers
        
        try:
            for header in self._macho.headers:
                header_info = {
                    "magic": hex(header.MH_MAGIC),
                    "cputype": header.cputype,
                    "cpusubtype": header.cpusubtype,
                    "filetype": header.filetype,
                    "ncmds": header.ncmds,
                    "sizeofcmds": header.sizeofcmds,
                    "flags": header.flags
                }
                
                # 添加CPU类型的可读描述
                if header.cputype == CPU_TYPE_X86_64:
                    header_info["cputype_name"] = "x86_64"
                elif header.cputype == CPU_TYPE_ARM64:
                    header_info["cputype_name"] = "arm64"
                elif header.cputype == CPU_TYPE_I386:
                    header_info["cputype_name"] = "i386"
                elif header.cputype == CPU_TYPE_ARM:
                    header_info["cputype_name"] = "arm"
                else:
                    header_info["cputype_name"] = f"Unknown ({header.cputype})"
                
                # 添加文件类型的可读描述
                filetype_map = {
                    MH_EXECUTE: "Executable",
                    MH_FVMLIB: "Fixed VM shared library",
                    MH_DYLIB: "Dynamic library",
                    MH_BUNDLE: "Bundle",
                    MH_OBJECT: "Object",
                    MH_DYLINKER: "Dynamic linker",
                    MH_DYLIB_STUB: "Dynamic library stub",
                    MH_KEXT_BUNDLE: "Kernel extension bundle"
                }
                header_info["filetype_name"] = filetype_map.get(
                    header.filetype, f"Unknown ({header.filetype})"
                )
                
                headers.append(header_info)
                
        except Exception as e:
            self.logger.error(f"获取头信息失败: {e}")
        
        return headers
    
    def get_segments(self) -> Dict[int, List[Dict[str, Any]]]:
        """
        获取所有段信息
        
        Returns:
            dict: 以架构索引为键，段信息列表为值的字典
        """
        segments = {}
        
        if not self._macho:
            self.logger.error("未打开Mach-O文件")
            return segments
        
        try:
            self._update_progress(10)
            
            for arch_index, header in enumerate(self._macho.headers):
                arch_segments = []
                
                for segment in header.segments:
                    segment_info = {
                        "segname": segment.segname.decode('utf-8', errors='replace').rstrip('\x00'),
                        "vmaddr": hex(segment.vmaddr),
                        "vmsize": hex(segment.vmsize),
                        "fileoff": hex(segment.fileoff),
                        "filesize": hex(segment.filesize),
                        "maxprot": segment.maxprot,
                        "initprot": segment.initprot,
                        "nsects": segment.nsects,
                        "flags": segment.flags,
                        "sections": []
                    }
                    
                    # 添加段的可读保护权限
                    prot_flags = []
                    if segment.initprot & VM_PROT_READ:
                        prot_flags.append('R')
                    if segment.initprot & VM_PROT_WRITE:
                        prot_flags.append('W')
                    if segment.initprot & VM_PROT_EXECUTE:
                        prot_flags.append('X')
                    segment_info["protection"] = ''.join(prot_flags)
                    
                    # 添加节信息
                    for section in segment.sections:
                        section_info = {
                            "sectname": section.sectname.decode('utf-8', errors='replace').rstrip('\x00'),
                            "segname": section.segname.decode('utf-8', errors='replace').rstrip('\x00'),
                            "addr": hex(section.addr),
                            "size": hex(section.size),
                            "offset": hex(section.offset),
                            "align": section.align,
                            "reloff": hex(section.reloff),
                            "nreloc": section.nreloc,
                            "flags": section.flags,
                            "reserved1": section.reserved1,
                            "reserved2": section.reserved2,
                            "reserved3": section.reserved3 if hasattr(section, 'reserved3') else 0
                        }
                        
                        segment_info["sections"].append(section_info)
                    
                    arch_segments.append(segment_info)
                
                segments[arch_index] = arch_segments
                self._update_progress(10 + (arch_index + 1) * 20 / len(self._macho.headers))
                
        except Exception as e:
            self.logger.error(f"获取段信息失败: {e}")
        
        return segments
    
    def get_text_section_data(self, arch_index: int = 0) -> Optional[Tuple[bytes, int]]:
        """
        获取__TEXT.__text节（代码段）的数据
        
        Args:
            arch_index: 架构索引（多架构时使用）
        
        Returns:
            tuple: (数据字节, 虚拟地址)，如果未找到返回None
        """
        if not self._macho or arch_index >= len(self._macho.headers):
            self.logger.error("无效的架构索引或未打开Mach-O文件")
            return None
        
        try:
            self._update_progress(50)
            
            header = self._macho.headers[arch_index]
            
            for segment in header.segments:
                if segment.segname == b'__TEXT':
                    for section in segment.sections:
                        if section.sectname == b'__text':
                            # 读取文件中的数据
                            with open(self._file_path, 'rb') as f:
                                f.seek(section.offset)
                                data = f.read(section.size)
                            
                            self.logger.info(f"成功提取__TEXT.__text节: 大小={format_bytes(len(data))}, 地址={hex(section.addr)}")
                            self._update_progress(70)
                            return data, section.addr
            
            self.logger.warning("未找到__TEXT.__text节")
            return None
            
        except Exception as e:
            self.logger.error(f"提取代码段数据失败: {e}")
            return None
    
    def get_symbols(self) -> Dict[int, List[Dict[str, Any]]]:
        """
        获取符号表信息
        
        Returns:
            dict: 以架构索引为键，符号信息列表为值的字典
        """
        symbols = {}
        
        if not self._macho:
            self.logger.error("未打开Mach-O文件")
            return symbols
        
        try:
            self._update_progress(75)
            
            for arch_index, header in enumerate(self._macho.headers):
                # 查找符号表加载命令
                symtab_command = None
                dysymtab_command = None
                
                for command in header.commands:
                    cmd_type = command[0].cmd
                    if cmd_type == LC_SYMTAB:
                        symtab_command = command[1]
                    elif cmd_type == LC_DYSYMTAB:
                        dysymtab_command = command[1]
                
                arch_symbols = []
                
                if symtab_command:
                    # 读取符号表
                    with open(self._file_path, 'rb') as f:
                        # 读取字符串表
                        f.seek(symtab_command.stroff)
                        strtab = f.read(symtab_command.strsize)
                        
                        # 读取符号表条目
                        f.seek(symtab_command.symoff)
                        for i in range(symtab_command.nsyms):
                            # 读取nlist结构
                            if header.MH_MAGIC == MH_MAGIC_64 or header.MH_MAGIC == MH_CIGAM_64:
                                # 64位Mach-O的nlist结构
                                n_strx = int.from_bytes(f.read(4), byteorder='little')
                                n_type = int.from_bytes(f.read(1), byteorder='little')
                                n_sect = int.from_bytes(f.read(1), byteorder='little')
                                n_desc = int.from_bytes(f.read(2), byteorder='little')
                                n_value = int.from_bytes(f.read(8), byteorder='little')
                            else:
                                # 32位Mach-O的nlist结构
                                n_strx = int.from_bytes(f.read(4), byteorder='little')
                                n_type = int.from_bytes(f.read(1), byteorder='little')
                                n_sect = int.from_bytes(f.read(1), byteorder='little')
                                n_desc = int.from_bytes(f.read(2), byteorder='little')
                                n_value = int.from_bytes(f.read(4), byteorder='little')
                            
                            # 解析符号名称
                            name = ""
                            if n_strx < len(strtab):
                                name_bytes = strtab[n_strx:]
                                null_pos = name_bytes.find(b'\x00')
                                if null_pos >= 0:
                                    name = name_bytes[:null_pos].decode('utf-8', errors='replace')
                                else:
                                    name = name_bytes.decode('utf-8', errors='replace')
                            
                            # 解析符号类型
                            type_flags = []
                            if n_type & N_STAB:
                                type_flags.append('STAB')
                            if n_type & N_PEXT:
                                type_flags.append('PEXT')
                            if n_type & N_TYPE == N_UNDF:
                                type_flags.append('UNDF')
                            elif n_type & N_TYPE == N_ABS:
                                type_flags.append('ABS')
                            elif n_type & N_TYPE == N_SECT:
                                type_flags.append('SECT')
                            elif n_type & N_TYPE == N_PBUD:
                                type_flags.append('PBUD')
                            elif n_type & N_TYPE == N_INDR:
                                type_flags.append('INDR')
                            
                            if n_type & N_EXT:
                                type_flags.append('EXT')
                            
                            symbol_info = {
                                "name": name,
                                "type": ",".join(type_flags),
                                "section": n_sect,
                                "desc": n_desc,
                                "value": hex(n_value) if n_value != 0 else "0"
                            }
                            
                            arch_symbols.append(symbol_info)
                
                symbols[arch_index] = arch_symbols
                self._update_progress(75 + (arch_index + 1) * 20 / len(self._macho.headers))
                
        except Exception as e:
            self.logger.error(f"获取符号表失败: {e}")
        
        return symbols
    
    def get_objective_c_info(self) -> Dict[int, Dict[str, Any]]:
        """
        获取Objective-C相关信息
        
        Returns:
            dict: 以架构索引为键，Objective-C信息为值的字典
        """
        objc_info = {}
        
        if not self._macho:
            self.logger.error("未打开Mach-O文件")
            return objc_info
        
        try:
            self._update_progress(90)
            
            for arch_index, header in enumerate(self._macho.headers):
                info = {
                    "classes": [],
                    "protocols": [],
                    "categories": []
                }
                
                # 查找Objective-C相关的节
                for segment in header.segments:
                    for section in segment.sections:
                        sectname = section.sectname.decode('utf-8', errors='replace').rstrip('\x00')
                        
                        if sectname == '__objc_classlist':
                            info["has_classlist"] = True
                        elif sectname == '__objc_protolist':
                            info["has_protolist"] = True
                        elif sectname == '__objc_catlist':
                            info["has_catlist"] = True
                
                objc_info[arch_index] = info
            
            self._update_progress(95)
            
        except Exception as e:
            self.logger.error(f"获取Objective-C信息失败: {e}")
        
        return objc_info
    
    def analyze(self, file_path: str) -> Dict[str, Any]:
        """
        完整分析Mach-O文件
        
        Args:
            file_path: Mach-O文件路径
        
        Returns:
            dict: 包含完整分析结果的字典
        """
        result = {
            "success": False,
            "file_path": file_path,
            "file_size": os.path.getsize(file_path) if os.path.exists(file_path) else 0,
            "headers": [],
            "segments": {},
            "symbols": {},
            "text_section": None,
            "objc_info": {},
            "message": ""
        }
        
        try:
            self._update_progress(0)
            
            # 打开文件
            if not self.open(file_path):
                result["message"] = "无法打开Mach-O文件"
                return result
            
            # 获取头信息
            result["headers"] = self.get_header_info()
            
            # 获取段信息
            result["segments"] = self.get_segments()
            
            # 获取符号表
            result["symbols"] = self.get_symbols()
            
            # 获取Objective-C信息
            result["objc_info"] = self.get_objective_c_info()
            
            # 提取代码段数据（针对第一个架构）
            text_data = self.get_text_section_data(0)
            if text_data:
                data, addr = text_data
                result["text_section"] = {
                    "address": hex(addr),
                    "size": len(data),
                    "size_formatted": format_bytes(len(data))
                    # 注意：这里不返回实际数据，以避免结果过大
                }
            
            result["success"] = True
            result["message"] = "Mach-O文件分析完成"
            self._update_progress(100)
            
        except Exception as e:
            error_msg = f"分析过程中出错: {str(e)}"
            self.logger.error(error_msg)
            result["message"] = error_msg
        
        return result
    
    def extract_text_section(self, file_path: str, output_path: str, arch_index: int = 0) -> bool:
        """
        提取__TEXT.__text节数据到文件
        
        Args:
            file_path: 源Mach-O文件路径
            output_path: 输出文件路径
            arch_index: 架构索引
        
        Returns:
            bool: 是否提取成功
        """
        try:
            # 打开文件
            if not self.open(file_path):
                return False
            
            # 获取代码段数据
            text_data = self.get_text_section_data(arch_index)
            if not text_data:
                return False
            
            data, addr = text_data
            
            # 写入文件
            with open(output_path, 'wb') as f:
                f.write(data)
            
            self.logger.info(f"成功提取代码段到: {output_path} ({format_bytes(len(data))})")
            return True
            
        except Exception as e:
            self.logger.error(f"提取代码段失败: {e}")
            return False
    
    def _get_architecture_name(self, cpu_type, cpu_subtype):
        """根据CPU类型和子类型获取架构名称"""
        # 处理常见的架构
        if cpu_type == CPU_TYPE_X86_64:
            return 'x86_64'
        elif cpu_type == CPU_TYPE_I386:
            return 'i386'
        elif cpu_type == CPU_TYPE_ARM64:
            if cpu_subtype & CPU_SUBTYPE_ARM64_E == CPU_SUBTYPE_ARM64_E:
                return 'arm64e'
            return 'arm64'
        elif cpu_type == CPU_TYPE_ARM:
            if cpu_subtype == CPU_SUBTYPE_ARM_V7:
                return 'armv7'
            elif cpu_subtype == CPU_SUBTYPE_ARM_V7S:
                return 'armv7s'
            return 'arm'
        else:
            return f'未知架构 (CPU_TYPE: {cpu_type}, CPU_SUBTYPE: {cpu_subtype})'
    
    def _check_for_objc_runtime(self):
        """检查Mach-O文件是否包含Objective-C运行时信息"""
        # 检查常见的Objective-C相关段和节
        for header in self._macho.headers:
            for segment in header.segments:
                if segment.segname == b'__DATA':
                    for section in segment.sections:
                        # Objective-C运行时相关的节
                        if section.sectname in [
                            b'__objc_classlist',
                            b'__objc_classrefs',
                            b'__objc_superrefs',
                            b'__objc_protolist',
                            b'__objc_imageinfo'
                        ]:
                            return True
        return False
    


# 测试代码
if __name__ == "__main__":
    import argparse
    import json
    import logging
    
    parser = argparse.ArgumentParser(description="Mach-O文件解析工具")
    parser.add_argument("file_path", help="Mach-O文件路径")
    parser.add_argument("-o", "--output", help="提取代码段的输出路径")
    parser.add_argument("--json", action="store_true", help="以JSON格式输出分析结果")
    
    args = parser.parse_args()
    
    # 设置日志
    logger = setup_logger(level=logging.INFO)
    
    parser = MachOParser(logger)
    
    if args.output:
        # 提取代码段
        success = parser.extract_text_section(args.file_path, args.output)
        if success:
            print(f"代码段已提取到: {args.output}")
        else:
            print("提取失败")
    else:
        # 完整分析
        def progress_callback(progress):
            print(f"进度: {progress}%")
        
        parser.set_progress_callback(progress_callback)
        result = parser.analyze(args.file_path)
        
        if args.json:
            # 以JSON格式输出
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            # 以可读格式输出
            print(f"分析结果: {'成功' if result['success'] else '失败'}")
            print(f"文件路径: {result['file_path']}")
            print(f"文件大小: {format_bytes(result['file_size'])}")
            
            print("\n头信息:")
            for i, header in enumerate(result['headers']):
                print(f"  架构 {i+1}:")
                print(f"    CPU类型: {header.get('cputype_name', 'Unknown')}")
                print(f"    文件类型: {header.get('filetype_name', 'Unknown')}")
                print(f"    魔术数字: {header['magic']}")
                print(f"    命令数: {header['ncmds']}")
            
            print("\n段信息:")
            for arch_index, arch_segments in result['segments'].items():
                print(f"  架构 {arch_index+1}:")
                for segment in arch_segments:
                    print(f"    段名: {segment['segname']} ({segment['protection']})")
                    print(f"      VM地址: {segment['vmaddr']}, 大小: {segment['vmsize']}")
                    print(f"      文件偏移: {segment['fileoff']}, 大小: {segment['filesize']}")
                    print(f"      节数: {segment['nsects']}")
                    
                    # 只显示前几个节
                    section_count = min(3, len(segment['sections']))
                    for section in segment['sections'][:section_count]:
                        print(f"        节名: {section['sectname']}")
                    
                    if len(segment['sections']) > section_count:
                        print(f"        ... 还有 {len(segment['sections']) - section_count} 个节")
            
            if result['text_section']:
                print("\n代码段信息:")
                print(f"  地址: {result['text_section']['address']}")
                print(f"  大小: {result['text_section']['size_formatted']}")
            
            # 显示符号数量
            for arch_index, arch_symbols in result['symbols'].items():
                print(f"\n架构 {arch_index+1} 的符号数: {len(arch_symbols)}")
                # 只显示前几个符号
                for symbol in arch_symbols[:5]:
                    print(f"  {symbol['name']} - {symbol['type']} - {symbol['value']}")
                if len(arch_symbols) > 5:
                    print(f"  ... 还有 {len(arch_symbols) - 5} 个符号")
            
            print(f"\n消息: {result['message']}")
