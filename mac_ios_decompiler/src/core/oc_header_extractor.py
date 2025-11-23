#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Objective-C头文件提取模块"""

import os
import subprocess
import tempfile
import logging
from typing import List, Dict, Optional
from src.utils.helpers import run_command, is_macho_file

logger = logging.getLogger(__name__)


class OCHeaderExtractor:
    """Objective-C头文件提取器类"""
    
    def __init__(self, macho_file: str):
        """
        初始化提取器
        
        Args:
            macho_file: Mach-O文件路径
        """
        self.macho_file = os.path.abspath(macho_file)
        self.class_dump_tool = self._find_class_dump()
        self.extracted_headers: Dict[str, str] = {}
        
    def _find_class_dump(self) -> Optional[str]:
        """
        查找class-dump工具
        
        Returns:
            class-dump工具路径，如果未找到返回None
        """
        # 检查常见路径
        common_paths = [
            '/usr/local/bin/class-dump',
            '/opt/homebrew/bin/class-dump',
            os.path.join(os.path.expanduser('~'), 'bin', 'class-dump')
        ]
        
        for path in common_paths:
            if os.path.exists(path) and os.access(path, os.X_OK):
                return path
        
        # 使用which命令查找
        try:
            result = subprocess.run(['which', 'class-dump'], 
                                   capture_output=True, text=True, check=False)
            if result.returncode == 0:
                return result.stdout.strip()
        except Exception as e:
            logger.warning(f"查找class-dump失败: {e}")
        
        logger.warning("未找到class-dump工具，请安装: brew install class-dump 或 从官网下载")
        return None
    
    def validate_file(self) -> bool:
        """
        验证Mach-O文件
        
        Returns:
            文件是否有效
        """
        if not os.path.exists(self.macho_file):
            logger.error(f"文件不存在: {self.macho_file}")
            return False
        
        if not is_macho_file(self.macho_file):
            logger.error(f"不是有效的Mach-O文件: {self.macho_file}")
            return False
        
        return True
    
    def extract_headers(self, output_dir: Optional[str] = None) -> bool:
        """
        提取Objective-C头文件
        
        Args:
            output_dir: 输出目录，如果为None则使用临时目录
            
        Returns:
            是否提取成功
        """
        # 验证文件
        if not self.validate_file():
            return False
        
        # 检查class-dump工具
        if not self.class_dump_tool:
            # 尝试使用内置方法提取基本信息
            return self._extract_basic_oc_info()
        
        # 创建输出目录
        if output_dir is None:
            temp_dir = tempfile.mkdtemp()
            use_temp = True
        else:
            temp_dir = output_dir
            use_temp = False
            os.makedirs(temp_dir, exist_ok=True)
        
        try:
            # 运行class-dump
            command = [self.class_dump_tool, self.macho_file, '-o', temp_dir]
            result = run_command(command)
            
            if result['returncode'] != 0:
                logger.error(f"class-dump失败: {result['stderr']}")
                return False
            
            # 读取提取的头文件
            for root, _, files in os.walk(temp_dir):
                for file in files:
                    if file.endswith('.h'):
                        file_path = os.path.join(root, file)
                        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                            header_name = os.path.basename(file)
                            self.extracted_headers[header_name] = f.read()
            
            logger.info(f"成功提取 {len(self.extracted_headers)} 个Objective-C头文件")
            return True
            
        except Exception as e:
            logger.error(f"提取头文件时出错: {e}")
            return False
        finally:
            # 清理临时目录
            if use_temp and os.path.exists(temp_dir):
                import shutil
                shutil.rmtree(temp_dir, ignore_errors=True)
    
    def _extract_basic_oc_info(self) -> bool:
        """
        使用内置方法提取基本的Objective-C信息
        (当class-dump不可用时的备选方案)
        
        Returns:
            是否提取成功
        """
        try:
            # 使用macholib提取Objective-C相关段信息
            from macholib.MachO import MachO
            from macholib import mach_o
            
            macho = MachO(self.macho_file)
            has_objc = False
            
            for header in macho.headers:
                for segment in header.segments:
                    # 查找Objective-C相关段
                    if segment.segname in (b'__DATA', b'__DATA_CONST'):
                        for section in segment.sections:
                            # 检查常见的Objective-C段名
                            if section.sectname.startswith(b'__objc_'):
                                has_objc = True
                                break
            
            if has_objc:
                # 创建一个基本的信息头文件
                basic_info = f"/*\n * 基本Objective-C信息\n * 从 {os.path.basename(self.macho_file)} 提取\n */\n\n"
                basic_info += "/*\n * 注意: 此信息仅表明文件包含Objective-C代码\n"
                basic_info += " * 请安装class-dump工具获取完整的类信息\n */\n"
                
                self.extracted_headers['BasicInfo.h'] = basic_info
                logger.info("检测到Objective-C代码，但需要class-dump获取完整信息")
                return True
            else:
                logger.warning("未检测到Objective-C代码")
                return False
                
        except Exception as e:
            logger.error(f"内置提取方法失败: {e}")
            return False
    
    def get_header_files(self) -> Dict[str, str]:
        """
        获取提取的头文件
        
        Returns:
            头文件名到内容的映射
        """
        return self.extracted_headers
    
    def get_combined_headers(self) -> str:
        """
        获取所有头文件的组合内容
        
        Returns:
            组合后的头文件内容
        """
        combined = """
/*
 * Objective-C头文件汇总
 * 从Mach-O文件提取
 */

"""
        
        for header_name, content in sorted(self.extracted_headers.items()):
            combined += f"\n/* ========== {header_name} ========== */\n\n"
            combined += content
            combined += "\n\n"
        
        return combined
    
    def save_headers_to_dir(self, output_dir: str) -> bool:
        """
        保存头文件到指定目录
        
        Args:
            output_dir: 输出目录
            
        Returns:
            是否保存成功
        """
        try:
            os.makedirs(output_dir, exist_ok=True)
            
            for header_name, content in self.extracted_headers.items():
                file_path = os.path.join(output_dir, header_name)
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write(content)
            
            logger.info(f"已保存 {len(self.extracted_headers)} 个头文件到 {output_dir}")
            return True
            
        except Exception as e:
            logger.error(f"保存头文件失败: {e}")
            return False


# 测试代码
if __name__ == "__main__":
    import sys
    
    if len(sys.argv) > 1:
        macho_path = sys.argv[1]
        extractor = OCHeaderExtractor(macho_path)
        
        # 设置日志级别
        logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
        
        print(f"尝试从 {macho_path} 提取Objective-C头文件...")
        
        if extractor.extract_headers():
            print(f"成功提取 {len(extractor.get_header_files())} 个头文件")
            
            # 打印前几个头文件的信息
            for i, (header_name, _) in enumerate(extractor.get_header_files().items()[:3]):
                print(f"  {i+1}. {header_name}")
            
            # 保存头文件
            output_dir = 'extracted_headers'
            if extractor.save_headers_to_dir(output_dir):
                print(f"头文件已保存到: {output_dir}")
        else:
            print("提取失败")
    else:
        print("用法: python oc_header_extractor.py <macho_file_path>")
