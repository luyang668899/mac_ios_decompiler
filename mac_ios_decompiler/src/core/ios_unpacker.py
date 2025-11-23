#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
iOS .ipa拆包模块
用于解压.ipa文件并提取其中的Mach-O可执行文件
"""

import os
import sys
import zipfile
import shutil
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any

# 添加项目根目录到Python路径
sys.path.append(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from src.utils.helpers import (
    ensure_directory, get_app_name_from_path, validate_macho_file,
    get_temp_dir, is_macho_file, setup_logger
)
from src.core.macos_unpacker import MacOSUnpacker


class iOSUnpacker:
    """
    iOS应用拆包器
    负责解压.ipa文件并提取其中的Mach-O可执行文件
    
    注意：仅支持未加密的.ipa文件（通常是自己开发的未上架App Store的应用）
    上架App Store的应用会被FairPlay加密，需要先脱壳才能分析
    """
    
    def __init__(self, logger=None):
        """
        初始化iOS拆包器
        
        Args:
            logger: 日志记录器，如果为None则创建新的
        """
        self.logger = logger if logger else setup_logger()
        self._current_progress = 0
        self._progress_callback = None
        self._macos_unpacker = MacOSUnpacker(logger)  # 复用macOS拆包器来处理.app部分
    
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
    
    def is_valid_ipa(self, ipa_path: str) -> bool:
        """
        检查是否为有效的.ipa文件
        
        Args:
            ipa_path: .ipa文件路径
        
        Returns:
            bool: 是否为有效.ipa文件
        """
        if not os.path.isfile(ipa_path):
            self.logger.error(f"路径不是文件: {ipa_path}")
            return False
        
        if not ipa_path.endswith('.ipa'):
            self.logger.warning(f"路径不是.ipa后缀: {ipa_path}")
        
        # 检查是否为有效的ZIP文件
        if not zipfile.is_zipfile(ipa_path):
            self.logger.error(f"不是有效的ZIP文件（.ipa本质是ZIP）: {ipa_path}")
            return False
        
        return True
    
    def extract_ipa(self, ipa_path: str, extract_dir: str) -> bool:
        """
        解压.ipa文件
        
        Args:
            ipa_path: .ipa文件路径
            extract_dir: 解压目录
        
        Returns:
            bool: 是否解压成功
        """
        self._update_progress(10)
        
        try:
            self.logger.info(f"开始解压.ipa文件: {ipa_path}")
            
            with zipfile.ZipFile(ipa_path, 'r') as zip_ref:
                # 获取ZIP内文件列表
                zip_contents = zip_ref.namelist()
                
                # 检查是否包含Payload目录
                has_payload = any(name.startswith('Payload/') for name in zip_contents)
                if not has_payload:
                    self.logger.error("ZIP文件不包含Payload目录，可能不是有效的.ipa文件")
                    return False
                
                # 解压文件
                zip_ref.extractall(extract_dir)
                self.logger.info(f"成功解压到目录: {extract_dir}")
            
            self._update_progress(40)
            return True
            
        except zipfile.BadZipFile as e:
            self.logger.error(f"ZIP文件损坏: {e}")
            return False
        except Exception as e:
            self.logger.error(f"解压失败: {e}")
            return False
    
    def find_app_in_payload(self, payload_dir: str) -> Optional[str]:
        """
        在Payload目录中查找.app包
        
        Args:
            payload_dir: Payload目录路径
        
        Returns:
            str: 找到的.app包路径，如果未找到返回None
        """
        try:
            if not os.path.isdir(payload_dir):
                self.logger.error(f"Payload目录不存在: {payload_dir}")
                return None
            
            # 列出Payload目录中的所有内容
            items = os.listdir(payload_dir)
            
            # 查找.app目录
            app_bundles = [item for item in items if item.endswith('.app')]
            
            if not app_bundles:
                self.logger.error("Payload目录中未找到.app包")
                return None
            
            # 如果找到多个.app包，返回第一个
            app_path = os.path.join(payload_dir, app_bundles[0])
            self.logger.info(f"找到.app包: {app_path}")
            
            self._update_progress(50)
            return app_path
            
        except Exception as e:
            self.logger.error(f"查找.app包失败: {e}")
            return None
    
    def unpack_ipa(self, ipa_path: str, output_dir: Optional[str] = None) -> Dict[str, Any]:
        """
        拆包.ipa文件并提取Mach-O可执行文件
        
        Args:
            ipa_path: .ipa文件路径
            output_dir: 输出目录，如果为None则使用默认输出目录
        
        Returns:
            dict: 包含拆包结果的字典
                {
                    "success": bool,  # 是否成功
                    "executable_path": str,  # 可执行文件路径
                    "app_path": str,  # 解压后的.app路径
                    "temp_dir": str,  # 临时目录
                    "message": str,  # 消息描述
                    "is_encrypted": bool  # 是否可能加密（简单检测）
                }
        """
        result = {
            "success": False,
            "executable_path": None,
            "app_path": None,
            "temp_dir": None,
            "message": "",
            "is_encrypted": False
        }
        
        try:
            # 检查.ipa文件是否有效
            if not self.is_valid_ipa(ipa_path):
                result["message"] = f"无效的.ipa文件: {ipa_path}"
                return result
            
            self._update_progress(0)
            
            # 获取应用名称
            app_name = get_app_name_from_path(ipa_path)
            
            # 获取临时目录
            temp_dir = get_temp_dir(app_name)
            result["temp_dir"] = temp_dir
            
            # 解压.ipa文件
            if not self.extract_ipa(ipa_path, temp_dir):
                result["message"] = "解压.ipa文件失败"
                return result
            
            # 查找Payload目录中的.app包
            payload_dir = os.path.join(temp_dir, 'Payload')
            app_path = self.find_app_in_payload(payload_dir)
            
            if not app_path:
                result["message"] = "未找到.app包"
                return result
            
            result["app_path"] = app_path
            
            # 设置macOS拆包器的进度回调（将进度映射到50%-90%范围）
            def macos_progress_callback(progress):
                # 将macOS拆包进度(0-100)映射到整体进度的50%-90%范围
                mapped_progress = 50 + (progress * 0.4)
                self._update_progress(int(mapped_progress))
            
            self._macos_unpacker.set_progress_callback(macos_progress_callback)
            
            # 使用macOS拆包器提取Mach-O文件
            macos_result = self._macos_unpacker.unpack_app(app_path, output_dir)
            
            if not macos_result["success"]:
                result["message"] = f"提取Mach-O文件失败: {macos_result['message']}"
                return result
            
            result["executable_path"] = macos_result["executable_path"]
            
            # 简单检测是否可能加密（实际的加密检测比较复杂，这里只是一个基本检查）
            result["is_encrypted"] = self._check_encryption(macos_result["executable_path"])
            
            if result["is_encrypted"]:
                self.logger.warning("⚠️  检测到文件可能已加密。只有未加密的应用才能进行反汇编。")
                self.logger.warning("   上架App Store的应用会被FairPlay加密，需要先脱壳。")
                result["message"] = "⚠️  文件可能已加密，分析结果可能不准确"
            else:
                result["message"] = "成功提取Mach-O可执行文件"
            
            result["success"] = True
            self._update_progress(100)
            
        except Exception as e:
            error_msg = f"拆包过程中出错: {str(e)}"
            self.logger.error(error_msg)
            result["message"] = error_msg
        
        return result
    
    def _check_encryption(self, macho_path: str) -> bool:
        """
        简单检测Mach-O文件是否可能加密
        
        注意：这只是一个基本检查，不能100%准确。
        真正的加密检测需要分析cryptid字段。
        
        Args:
            macho_path: Mach-O文件路径
        
        Returns:
            bool: 是否可能加密
        """
        try:
            # 使用otool命令检查cryptid字段（需要在macOS上运行）
            import subprocess
            
            result = subprocess.run(
                ['otool', '-l', macho_path],
                capture_output=True,
                text=True
            )
            
            output = result.stdout
            
            # 查找cryptid字段
            lines = output.split('\n')
            for i, line in enumerate(lines):
                if 'LC_ENCRYPTION_INFO' in line or 'LC_ENCRYPTION_INFO_64' in line:
                    # 找到加密信息加载命令，检查cryptid值
                    for j in range(i, min(i + 10, len(lines))):
                        if 'cryptid' in lines[j]:
                            # cryptid为1表示已加密，为0表示未加密
                            parts = lines[j].split(':')
                            if len(parts) > 1:
                                cryptid = parts[1].strip()
                                if cryptid == '1':
                                    return True
            
            return False
            
        except Exception as e:
            self.logger.warning(f"加密检测失败: {e}")
            # 如果检测失败，返回False，不影响后续处理
            return False
    
    def get_ipa_info(self, ipa_path: str) -> Dict[str, Any]:
        """
        获取.ipa文件的基本信息
        
        Args:
            ipa_path: .ipa文件路径
        
        Returns:
            dict: IPA信息字典
        """
        info = {
            "path": ipa_path,
            "name": get_app_name_from_path(ipa_path),
            "valid": False,
            "size": os.path.getsize(ipa_path) if os.path.exists(ipa_path) else 0,
            "app_bundle": None,
            "error": None
        }
        
        try:
            if not self.is_valid_ipa(ipa_path):
                info["error"] = "无效的.ipa文件"
                return info
            
            info["valid"] = True
            
            # 临时解压以获取更多信息
            temp_dir = get_temp_dir(f"temp_ipa_info_{info['name']}")
            
            if not self.extract_ipa(ipa_path, temp_dir):
                info["error"] = "解压失败，无法获取详细信息"
                return info
            
            # 查找.app包
            payload_dir = os.path.join(temp_dir, 'Payload')
            app_path = self.find_app_in_payload(payload_dir)
            
            if app_path:
                # 使用macOS拆包器获取.app信息
                app_info = self._macos_unpacker.get_app_info(app_path)
                info["app_bundle"] = app_info
            
            # 清理临时文件
            shutil.rmtree(temp_dir)
            
        except Exception as e:
            self.logger.error(f"获取IPA信息失败: {e}")
            info["error"] = str(e)
        
        return info


# 测试代码
if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description="iOS .ipa包拆包工具")
    parser.add_argument("ipa_path", help=".ipa文件路径")
    parser.add_argument("-o", "--output", help="输出目录")
    parser.add_argument("--info", action="store_true", help="只显示IPA信息")
    
    args = parser.parse_args()
    
    # 设置日志
    logger = setup_logger(level=logging.INFO)
    
    unpacker = iOSUnpacker(logger)
    
    if args.info:
        # 只显示信息
        info = unpacker.get_ipa_info(args.ipa_path)
        print(f"IPA名称: {info['name']}")
        print(f"是否有效: {info['valid']}")
        print(f"文件大小: {info['size']} 字节")
        
        if info['app_bundle']:
            app_info = info['app_bundle']
            print(f"\nApp Bundle信息:")
            print(f"  名称: {app_info['name']}")
            print(f"  路径: {app_info['path']}")
            print(f"  包含Info.plist: {app_info.get('has_info_plist', False)}")
            
            if 'executable' in app_info:
                print(f"\n可执行文件:")
                print(f"  路径: {app_info['executable']['path']}")
                print(f"  大小: {app_info['executable']['size']} 字节")
                print(f"  是Mach-O: {app_info['executable']['is_macho']}")
        
        if info['error']:
            print(f"\n错误: {info['error']}")
    else:
        # 执行拆包
        def progress_callback(progress):
            print(f"进度: {progress}%")
        
        unpacker.set_progress_callback(progress_callback)
        result = unpacker.unpack_ipa(args.ipa_path, args.output)
        
        print(f"成功: {result['success']}")
        print(f"消息: {result['message']}")
        
        if result['success']:
            print(f"可执行文件: {result['executable_path']}")
            print(f"是否加密: {result['is_encrypted']}")
        
        # 注意: 临时目录会在程序退出时保留，方便调试
        if result['temp_dir']:
            print(f"临时目录: {result['temp_dir']}")
