#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
macOS .app拆包模块
用于提取macOS应用包中的Mach-O可执行文件
"""

import os
import sys
import shutil
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any

# 添加项目根目录到Python路径
sys.path.append(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from src.utils.helpers import (
    ensure_directory, get_app_name_from_path, validate_macho_file,
    get_temp_dir, is_macho_file, setup_logger
)


class MacOSUnpacker:
    """
    macOS应用拆包器
    负责解析.app包并提取其中的Mach-O可执行文件
    """
    
    def __init__(self, logger=None):
        """
        初始化拆包器
        
        Args:
            logger: 日志记录器，如果为None则创建新的
        """
        self.logger = logger if logger else setup_logger()
        self._current_progress = 0
        self._progress_callback = None
        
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
    
    def is_valid_app_bundle(self, app_path: str) -> bool:
        """
        检查是否为有效的.app包
        
        Args:
            app_path: .app包路径
        
        Returns:
            bool: 是否为有效.app包
        """
        if not os.path.isdir(app_path):
            self.logger.error(f"路径不是目录: {app_path}")
            return False
        
        if not app_path.endswith('.app'):
            self.logger.warning(f"路径不是.app后缀: {app_path}")
            
        # 检查Contents目录是否存在
        contents_path = os.path.join(app_path, 'Contents')
        if not os.path.isdir(contents_path):
            self.logger.error(f"缺少Contents目录: {contents_path}")
            return False
        
        # 检查Info.plist是否存在
        info_plist_path = os.path.join(contents_path, 'Info.plist')
        if not os.path.isfile(info_plist_path):
            self.logger.warning(f"缺少Info.plist文件: {info_plist_path}")
            # Info.plist可能不存在于某些特殊应用中，不强制要求
        
        return True
    
    def find_executable_in_app(self, app_path: str) -> Optional[str]:
        """
        在.app包中查找主可执行文件
        
        Args:
            app_path: .app包路径
        
        Returns:
            str: 找到的可执行文件路径，如果未找到返回None
        """
        self._update_progress(10)
        
        # 获取应用名称
        app_name = get_app_name_from_path(app_path)
        self.logger.info(f"开始在应用包中查找可执行文件: {app_name}")
        
        # 构建MacOS目录路径
        macos_dir = os.path.join(app_path, 'Contents', 'MacOS')
        
        if not os.path.isdir(macos_dir):
            self.logger.error(f"MacOS目录不存在: {macos_dir}")
            return None
        
        self._update_progress(30)
        
        # 尝试查找与应用同名的可执行文件（这是最常见的情况）
        expected_executable = os.path.join(macos_dir, app_name)
        if os.path.isfile(expected_executable) and os.access(expected_executable, os.X_OK):
            self.logger.info(f"找到与应用同名的可执行文件: {expected_executable}")
            self._update_progress(50)
            return expected_executable
        
        # 查找所有可执行文件
        executable_files = []
        for file_name in os.listdir(macos_dir):
            file_path = os.path.join(macos_dir, file_name)
            
            # 跳过目录
            if os.path.isdir(file_path):
                continue
            
            # 检查是否可执行
            if os.access(file_path, os.X_OK):
                executable_files.append((file_path, os.path.getsize(file_path)))
        
        self._update_progress(70)
        
        # 如果找到可执行文件，按大小排序并返回最大的（通常是主可执行文件）
        if executable_files:
            # 按文件大小降序排序
            executable_files.sort(key=lambda x: x[1], reverse=True)
            main_executable = executable_files[0][0]
            self.logger.info(f"找到可执行文件: {main_executable}")
            self._update_progress(90)
            return main_executable
        
        # 尝试查找Mach-O文件（即使不可执行）
        for file_name in os.listdir(macos_dir):
            file_path = os.path.join(macos_dir, file_name)
            
            if os.path.isfile(file_path) and is_macho_file(file_path):
                self.logger.info(f"找到Mach-O文件: {file_path}")
                self._update_progress(90)
                return file_path
        
        self.logger.error("未找到可执行文件或Mach-O文件")
        return None
    
    def unpack_app(self, app_path: str, output_dir: Optional[str] = None) -> Dict[str, Any]:
        """
        拆包.app文件并提取Mach-O可执行文件
        
        Args:
            app_path: .app包路径
            output_dir: 输出目录，如果为None则使用默认输出目录
        
        Returns:
            dict: 包含拆包结果的字典
                {
                    "success": bool,  # 是否成功
                    "executable_path": str,  # 可执行文件路径
                    "temp_dir": str,  # 临时目录
                    "message": str  # 消息描述
                }
        """
        result = {
            "success": False,
            "executable_path": None,
            "temp_dir": None,
            "message": ""
        }
        
        try:
            # 检查.app包是否有效
            if not self.is_valid_app_bundle(app_path):
                result["message"] = f"无效的.app包: {app_path}"
                return result
            
            self._update_progress(0)
            
            # 获取应用名称
            app_name = get_app_name_from_path(app_path)
            
            # 获取临时目录
            temp_dir = get_temp_dir(app_name)
            result["temp_dir"] = temp_dir
            
            # 查找可执行文件
            executable_path = self.find_executable_in_app(app_path)
            
            if not executable_path:
                result["message"] = "未找到可执行文件"
                return result
            
            # 验证找到的文件是否为有效的Mach-O文件
            validation = validate_macho_file(executable_path)
            if not validation["valid"]:
                result["message"] = validation["message"]
                return result
            
            self.logger.info(f"验证通过: {validation['message']}")
            
            # 如果指定了输出目录，复制文件到输出目录
            if output_dir:
                ensure_directory(output_dir)
                output_path = os.path.join(output_dir, os.path.basename(executable_path))
                shutil.copy2(executable_path, output_path)
                result["executable_path"] = output_path
                self.logger.info(f"可执行文件已复制到: {output_path}")
            else:
                result["executable_path"] = executable_path
            
            result["success"] = True
            result["message"] = f"成功提取Mach-O可执行文件"
            self._update_progress(100)
            
        except Exception as e:
            error_msg = f"拆包过程中出错: {str(e)}"
            self.logger.error(error_msg)
            result["message"] = error_msg
        
        return result
    
    def get_app_info(self, app_path: str) -> Dict[str, Any]:
        """
        获取.app包的基本信息
        
        Args:
            app_path: .app包路径
        
        Returns:
            dict: 应用信息字典
        """
        info = {
            "path": app_path,
            "name": get_app_name_from_path(app_path),
            "valid": False,
            "contents": {},
            "error": None
        }
        
        try:
            if not self.is_valid_app_bundle(app_path):
                info["error"] = "无效的.app包"
                return info
            
            info["valid"] = True
            
            # 检查Contents目录结构
            contents_path = os.path.join(app_path, 'Contents')
            
            # 获取Contents下的主要目录
            standard_dirs = ['MacOS', 'Resources', 'Frameworks', 'PlugIns', 'SharedFrameworks']
            for dir_name in standard_dirs:
                dir_path = os.path.join(contents_path, dir_name)
                if os.path.isdir(dir_path):
                    # 统计目录中的文件数
                    file_count = sum(len(files) for _, _, files in os.walk(dir_path))
                    info["contents"][dir_name] = {
                        "exists": True,
                        "path": dir_path,
                        "file_count": file_count
                    }
                else:
                    info["contents"][dir_name] = {
                        "exists": False,
                        "path": dir_path,
                        "file_count": 0
                    }
            
            # 检查Info.plist
            info_plist_path = os.path.join(contents_path, 'Info.plist')
            info["has_info_plist"] = os.path.isfile(info_plist_path)
            
            # 尝试查找可执行文件
            executable_path = self.find_executable_in_app(app_path)
            if executable_path:
                info["executable"] = {
                    "path": executable_path,
                    "size": os.path.getsize(executable_path),
                    "is_macho": is_macho_file(executable_path)
                }
        
        except Exception as e:
            self.logger.error(f"获取应用信息失败: {e}")
            info["error"] = str(e)
        
        return info


# 测试代码
if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description="macOS .app包拆包工具")
    parser.add_argument("app_path", help=".app包路径")
    parser.add_argument("-o", "--output", help="输出目录")
    parser.add_argument("--info", action="store_true", help="只显示应用信息")
    
    args = parser.parse_args()
    
    # 设置日志
    logger = setup_logger(level=logging.INFO)
    
    unpacker = MacOSUnpacker(logger)
    
    if args.info:
        # 只显示信息
        info = unpacker.get_app_info(args.app_path)
        print(f"应用名称: {info['name']}")
        print(f"是否有效: {info['valid']}")
        print(f"包含Info.plist: {info.get('has_info_plist', False)}")
        print("\nContents目录结构:")
        for dir_name, dir_info in info['contents'].items():
            print(f"  {dir_name}: {dir_info['exists']} (文件数: {dir_info['file_count']})")
        
        if 'executable' in info:
            print(f"\n可执行文件:")
            print(f"  路径: {info['executable']['path']}")
            print(f"  大小: {info['executable']['size']} 字节")
            print(f"  是Mach-O: {info['executable']['is_macho']}")
        
        if info['error']:
            print(f"\n错误: {info['error']}")
    else:
        # 执行拆包
        def progress_callback(progress):
            print(f"进度: {progress}%")
        
        unpacker.set_progress_callback(progress_callback)
        result = unpacker.unpack_app(args.app_path, args.output)
        
        if result['success']:
            print(f"成功! 可执行文件: {result['executable_path']}")
        else:
            print(f"失败: {result['message']}")
