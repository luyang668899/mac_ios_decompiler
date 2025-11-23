#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""拆包模块 - 负责从.app和.ipa文件中提取Mach-O文件"""

import os
import shutil
import zipfile
import tempfile


class MacAppUnpacker:
    """macOS .app文件拆包器"""
    
    def __init__(self, app_path):
        self.app_path = app_path
        self.progress_callback = None
    
    def _update_progress(self, percent, message):
        """更新进度"""
        if self.progress_callback:
            self.progress_callback(percent, message)
    
    def extract_macho(self):
        """提取Mach-O文件"""
        try:
            self._update_progress(10, "开始解析.app包...")
            
            # 检查是否为.app目录
            if not os.path.isdir(self.app_path) or not self.app_path.endswith('.app'):
                raise ValueError("无效的.app文件路径")
            
            # 构建Contents/MacOS路径
            app_name = os.path.basename(self.app_path).replace('.app', '')
            macos_dir = os.path.join(self.app_path, 'Contents', 'MacOS')
            
            self._update_progress(30, f"查找{macos_dir}目录...")
            
            # 检查MacOS目录是否存在
            if not os.path.exists(macos_dir):
                raise ValueError("无法找到Contents/MacOS目录")
            
            # 查找可执行文件（通常与应用名相同，无后缀）
            self._update_progress(50, "查找Mach-O可执行文件...")
            
            # 优先查找与应用名相同的文件
            macho_path = os.path.join(macos_dir, app_name)
            if os.path.isfile(macho_path) and os.access(macho_path, os.X_OK):
                self._update_progress(100, "Mach-O文件提取成功")
                return {'macho_path': macho_path}
            
            # 如果找不到，遍历目录查找所有可执行文件
            executable_files = []
            for file in os.listdir(macos_dir):
                file_path = os.path.join(macos_dir, file)
                if os.path.isfile(file_path) and os.access(file_path, os.X_OK):
                    executable_files.append(file_path)
            
            if not executable_files:
                raise ValueError("无法找到可执行文件")
            elif len(executable_files) == 1:
                self._update_progress(100, "Mach-O文件提取成功")
                return {'macho_path': executable_files[0]}
            else:
                # 如果有多个可执行文件，返回第一个
                self._update_progress(100, "找到多个可执行文件，返回第一个")
                return {'macho_path': executable_files[0]}
                
        except Exception as e:
            self._update_progress(0, f"提取失败: {str(e)}")
            raise


class iOSIpaUnpacker:
    """iOS .ipa文件拆包器"""
    
    def __init__(self, ipa_path):
        self.ipa_path = ipa_path
        self.progress_callback = None
        self.temp_dir = None
    
    def _update_progress(self, percent, message):
        """更新进度"""
        if self.progress_callback:
            self.progress_callback(percent, message)
    
    def _cleanup(self):
        """清理临时文件"""
        if self.temp_dir and os.path.exists(self.temp_dir):
            try:
                shutil.rmtree(self.temp_dir)
            except:
                pass
    
    def extract_macho(self):
        """提取Mach-O文件"""
        try:
            self._update_progress(10, "开始解析.ipa包...")
            
            # 检查是否为.ipa文件
            if not os.path.isfile(self.ipa_path) or not self.ipa_path.endswith('.ipa'):
                raise ValueError("无效的.ipa文件路径")
            
            # 创建临时目录
            self.temp_dir = tempfile.mkdtemp()
            
            # 解压IPA文件
            self._update_progress(30, "解压IPA文件...")
            
            with zipfile.ZipFile(self.ipa_path, 'r') as zip_ref:
                zip_ref.extractall(self.temp_dir)
            
            # 查找Payload目录
            payload_dir = os.path.join(self.temp_dir, 'Payload')
            
            if not os.path.exists(payload_dir):
                raise ValueError("无法找到Payload目录")
            
            # 查找.app目录
            self._update_progress(50, "查找.app目录...")
            
            app_dirs = []
            for item in os.listdir(payload_dir):
                item_path = os.path.join(payload_dir, item)
                if os.path.isdir(item_path) and item.endswith('.app'):
                    app_dirs.append(item_path)
            
            if not app_dirs:
                raise ValueError("无法找到.app目录")
            elif len(app_dirs) > 1:
                raise ValueError("找到多个.app目录")
            
            app_path = app_dirs[0]
            app_name = os.path.basename(app_path).replace('.app', '')
            
            # 在.app目录中查找Mach-O文件（通常与应用名相同，无后缀）
            self._update_progress(70, "查找Mach-O可执行文件...")
            
            macho_path = os.path.join(app_path, app_name)
            if os.path.isfile(macho_path):
                # 复制到临时目录作为输出
                output_path = os.path.join(self.temp_dir, app_name)
                shutil.copy2(macho_path, output_path)
                
                self._update_progress(100, "Mach-O文件提取成功")
                return {'macho_path': output_path}
            else:
                # 如果找不到，遍历.app目录
                for file in os.listdir(app_path):
                    file_path = os.path.join(app_path, file)
                    if os.path.isfile(file_path) and not file.endswith('.') and '.' not in file:
                        output_path = os.path.join(self.temp_dir, file)
                        shutil.copy2(file_path, output_path)
                        
                        self._update_progress(100, "Mach-O文件提取成功")
                        return {'macho_path': output_path}
                
                raise ValueError("无法找到Mach-O可执行文件")
                
        except Exception as e:
            self._update_progress(0, f"提取失败: {str(e)}")
            self._cleanup()
            raise
        
    def __del__(self):
        """析构函数，清理临时文件"""
        self._cleanup()
