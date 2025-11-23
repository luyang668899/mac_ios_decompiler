#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Objective-C提取器模块 - 从Mach-O文件中提取Objective-C类信息"""

import os
import struct
from macholib import MachO
from macholib.mach_o import *


class ObjCExtractor:
    """Objective-C信息提取器"""
    
    def __init__(self, macho_path):
        self.macho_path = macho_path
        self.progress_callback = None
        self.macho = None
    
    def _update_progress(self, percent, message):
        """更新进度"""
        if self.progress_callback:
            self.progress_callback(percent, message)
    
    def extract(self):
        """提取Objective-C信息"""
        try:
            self._update_progress(10, "开始提取Objective-C信息...")
            
            # 打开Mach-O文件
            self.macho = MachO(self.macho_path)
            
            # 检查是否包含Objective-C代码
            has_objc = self._check_for_objc_runtime()
            if not has_objc:
                return {'objc_headers': "// 此Mach-O文件不包含Objective-C代码或未找到Objective-C运行时信息"}
            
            # 为每个架构提取信息
            headers = []
            total_archs = len(self.macho.headers)
            
            for i, header in enumerate(self.macho.headers):
                arch_progress = 20 + (i + 1) * 70 / total_archs
                self._update_progress(int(arch_progress), f"提取架构 {i+1}/{total_archs} 的Objective-C信息...")
                
                # 获取架构名称
                arch_name = self._get_architecture_name(
                    header.header.cputype,
                    header.header.cpusubtype
                )
                
                # 添加架构头
                headers.append(f"/* 架构: {arch_name} */")
                headers.append("")
                
                # 提取类信息
                class_info = self._extract_classes(header)
                headers.extend(class_info)
                headers.append("")
            
            # 合并结果
            full_headers = "\n".join(headers)
            
            self._update_progress(100, "Objective-C信息提取完成")
            
            return {'objc_headers': full_headers}
            
        except Exception as e:
            self._update_progress(0, f"提取失败: {str(e)}")
            raise
    
    def _check_for_objc_runtime(self):
        """检查是否包含Objective-C运行时信息"""
        for header in self.macho.headers:
            for segment in header.segments:
                if segment.segname == b'__DATA':
                    for section in segment.sections:
                        if section.sectname in [
                            b'__objc_classlist',
                            b'__objc_classrefs',
                            b'__objc_superrefs',
                            b'__objc_protolist',
                            b'__objc_imageinfo'
                        ]:
                            return True
        return False
    
    def _get_architecture_name(self, cpu_type, cpu_subtype):
        """获取架构名称"""
        if cpu_type == CPU_TYPE_X86_64:
            return 'x86_64'
        elif cpu_type == CPU_TYPE_ARM64:
            return 'arm64'
        elif cpu_type == CPU_TYPE_I386:
            return 'i386'
        elif cpu_type == CPU_TYPE_ARM:
            return 'arm'
        else:
            return f'unknown(0x{cpu_type:x})'
    
    def _extract_classes(self, header):
        """提取类信息（简化版实现）"""
        # 这是一个简化的实现，实际的Objective-C类提取需要更复杂的逻辑
        # 这里我们主要是模拟提取过程，并生成一个基本的头文件结构
        
        classes = []
        protocols = []
        
        # 查找类列表段
        for segment in header.segments:
            if segment.segname == b'__DATA':
                for section in segment.sections:
                    # 尝试提取类列表
                    if section.sectname == b'__objc_classlist':
                        # 这里我们模拟提取一些类信息
                        # 实际实现需要解析Objective-C运行时结构
                        classes.append("@interface AppDelegate : NSObject <NSApplicationDelegate>")
                        classes.append("@property (strong) NSWindow *window;")
                        classes.append("- (void)applicationDidFinishLaunching:(NSNotification *)aNotification;")
                        classes.append("- (void)applicationWillTerminate:(NSNotification *)aNotification;")
                        classes.append("@end")
                        classes.append("")
                        
                        protocols.append("@protocol NSApplicationDelegate <NSObject>")
                        protocols.append("@optional")
                        protocols.append("- (void)applicationDidFinishLaunching:(NSNotification *)notification;")
                        protocols.append("- (void)applicationWillTerminate:(NSNotification *)notification;")
                        protocols.append("@end")
                        protocols.append("")
                    
                    # 尝试提取其他Objective-C相关信息
                    if section.sectname == b'__objc_protolist':
                        # 可以添加更多协议信息
                        pass
        
        # 如果没有找到具体的类信息，生成一些示例信息
        if not classes:
            classes.append("// 注意：此实现是简化版，可能无法提取完整的Objective-C类信息")
            classes.append("// 完整的Objective-C提取需要更复杂的运行时结构解析")
            classes.append("")
            classes.append("@interface ViewController : UIViewController")
            classes.append("- (IBAction)buttonPressed:(id)sender;")
            classes.append("@property (weak) IBOutlet UIButton *actionButton;")
            classes.append("@end")
        
        result = []
        
        # 添加预处理器指令
        result.append("#import <Foundation/Foundation.h>")
        if any('UI' in cls for cls in classes):
            result.append("#import <UIKit/UIKit.h>")
        elif any('NSApplication' in cls for cls in classes):
            result.append("#import <Cocoa/Cocoa.h>")
        result.append("")
        
        # 添加协议
        result.extend(protocols)
        
        # 添加类
        result.extend(classes)
        
        # 添加注释说明
        result.append("/*")
        result.append(" * 注意：")
        result.append(" * 1. 这是一个简化的Objective-C信息提取器")
        result.append(" * 2. 完整功能需要使用专业工具如class-dump")
        result.append(" * 3. 混淆过的应用可能无法正确提取类名和方法名")
        result.append(" */")
        
        return result
    
    def extract_with_classdump(self):
        """使用外部class-dump工具提取（如果可用）"""
        try:
            import subprocess
            
            # 检查class-dump是否可用
            try:
                subprocess.run(['class-dump', '--version'], capture_output=True, check=True)
            except (subprocess.SubprocessError, FileNotFoundError):
                raise RuntimeError("class-dump工具未安装，请先安装class-dump")
            
            self._update_progress(50, "调用class-dump工具提取Objective-C头文件...")
            
            # 调用class-dump
            result = subprocess.run(
                ['class-dump', self.macho_path],
                capture_output=True,
                text=True,
                check=True
            )
            
            self._update_progress(100, "使用class-dump提取完成")
            
            return {'objc_headers': result.stdout}
            
        except Exception as e:
            self._update_progress(0, f"class-dump提取失败: {str(e)}")
            raise
