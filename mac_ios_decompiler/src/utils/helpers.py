#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""辅助工具模块"""

import os
import sys
import platform
import subprocess
import logging
from pathlib import Path


def get_platform_info():
    """
    获取当前操作系统平台信息
    
    Returns:
        str: 平台信息描述
    """
    system = platform.system()
    arch = platform.machine()
    
    if system == 'Darwin':
        version = platform.mac_ver()[0]
        return f"macOS {version} ({arch})"
    elif system == 'Windows':
        version = platform.win32_ver()[0]
        return f"Windows {version} ({arch})"
    elif system == 'Linux':
        version = platform.linux_distribution()[0] if hasattr(platform, 'linux_distribution') else "Linux"
        return f"{version} ({arch})"
    else:
        return f"{system} ({arch})"


def ensure_directory(directory_path):
    """
    确保目录存在，如果不存在则创建
    
    Args:
        directory_path: 目录路径
    """
    Path(directory_path).mkdir(parents=True, exist_ok=True)


def get_file_extension(file_path):
    """
    获取文件扩展名
    
    Args:
        file_path: 文件路径
    
    Returns:
        str: 文件扩展名（不含点号）
    """
    return os.path.splitext(file_path)[1].lower().lstrip('.')


def is_macho_file(file_path):
    """
    判断是否为Mach-O文件
    
    Args:
        file_path: 文件路径
    
    Returns:
        bool: 是否为Mach-O文件
    """
    try:
        with open(file_path, 'rb') as f:
            # 读取文件头
            header = f.read(4)
            # Mach-O文件的魔数
            magic_numbers = [
                b'\xce\xfa\xed\xfe',  # 32位Mach-O
                b'\xcf\xfa\xed\xfe',  # 64位Mach-O
                b'\xca\xfe\xba\xbe'   # Universal Binary (FAT)
            ]
            return header in magic_numbers
    except Exception:
        return False


def get_macho_arch(file_path):
    """
    获取Mach-O文件的架构信息
    
    Args:
        file_path: 文件路径
    
    Returns:
        list: 架构列表
    """
    try:
        # 使用otool命令获取架构信息
        result = subprocess.run(
            ['otool', '-arch', 'all', '-l', file_path],
            capture_output=True,
            text=True
        )
        
        # 解析输出
        architectures = set()
        output = result.stdout
        
        # 简单的解析方式，查找CPU_TYPE相关信息
        if 'CPU_TYPE_X86_64' in output:
            architectures.add('x86_64')
        if 'CPU_TYPE_ARM64' in output:
            architectures.add('arm64')
        if 'CPU_TYPE_I386' in output:
            architectures.add('i386')
        if 'CPU_TYPE_ARM' in output:
            architectures.add('arm')
        
        return list(architectures) if architectures else ['unknown']
    except Exception:
        return ['unknown']


def setup_logger(log_file=None, level=logging.INFO):
    """
    设置日志记录器
    
    Args:
        log_file: 日志文件路径
        level: 日志级别
    
    Returns:
        logging.Logger: 日志记录器实例
    """
    logger = logging.getLogger('mac_ios_decompiler')
    logger.setLevel(level)
    
    # 清除现有的处理器
    logger.handlers.clear()
    
    # 创建控制台处理器
    console_handler = logging.StreamHandler()
    console_handler.setLevel(level)
    
    # 创建文件处理器（如果指定了日志文件）
    handlers = [console_handler]
    if log_file:
        ensure_directory(os.path.dirname(log_file))
        file_handler = logging.FileHandler(log_file)
        file_handler.setLevel(level)
        handlers.append(file_handler)
    
    # 设置日志格式
    formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
    for handler in handlers:
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    
    return logger


def safe_open_file(file_path, mode='r', encoding='utf-8'):
    """
    安全地打开文件，确保目录存在
    
    Args:
        file_path: 文件路径
        mode: 打开模式
        encoding: 编码
    
    Returns:
        file object: 文件对象
    """
    directory = os.path.dirname(file_path)
    if directory and not os.path.exists(directory):
        ensure_directory(directory)
    
    return open(file_path, mode, encoding=encoding)


def run_command(command, cwd=None, timeout=300):
    """
    运行系统命令
    
    Args:
        command: 命令字符串或列表
        cwd: 工作目录
        timeout: 超时时间（秒）
    
    Returns:
        tuple: (返回码, 标准输出, 标准错误)
    """
    try:
        process = subprocess.Popen(
            command,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            shell=isinstance(command, str)
        )
        
        stdout, stderr = process.communicate(timeout=timeout)
        return process.returncode, stdout, stderr
    except Exception as e:
        return -1, "", str(e)


def get_app_name_from_path(app_path):
    """
    从应用路径获取应用名称
    
    Args:
        app_path: 应用路径
    
    Returns:
        str: 应用名称
    """
    if app_path.endswith('.app'):
        return os.path.basename(app_path)[:-4]  # 去掉.app后缀
    elif app_path.endswith('.ipa'):
        return os.path.basename(app_path)[:-4]  # 去掉.ipa后缀
    else:
        return os.path.basename(app_path)


def format_bytes(bytes_count):
    """
    格式化字节数为人类可读的格式
    
    Args:
        bytes_count: 字节数
    
    Returns:
        str: 格式化后的字符串
    """
    for unit in ['B', 'KB', 'MB', 'GB']:
        if bytes_count < 1024.0:
            return f"{bytes_count:.2f} {unit}"
        bytes_count /= 1024.0
    return f"{bytes_count:.2f} TB"


def validate_macho_file(file_path):
    """
    验证Mach-O文件是否有效
    
    Args:
        file_path: 文件路径
    
    Returns:
        dict: 验证结果 {"valid": bool, "message": str}
    """
    if not os.path.exists(file_path):
        return {"valid": False, "message": "文件不存在"}
    
    if not os.path.isfile(file_path):
        return {"valid": False, "message": "路径不是文件"}
    
    if not is_macho_file(file_path):
        return {"valid": False, "message": "不是有效的Mach-O文件"}
    
    # 检查文件大小
    file_size = os.path.getsize(file_path)
    if file_size == 0:
        return {"valid": False, "message": "文件大小为0"}
    
    return {"valid": True, "message": f"有效的Mach-O文件，大小: {format_bytes(file_size)}"}


def get_temp_dir(app_name=None):
    """
    获取临时目录
    
    Args:
        app_name: 应用名称（用于创建子目录）
    
    Returns:
        str: 临时目录路径
    """
    temp_base = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), 'temp')
    ensure_directory(temp_base)
    
    if app_name:
        temp_dir = os.path.join(temp_base, app_name)
        ensure_directory(temp_dir)
        return temp_dir
    
    return temp_base


def clear_temp_files(app_name=None):
    """
    清理临时文件
    
    Args:
        app_name: 应用名称（如果指定，只清理对应应用的临时文件）
    """
    import shutil
    
    try:
        if app_name:
            temp_dir = get_temp_dir(app_name)
            if os.path.exists(temp_dir):
                shutil.rmtree(temp_dir)
        else:
            temp_base = get_temp_dir()
            if os.path.exists(temp_base):
                shutil.rmtree(temp_base)
                ensure_directory(temp_base)
    except Exception:
        pass  # 忽略清理错误


def get_output_dir(app_name=None):
    """
    获取输出目录
    
    Args:
        app_name: 应用名称（用于创建子目录）
    
    Returns:
        str: 输出目录路径
    """
    output_base = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), 'output')
    ensure_directory(output_base)
    
    if app_name:
        output_dir = os.path.join(output_base, app_name)
        ensure_directory(output_dir)
        return output_dir
    
    return output_base
