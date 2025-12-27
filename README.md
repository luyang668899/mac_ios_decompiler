mac_ios_decompiler

一款面向macOS/iOS平台的轻量级软件反编译辅助工具，可快速解析Mach-O二进制、IPA安装包的核心结构与代码逻辑，简化逆向分析流程。

功能特性

• 解析iOS IPA包的文件结构，提取资源与二进制文件

• 反编译macOS Mach-O格式文件，生成伪代码与汇编指令

• 自动识别目标文件的架构（arm64/x86_64）与编译信息

• 导出反编译结果为JSON/文本格式，便于二次分析

环境要求

• 操作系统：macOS 10.15+（Catalina及以上）

• 基础依赖：Python 3.9+、Xcode Command Line Tools

• 逆向工具：Frida 16.0+、frida-tools（可选，用于动态插桩）

• Python库依赖：biplist、macholib、capstone

安装步骤

1. 克隆仓库到本地
git clone https://github.com/luyang668899/mac_ios_decompiler.git
cd mac_ios_decompiler
2. 安装Python依赖
pip3 install biplist macholib capstone frida-tools
3. 安装Xcode命令行工具（若未安装）
xcode-select --install
使用方法

1. 解析iOS IPA安装包
# 基本用法：指定IPA路径与输出目录
python3 main.py --ipa ./test_app.ipa --output ./ipa_decompile_result
2. 反编译macOS Mach-O文件
# 基本用法：指定Mach-O文件与架构
python3 main.py --macho ./test_mac_app --arch arm64 --output ./macho_decompile_result
3. 核心参数说明
参数 作用 必选/可选 示例 
--ipa 指定iOS IPA包的本地路径 二选一 --ipa ./demo.ipa 
--macho 指定macOS Mach-O文件路径 二选一 --macho ./demo.app/Contents/MacOS/demo 
--output 反编译结果输出目录 必选 --output ./result 
--arch 指定目标架构（arm64/x86_64） 可选 --arch x86_64 
--json 以JSON格式导出结果 可选 --json 

注意事项

1. 本工具仅用于技术研究与学习，严禁用于商业软件的逆向破解或非法用途，遵守《计算机软件保护条例》。

2. 若IPA包经过加密加壳（如FairPlay），需先使用脱壳工具（如Clutch/frida-ios-dump）处理后再解析。

3. 对macOS签名的应用，可先执行codesign --remove-signature移除签名后再反编译。

4. 复杂二进制文件的反编译结果可能存在偏差，建议结合IDA Pro/Hopper等专业工具验证。

问题反馈

使用中遇到异常可在仓库Issues板块提交问题，需附带：

• 执行命令与报错日志

• 目标文件的类型（IPA/Mach-O）与系统版本
