# MacOS/iOS 反编译工具

这是一款用于macOS和iOS平台的反编译工具，专注于提取和分析Mach-O可执行文件，支持反汇编和Objective-C头文件提取功能。

## 功能特点

### macOS支持
- 自动解析.app应用包，提取Mach-O可执行文件
- 使用macholib解析Mach-O文件结构
- 提取代码段和符号表信息
- 支持x86_64和ARM64架构的反汇编
- 提取Objective-C类、方法和属性信息

### iOS支持
- 解析.ipa安装包（仅支持未加密的开发者应用）
- 提取iOS应用中的Mach-O文件
- ARM64架构的反汇编支持

### 可视化界面
- 基于PyQt5的现代化GUI
- 支持文件浏览和拖放操作
- 多标签页结果显示
- 可自定义的设置选项

## 安装要求

### 系统要求
- macOS 10.14+ 或 支持Python 3.8+的Linux系统
- Python 3.8 或更高版本

### Python依赖

```bash
pip install -r requirements.txt
```

主要依赖包括：
- PyQt5: 界面开发
- macholib: Mach-O文件解析
- capstone: 反汇编引擎

### 可选依赖
- class-dump: 用于提取Objective-C头文件（强烈推荐）
  
  macOS安装方法：
  ```bash
  brew install class-dump
  ```

## 使用方法

### 启动应用

```bash
python src/main.py
```

### 基本操作流程

#### macOS应用反编译
1. 点击「文件」菜单 → 「打开macOS应用」或直接拖放.app文件到窗口
2. 工具会自动提取Mach-O文件并解析基本信息
3. 点击「反汇编」按钮开始反汇编过程
4. 点击「提取OC头文件」获取Objective-C类信息
5. 在结果查看器中浏览反汇编代码和头文件

#### iOS应用反编译
1. 点击「文件」菜单 → 「打开iOS应用」或直接拖放.ipa文件到窗口
2. 工具会自动解压并提取.app包中的Mach-O文件
3. 后续操作同macOS应用反编译

### 设置选项

在「设置」对话框中可以自定义：

- **界面设置**：字体大小、主题
- **反编译设置**：最大反汇编行数、是否显示地址和原始字节
- **输出设置**：输出目录、自动保存选项

## 项目结构

```
mac_ios_decompiler/
├── src/                  # 源代码目录
│   ├── core/             # 核心功能模块
│   │   ├── macos_unpacker.py       # macOS应用拆包器
│   │   ├── ios_unpacker.py         # iOS应用拆包器
│   │   ├── macho_parser.py         # Mach-O文件解析器
│   │   ├── disassembler.py         # 反汇编引擎
│   │   └── oc_header_extractor.py  # Objective-C头文件提取器
│   ├── ui/               # 用户界面模块
│   │   ├── main_window.py        # 主窗口
│   │   ├── result_viewer.py      # 结果查看器
│   │   └── settings_dialog.py    # 设置对话框
│   ├── utils/            # 工具函数
│   │   └── helpers.py    # 辅助函数
│   └── main.py           # 应用入口
├── requirements.txt      # 依赖列表
├── LICENSE               # 许可证
└── README.md             # 项目文档
```

## 技术说明

### Mach-O文件解析
使用macholib库解析苹果平台的可执行文件格式，提取头信息、段信息和符号表。

### 反汇编实现
通过Capstone引擎将机器码转换为可读的汇编代码，支持x86_64和ARM64架构。

### Objective-C信息提取
优先使用class-dump工具提取完整的Objective-C类信息，当工具不可用时提供基本的检测功能。

## 限制说明

1. **iOS应用限制**：仅支持未加密的开发者应用，上架App Store的应用通常会被FairPlay加密保护
2. **Swift支持有限**：主要支持Objective-C代码分析，Swift代码由于其复杂性和优化，还原效果有限
3. **符号信息**：如果应用经过混淆或去除了符号表，部分函数名和变量名可能无法还原

## 法律与伦理

本工具仅用于学习和分析自己开发的应用程序。使用本工具分析他人的商业应用可能违反相关法律法规和软件许可协议。请确保您的使用行为符合法律规定和道德准则。

## 常见问题

### Q: 无法提取Objective-C头文件
A: 请确保正确安装了class-dump工具。在macOS上可以通过Homebrew安装：`brew install class-dump`

### Q: iOS应用反编译失败
A: 检查您的.ipa文件是否为未加密的开发者版本。上架App Store的应用通常有FairPlay加密保护。

### Q: 反汇编结果不完整
A: 可以在设置中调整「最大反汇编行数」限制。

## 开发与贡献

欢迎提交Issue和Pull Request来帮助改进这个项目。

## 许可证

MIT License