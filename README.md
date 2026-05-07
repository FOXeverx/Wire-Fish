# Wirefish — 网络数据包捕获与分析系统

基于 Qt 6 和 Npcap 的网络数据包捕获与分析工具，功能类似 Wireshark，支持实时抓包、离线 PCAP 文件分析、多协议深度解析以及实时统计图表展示。

## 功能特性

- **实时抓包**：基于 Npcap 从指定网卡捕获网络数据包
- **离线分析**：支持加载 PCAP/PCAPNG 文件，采用索引 + 按需解析策略，大文件秒开
- **多协议深度解析**：递归解析引擎，覆盖 L2~L7 共 22+ 种协议
- **实时统计图表**：IPv6 占比趋势折线图、各协议数量柱状图
- **包过滤**：按源 IP、目的 IP、协议类型筛选数据包
- **十六进制查看**：选中数据包即可查看原始字节的 hex dump
- **PCAP 导出**：抓包数据自动写入磁盘，支持 1GB / 1 小时自动轮转
- **多线程流水线**：抓包 → 解析 → GUI 三阶段流水线，高效低延迟

## 技术栈

| 类别 | 技术 |
|------|------|
| 语言 | C++17/20 |
| GUI 框架 | Qt 6.9 (Widgets / Charts / Concurrent) |
| 构建系统 | CMake 3.19+ + Ninja |
| 抓包引擎 | Npcap SDK (Windows) |
| 平台 | Windows x64 |

## 项目结构

```
SRC/
├── main.cpp                  # 应用程序入口
├── mainwindow.h/cpp          # 主窗口 UI
├── statswindow.h/cpp         # 统计图表窗口
├── interface.h/cpp           # 网卡管理 & 全局资源
├── capture.h/cpp             # 抓包线程
├── parser.h/cpp              # 解析线程 & 协议初始化
├── protocol_parser.h         # 协议解析器基类
├── protocol_registry.h/cpp   # 解析器注册表 & 递归解析引擎
├── packet.h                  # 数据包数据结构
├── packet_pool.h             # 对象池（Packet 预分配）
├── threadsafe_queue.h        # 线程安全队列模板
├── pcap_loader.h/cpp         # 离线 PCAP 文件加载
├── pcap_indexer.h/cpp        # PCAP 索引（按需解析）
├── fast_summary_parser.h/cpp # 快速摘要解析器（仅 L2~L4）
├── full_packet_parser.h/cpp  # 完整包解析器封装
├── parse_main_thread.h       # 主线程解析辅助
├── protocolhead/             # 协议解析器头文件（23 个）
│   ├── ethernet_parser.h
│   ├── ipv4_parser.h / ipv6_parser.h
│   ├── tcp_parser.h / udp_parser.h
│   ├── arp_parser.h / icmp_parser.h / icmpv6_parser.h
│   ├── dns_parser.h / http_parser.h / ftp_parser.h
│   ├── smtp_parser.h / pop3_parser.h / imap_parser.h
│   ├── ssh_parser.h / snmp_parser.h
│   ├── sctp_parser.h / dccp_parser.h / igmp_parser.h
│   ├── ppp_parser.h / wifi80211_parser.h
│   ├── vlan8021q_parser.h / qinq_parser.h
│   └── dot1x_parser.h
└── protocolscore/            # 协议解析器实现
    └── （与 protocolhead 对应的 .cpp 文件）
```

## 构建指南

### 前置依赖

1. **Windows 10/11 x64**
2. **Qt 6.9+**（建议 MSVC 2022 64-bit 版本）
3. **Npcap SDK** 安装在 `C:\Program Files\Npcap SDK`（或修改 `CMakeLists.txt` 中的路径）
4. **CMake 3.19+**
5. **Ninja** 构建工具
6. **MSVC 2022** 或 MinGW 64-bit 编译器

### 构建步骤

```powershell
# 克隆项目
git clone <repo-url>
cd <project-root>

# 创建构建目录
New-Item -ItemType Directory -Path BIN -Force

# 配置（根据实际 Qt 安装路径调整 CMAKE_PREFIX_PATH）
cmake -G "Ninja" -DCMAKE_PREFIX_PATH="C:/Qt/6.9.0/msvc2022_64" -S SRC -B BIN

# 构建
cmake --build BIN
```

构建完成后，可执行文件为 `BIN/network1.exe`。

## 使用说明

### 实时抓包

1. 启动 `network1.exe`
2. 在下拉列表中选择要监听的网卡，点击 **选择网卡**
3. 点击 **开始抓包**，开始捕获网络数据包
4. 数据包实时显示在表格中（最多保留 10000 行）
5. 点击任一数据包行，左侧显示协议解析树，右侧显示原始十六进制数据
6. 可使用源 IP、目的 IP、协议类型进行过滤
7. 点击 **停止抓包** 结束捕获

### 离线分析

1. 点击 **打开 PCAP 文件**
2. 选择 `.pcap` 或 `.pcapng` 文件
3. 文件通过索引快速加载，点击行时按需进行完整协议解析

### 查看统计

点击 **查看统计** 按钮，打开统计窗口：
- **折线图**：最近 24 小时的 IPv6 占比趋势
- **柱状图**：各协议（IPv4、IPv6、TCP、UDP、ARP、DNS）的实时计数

### 导出数据

- 抓包期间数据自动保存为 PCAP 文件，单文件超过 1GB 或超过 1 小时自动轮转到新文件

## 架构概览

```
[Npcap/WinPcap]                 [PCAP文件]
      │                              │
      ▼                              ▼
capture_thread_func()        pcap_indexer_build()
  (capture.cpp)                (pcap_indexer.cpp)
      │                              │
      ▼                              ▼
  g_cap_queue ──────► parser_thread_func() ──► g_gui_queue
 (原始 Packet)          (parser.cpp)           (ParsedPacket)
                              │                      │
                              ▼                      ▼
                     ProtocolRegistry      MainWindow::onTimerUpdate()
                     (递归解析引擎)            (每 50ms 刷新)
                              │                      │
                              ▼                      ▼
                      ProtocolStats          QTableView + 详情面板
                      (原子计数器)                  │
                              │                     ▼
                              ▼           StatsWindow 统计图表
                      StatsWindow            (每 2s 采样)
```

### 核心组件

| 组件 | 说明 |
|------|------|
| `capture_thread_func` | 调用 `pcap_next_ex()` 循环抓包，从对象池获取 Packet 对象 |
| `parser_thread_func` | 从队列批量读取原始包，调用 `ProtocolRegistry` 递归解析 |
| `ProtocolRegistry` | 单例模式，管理所有协议解析器，支持 L2/L3/L4 递归链式解析 |
| `ProtocolParser` | 所有解析器的抽象基类，提供 `can_parse` / `parse_layer` 接口 |
| `PacketPool` | 预分配 4096 个 Packet 的对象池，降低高频抓包时的内存分配开销 |
| `PacketFilterProxy` | `QSortFilterProxyModel` 子类，按 IP / 协议筛选表格显示 |
| `PCAPIndexer` | 构建 PCAP 文件索引，仅存储摘要信息，按需触发完整解析 |

## 支持的协议

| 层级 | 协议 |
|------|------|
| L2 | Ethernet, WiFi (802.11), VLAN (802.1Q), QinQ, PPP |
| L3 | IPv4, IPv6, ARP, ICMP, ICMPv6, IGMP |
| L4 | TCP, UDP, SCTP, DCCP |
| L5~L7 | DNS, HTTP/HTTPS, FTP, SMTP, POP3, IMAP, SSH, SNMP, 802.1X |

