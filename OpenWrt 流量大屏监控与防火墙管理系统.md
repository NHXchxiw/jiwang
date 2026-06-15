# OpenWrt 流量大屏监控与防火墙管理系统

本项目是一个基于 OpenWrt 平台的轻量级网络流量实时监控与可视化防火墙规则管理系统。系统由 C 语言底层抓包模块、Python/Flask 后端 API 模块以及前端数据大屏组成。

## 1. 项目目录结构

```text
├── traffic_monitor.c       # C 语言底层抓包源码（使用 libpcap）
├── sever.py                # Python Flask 后端服务器（处理 API 及防火墙下发）
└── templates/              # 前端网页大屏目录
    └── index.html          # 大屏可视化与防火墙控制前端界面（ECharts 渲染）
```

## 2. 编译与部署指南

### 2.1 底层抓包程序交叉编译（WSL/Linux 开发机）

由于 OpenWrt 目标机通常缺少编译环境，需在开发机上使用官方 SDK 进行**纯静态交叉编译**，确保生成的可执行文件零依赖。

Bash

```
# 1. 导入 SDK 工具链环境变量（请根据实际路径调整）
export PATH=$PATH:$HOME/openwrt-sdk-24.10.0-x86-64_gcc-13.3.0_musl.Linux-x86_64/staging_dir/toolchain-x86_64_gcc-13.3.0_musl/bin
export STAGING_DIR=$HOME/openwrt-sdk-24.10.0-x86-64_gcc-13.3.0_musl.Linux-x86_64/staging_dir

# 2. 静态编译命令（直接引用 SDK 内部的 libpcap.a 静态库）
x86_64-openwrt-linux-musl-gcc traffic_monitor.c -o traffic_monitor_static -static \
  -I$STAGING_DIR/target-x86_64_musl/usr/include \
  -L$STAGING_DIR/target-x86_64_musl/usr/lib \
  -lpcap -lpthread
```

> 💡 **提示**：若交叉编译时提示缺少 netlink 相关符号，请在命令末尾补上 `-lnl-tiny` 重新编译。

### 2.2 部署到 OpenWrt

将编译好的二进制文件 `traffic_monitor_static`、后端脚本 `sever.py` 以及 `templates` 文件夹一同上传至 OpenWrt 路由器的同一目录下（例如 `/mnt/share/`）。

## 3. 启动与运行

在 OpenWrt 终端内执行以下步骤启动整套系统：

### 3.1 运行底层抓包程序

底层程序需要指定监听的网卡接口（通常为 LAN 侧网桥 `br-lan`），并放入后台运行：

Bash

```
cd /mnt/share
./traffic_monitor_static br-lan &
```

> ⚠️ **注意**：启动后控制台若弹出 `device br-lan entered promiscuous mode` 属于内核正常日志，此时终端控制权已交还，直接按下 **回车键 (Enter)** 即可恢复正常的命令提示符输入。

### 3.2 运行 Python Web 后端

确保已安装 `flask` 等依赖，随后启动 Web 服务：

Bash

```
python3 sever.py
```

### 3.3 访问大屏

在同局域网的宿主机（Windows）浏览器中输入以下地址即可打开控制大屏：

Plaintext

```
http://<OpenWrt_IP>:8080
```

## 4. 常见问题 (FAQ)

### Q1: 网页提示“配置防火墙失败”，后端控制台报错 `FileNotFoundError: ... 'iptables'`？

- **原因**：新版 OpenWrt（如 22.03 及 24.10+）默认移除了传统的 `iptables` 命令，全面改用 `nftables` 架构，导致 Python 脚本调用命令扑空。

- **解决方法**：在 OpenWrt 终端执行以下命令安装兼容层，并手动建立快捷软链接：

  Bash

  ```
  opkg update
  opkg install iptables-nft
  ln -s /usr/sbin/iptables-nft /usr/sbin/iptables
  ```

### Q2: 运行底层程序时提示 `Error loading shared library libpcap.so.1` 或一堆 `symbol not found`？

- **原因**：程序在开发机编译时使用了动态链接，而 OpenWrt 目标机上缺少对应的动态链接库或版本不匹配。
- **解决方法**：请严格按照 **2.1 节** 的编译指南，在编译命令末尾加上 `-static` 参数进行纯静态编译，强行将依赖整合进二进制文件中。

### Q3: 导入环境变量时提示 `Command 'xport' not found`？

- **原因**：手误将 Linux 系统命令 `export` 错打成了 `xport`。
- **解决方法**：重新检查并输入正确的命令：`export PATH=$PATH:...`。

### Q4: 网页大屏能打开，但流量折线图几乎在底部“躺平”不怎么动？

- **原因**：当前主机的网络流量没有实际经过虚拟机的 `br-lan` 网卡（宿主机网关未指向 OpenWrt），图表上仅有网页和后端每秒高频交互的几百字节微量数据。
- **高负载测试方法**：
  - **方法 A**：在 Windows 终端使用大包进行长 Ping 轰炸：`ping <OpenWrt_IP> -l 65000 -t`。
  - **方法 B**：在 OpenWrt 内部直接下载大文件制造 WAN/LAN 侧真实吞吐：`wget -O /dev/null http://speedtest.tele2.net/100MB.zip`。

### Q5: 如何安全测试防火墙的拦截与解除功能？

- **安全警告**：**请勿**使用 `TCP` 协议或 `8080` 端口去封锁当前正在通信的 Windows IP，否则规则生效瞬间你会把自己锁在网页外面。
- **标准测试流程**：
  1. 在网页端添加规则：协议选择 `icmp`，源 IP 填入你的 Windows 电脑 IP，目的端口留空，动作选择 `DROP`。
  2. 在 Windows 终端运行 `ping <OpenWrt_IP> -t`，可观察到正常的连接会**瞬间切断**，全部变为“请求超时”。
  3. 在网页上点击“删除”该规则，Windows 终端的 Ping 应该在 1 秒内**瞬间恢复通畅**。