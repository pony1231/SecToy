# SecToy 🔧

> 一个网络安全实用工具集，通过实践加深对网络安全基本原理的理解。
> 每个工具都从零开始实现，目的是深入理解背后的原理，而非简单地调用现成库。

---

## 📌 项目简介

这是我进入网络安全领域的学习实践仓库，收录我学习过程中编写的小型安全工具。
所有工具均使用 **Python 标准库**（或极少量依赖）从零实现，代码清晰、注释完整，适合作为网络安全 / 渗透测试入门的学习参考。

> ⚠️ **法律声明**
> 本仓库中的工具仅限用于**已授权**的安全测试与个人学习。
> 未经授权扫描、探测他人系统可能违反《网络安全法》等法律法规，请勿用于非法用途，后果自负。

---

## 🧰 工具列表

| 工具 | 说明 | 状态 |
|------|------|------|
| [端口扫描器](./port-scanner/) | 基于 TCP 连接的简易端口扫描器，支持单端口 / 端口范围 / 组合扫描，自带图形界面 | ✅ 已完成 |
| [子域名爆破器](./subdomain-brute/) | 基于暴力枚举的子域名发现工具，无需字典，可自定义 DNS 与多级前缀深度 | ✅ 已完成 |

---

## 🗂 目录结构

```
SecToy/
├── README.md                    # 本文件（仓库总览）
├── LICENSE                      # MIT 许可证
├── port-scanner/                # ① 端口扫描器
│   ├── main.py                  #    程序入口（启动图形界面）
│   ├── scanner.py               #    核心扫描逻辑（可命令行独立运行）
│   ├── gui.py                   #    tkinter 图形界面
│   └── README.md                #    使用说明
└── subdomain-brute/             # ② 子域名爆破器
    ├── subdomain_brute.py       #    主程序（命令行）
    └── README.md                #    使用说明
```

---

## 🚀 快速上手

各工具的使用方式详见其目录下的 README，这里给出最简用法：

### 端口扫描器

```bash
# 图形界面（无需第三方库）
cd port-scanner
python main.py

# 或命令行直扫本机
python scanner.py 127.0.0.1 1-1000
```

### 子域名爆破器

```bash
# 需要依赖 dnspython
cd subdomain-brute
pip install -r requirements.txt   # 或 pip install dnspython
python subdomain_brute.py example.com
```

---

## 🛠 环境要求

- **Python 3.8+**
- 端口扫描器：仅使用标准库（`socket` / `tkinter` / `concurrent.futures`），**无需任何第三方库**
- 子域名爆破器：依赖 `dnspython>=2.3.0`

---

## 🎯 项目目标

- **学习**：深入理解网络协议、套接字编程、DNS 解析、并发模型等底层原理
- **实践**：将理论知识转化为可运行的代码
- **积累**：为后续更复杂的安全工具开发打下基础

---

## 📄 License

[MIT](./LICENSE) © 2026 Pony
