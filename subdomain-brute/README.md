# 子域名爆破工具

> ⚠️ 仅限用于**已授权的**安全测试与学习，请勿对未授权目标使用。

纯 Python 实现的子域名暴力爆破器，功能与设计参考 [subDomainsBrute]，但**不依赖任何字典文件**，通过穷举 `a-z 0-9 -` 组合生成子域名前缀并并发解析。
适用条件：前缀长度小于3

## 环境要求(requirement)
- Python 3.7+
- 依赖：`dnspython>=2.3.0`


## 功能特性
- 纯暴力穷举，无需字典（覆盖长度 1~3 的 `a-z 0-9 -` 前缀组合）
- 支持**单个 / 多个域名**（可用 `-f` 传入域名列表文件）
- **多线程**并发爆破，线程数可调
- 支持自定义 **DNS 服务器列表**（`-w`），自动随机轮换
- DNS 查询失败**自动重试**（`-r`）
- **通配符检测与过滤**：自动探测并过滤 `*.domain` 通配符记录，降低误报
- 支持**多级前缀**爆破（二级、三级…）深度可调
- 结果输出到**终端 + 文件**（默认 `subdomains.txt`）
- 自带中文彩色日志，可选安静模式 / 关闭颜色


### 基本用法
```bash
# 爆破单个域名
python subdomain_brute.py baidu.com

# 爆破多个域名（直接在命令行传入）
python subdomain_brute.py baidu.com example.com
```

### 进阶用法

```bash
# 从文件读取域名列表
python subdomain_brute.py -f domains.txt

# 指定线程数和结果输出文件
python subdomain_brute.py baidu.com -t 100 -o results.txt

# 使用自定义 DNS 服务器（每个 DNS 一行）
python subdomain_brute.py example.com -w dnsservers.txt

# 调高重试次数与超时，提升稳定性
python subdomain_brute.py example.com -r 5 --timeout 8

# 只爆破单层前缀（更快），深度设为 1
python subdomain_brute.py example.com --depth 1

# 安静模式
python subdomain_brute.py example.com -q
```

### 完整参数

| 参数 | 说明 | 默认值 |
|------|------|--------|
| `domain` | 要爆破的域名（可多个） | - |
| `-f, --file` | 域名列表文件（每行一个） | - |
| `-o, --output` | 结果输出文件 | `subdomains.txt` |
| `-t, --threads` | 并发线程数 | `30` |
| `-w, --dns-file` | DNS 服务器列表文件 | 系统默认 DNS |
| `-r, --retries` | 每次查询最大重试次数 | `3` |
| `--timeout` | DNS 查询超时（秒） | `5` |
| `--depth` | 爆破最大前缀深度 | `3` |
| `--label-len` | 前缀标签最大字符数 | `3` |
| `-q, --quiet` | 安静模式，不打印日志 | `False` |
| `--no-color` | 关闭彩色输出 | `False` |

## 输出示例

命令：

```bash
python subdomain_brute.py baidu.com -t 50 --depth 1
```

结果输出到 `subdomains.txt`：

```
www.baidu.com	110.242.68.66,14.215.177.38
m.baidu.com	39.156.66.10,110.242.68.3
map.baidu.com	39.156.66.10,220.181.38.148
```

## 工作原理简析

1. **生成候选**：遍历 `a-z 0-9 -` 所有长度 1~3 的组合（跳过以 `-` 开头/结尾的非法标签），叠加在目标域名前缀上生成完整候选域名。
2. **通配符探测**：随机生成一个不存在的子域名（如 `dsh-wildcard-123456.domain`）解析，若命中则记录基础 IP 集合。
3. **并发解析**：多线程调用 `dns.resolver` 解析每个候选的 A 记录，失败自动重试，DNS 随机轮换。
4. **过滤与输出**：过滤与通配符基础 IP 一致的命中，最终将真实子域名写入文件。

> 注意：标签长度和深度都是指数级增长的。`--label-len 3`（默认）对单层前缀约 4 万候选，`--label-len 4` 会到数百万级别且非常耗时，一般不建议超过 3。

## 与 subDomainsBrute 的差异

| 对比项 | subDomainsBrute | 本工具 |
|--------|-----------------|--------|
| 字典 | 依赖内置字典 | 纯暴力穷举，无需字典 |
| 多级前缀 | 有限 | `--depth` 可调 |
| 通配符过滤 | 有 | 有（自动探测 + 过滤） |
| DNS 自定义 | 有 | 有（随机轮换 + 重试） |
| 依赖 | dnspython | dnspython |

## 项目结构

```
subdomain_brute/
├── subdomain_brute.py   # 主程序
└── README.md            # 本文档
```

