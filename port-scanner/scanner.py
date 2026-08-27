# -*- coding: utf-8 -*-
"""
scanner.py —— 端口扫描的核心逻辑

"""

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

from socket import getservbyport

COMMON_SERVICES = {
    21: "FTP（文件传输）",
    22: "SSH（远程登录）",
    23: "Telnet（远程登录，明文，不安全）",
    25: "SMTP（发邮件）",
    53: "DNS（域名解析）",
    80: "HTTP（网页服务）",
    110: "POP3（收邮件）",
    135: "Windows RPC",
    139: "NetBIOS",
    143: "IMAP（收邮件）",
    443: "HTTPS（加密网页服务）",
    445: "SMB（Windows 文件共享）",
    1433: "MSSQL（微软数据库）",
    1521: "Oracle 数据库",
    3306: "MySQL（数据库）",
    3389: "RDP（Windows 远程桌面）",
    5432: "PostgreSQL（数据库）",
    6379: "Redis（缓存）",
    8080: "HTTP 代理 / 备用 Web",
    27017: "MongoDB（数据库）",
}


def resolve_host(target):
    """
    把用户输入的“目标”解析成 IP 地址。

    目标可以是：
      - 一串 IP，比如 "8.8.8.8"
      - 一个域名，比如 "example.com"（会通过 DNS 解析成 IP）

    返回 (解析后的IP, 原始目标)。解析失败会抛异常。
    """
    try:
        infos = socket.getaddrinfo(target, None)
        sock_family = socket.AF_INET6 if socket.has_ipv6 else socket.AF_INET
        ipv4 = [i for i in infos if i[0] == socket.AF_INET]
        if ipv4:
            ip = ipv4[0][4][0]
        else:
            v6 = [i for i in infos if i[0] == socket.AF_INET6]
            ip = v6[0][4][0] if v6 else infos[0][4][0]
        return ip, target
    except socket.gaierror:
        raise ValueError(f"无法解析目标主机: {target}")


def scan_one(target_ip, port, timeout=1.0):
    """
    扫描单个端口是否开放。
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)  # 每个端口最多等 timeout 秒
        try:
            sock.connect((target_ip, port))
            open_flag = True
            error = None
        except socket.timeout:
            open_flag = None   
            error = "timeout（超时，可能被防火墙过滤或主机不可达）"
        except ConnectionRefusedError:
            open_flag = False 
            error = None
        except OSError as e:
            open_flag = None
            error = str(e)

    service = None
    if open_flag:
        service = COMMON_SERVICES.get(port)
        if service is None:
            try:
                service = getservbyport(port)
            except OSError:
                service = "未知服务"  

    return {"port": port, "open": open_flag, "service": service, "error": error}


def _parse_port_spec(port_spec):
    """
    把用户写的端口范围字符串解析成一个端口列表。

    支持的写法：
      - "80"             单个端口
      - "1-1000"         范围（含两端）
      - "22,80,443"      用逗号分隔的多个端口/范围
      - "1-100,443,8000-9000"  组合

    返回去重、排序后的端口列表。
    """
    ports = set()
    for part in port_spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            lo, hi = int(lo.strip()), int(hi.strip())
            if lo < 0 or hi > 65535 or lo > hi:
                raise ValueError(f"端口范围无效: {part}")
            ports.update(range(lo, hi + 1))
        else:
            p = int(part.strip())
            if not 0 <= p <= 65535:
                raise ValueError(f"端口号越界(0-65535): {p}")
            ports.add(p)
    return sorted(ports)


def scan_ports(target, port_spec, timeout=1.0, max_workers=200,
               progress_callback=None):
    """
    对外的主入口：并发扫描一批端口。

    参数：
      target           目标（IP 或域名）
      port_spec        端口写法字符串，如 "1-1000" / "22,80,443"
      timeout          单个端口连接超时（秒）
      max_workers      并发线程数（越大越快，但太大可能误报或触发目标告警）
      progress_callback  进度回调函数，形如 on_progress(done, total, port)，
                         供界面刷新进度条用（可选）。

    返回：
      ip               解析出的 IP
      open_ports       开放端口列表 [ {"port":..,"service":..}, ... ]
      all_results      所有扫描结果列表（含关闭/超时的）
    """
    ip, original = resolve_host(target)
    ports = _parse_port_spec(port_spec)

    open_ports = []
    all_results = []
    done = 0
    total = len(ports)
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_map = {executor.submit(scan_one, ip, p, timeout): p
                      for p in ports}
        for future in as_completed(future_map):
            port = future_map[future]
            result = future.result()
            all_results.append(result)
            if result["open"]:
                open_ports.append(
                    {"port": result["port"], "service": result["service"]}
                )
            done += 1
            if progress_callback:
                progress_callback(done, total, port)

    open_ports.sort(key=lambda x: x["port"])
    return ip, open_ports, all_results

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 3:
        print("用法: python scanner.py <目标> <端口范围>")
        print("例:   python scanner.py 127.0.0.1 1-100")
        sys.exit(1)
    ip, opens, _ = scan_ports(sys.argv[1], sys.argv[2])
    print(f"目标 IP: {ip}")
    if opens:
        for p in opens:
            print(f"  [开放] 端口 {p['port']}  -> {p['service']}")
    else:
        print("  （没有发现开放端口）")
