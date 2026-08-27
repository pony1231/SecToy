#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
subdomain_brute.py —— 纯 Python 子域名暴力爆破器

功能特性：
  * 暴力穷举子域名前缀（a-z 0-9 -），而非依赖字典
  * 支持单个 / 多个域名（-f 读取域名列表文件）
  * 多线程并发爆破，可自定义线程数
  * 可自定义 DNS 服务器列表（-w 读取文件，每行一个 DNS）
  * DNS 查询失败自动重试（-r 重试次数）
  * 通配符（*）解析结果自动过滤，降低误报
  * 结果输出到文件（-o）与终端

用法示例：
  python subdomain_brute.py baidu.com
  python subdomain_brute.py -f domains.txt -t 100 -o results.txt
  python subdomain_brute.py example.com -w dnsservers.txt -r 3
"""

import argparse
import itertools
import os
import random
import string
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import dns.resolver
    import dns.exception
except ImportError:  
    sys.exit(
        "缺少必需依赖 dnspython，请先安装：\n"
        "    pip install -r requirements.txt"
    )

CHARSET = string.ascii_lowercase + string.digits + "-"
DEFAULT_THREADS = 30
DEFAULT_RETRIES = 3
DEFAULT_TIMEOUT = 5.0
DEFAULT_MAX_DEPTH = 3         
DEFAULT_RESULTS_FILE = "subdomains.txt"

WILDCARD_HINTS = ("*", "*.", "any", "wildcard")

class Logger:
    """带线程锁的彩色（可选）日志输出。"""

    def __init__(self, quiet: bool = False, no_color: bool = False):
        self._lock = threading.Lock()
        self.quiet = quiet
        self.use_color = not no_color and sys.stdout.isatty()

    def _color(self, text: str, code: str) -> str:
        if not self.use_color:
            return text
        return f"\033[{code}m{text}\033[0m"

    def info(self, msg: str) -> None:
        if not self.quiet:
            with self._lock:
                print(self._color(msg, "0"))

    def success(self, msg: str) -> None:
        if not self.quiet:
            with self._lock:
                print(self._color(msg, "32"))

    def warn(self, msg: str) -> None:
        if not self.quiet:
            with self._lock:
                print(self._color(msg, "33"))

    def error(self, msg: str) -> None:
        if not self.quiet:
            with self._lock:
                print(self._color(msg, "31"))

class ResultSet:
    """线程安全的已发现子域名集合。"""

    def __init__(self) -> None:
        self._set = set()
        self._lock = threading.Lock()

    def add(self, name: str, ips: list) -> None:
        with self._lock:
            self._set.add((name, tuple(sorted(set(ips)))))

    def all(self):
        with self._lock:
            return sorted(self._set, key=lambda item: item[0])

class DnsResolver:
    """支持多个 DNS 服务器与重试的解析器封装。"""

    def __init__(
        self,
        servers: list = None,
        timeout: float = DEFAULT_TIMEOUT,
        retries: int = DEFAULT_RETRIES,
    ):
        if servers:
            self._servers = list(servers)
        else:
            self._servers = []
        self.timeout = timeout
        self.retries = retries
        self._lock = threading.Lock()

    def _resolver(self) -> dns.resolver.Resolver:
        resolver = dns.resolver.Resolver(configure=True)
        resolver.timeout = self.timeout
        resolver.lifetime = self.timeout * 2
        if self._servers:
            resolver.nameservers = list(self._servers)
        return resolver

    def resolve(self, fqdn: str):
        """
        解析一个完整域名，返回 IP 列表。
        解析成功返回去重后的 IP 列表；失败或不存在返回 None。
        查询失败会按 retries 重试，服务器随机轮换。
        """
        servers = list(self._servers) if self._servers else [None]
        attempts = max(1, self.retries)
        for _ in range(attempts):
            server = random.choice(servers)
            try:
                resolver = self._resolver()
                if server:
                    resolver.nameservers = [server]
                answers = resolver.resolve(fqdn, "A")
                return [str(rdata.address) for rdata in answers]
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                return None
            except Exception:
                time.sleep(0.1)
        return None

def detect_wildcard(resolver: DnsResolver, domain: str, logger: Logger):
    """
    探测域名是否配置了通配符记录。
    若命中通配符，返回通配符基础 IP 集合（用于后续过滤），否则返回空集合。
    """
    probe = f"dsh-wildcard-{random.randint(100000, 999999)}.{domain}"
    ips = resolver.resolve(probe)
    if ips:
        logger.warn(f"[!] 检测到通配符记录：{domain} 任意子域名都会解析")
        return set(ips)
    return set()


def is_wildcard_hit(fqdn_ips: list, wildcard_ips: set) -> bool:
    """判断解析结果是否与通配符基础 IP 一致（即疑似通配符命中）。"""
    if not wildcard_ips:
        return False
    current = set(fqdn_ips or [])
    return bool(current) and current.issubset(wildcard_ips)


def generate_labels(max_label_len: int = 3):
    """
    生成暴力枚举用的标签集合。
    覆盖长度 1 ~ max_label_len 的 a-z0-9- 组合（数量随长度指数增长，
    建议 max_label_len 不要超过 3）。
    """
    labels = []
    for length in range(1, max_label_len + 1):
        for combo in itertools.product(CHARSET, repeat=length):
            label = "".join(combo)
            if label.startswith("-") or label.endswith("-"):
                continue
            labels.append(label)
    return labels


def build_candidates(domain: str, labels: list, max_depth: int):
    """
    为给定域名构造待爆破的完整候选域名。
    max_depth=1 仅爆破单层前缀（如 x.domain）；
    max_depth=2 还会爆破两层前缀（如 a.x.domain），以此类推。
    """
    for label in labels:
        yield f"{label}.{domain}"
    if max_depth > 1:
        sub_candidates = build_candidates(domain, labels, max_depth - 1)
        for sub in sub_candidates:
            for label in labels:
                yield f"{label}.{sub}"


def worker(domain: str, candidate: str, resolver: DnsResolver,
           wildcard_ips: set, results: ResultSet, logger: Logger):
    ips = resolver.resolve(candidate)
    if not ips:
        return
    if is_wildcard_hit(ips, wildcard_ips):
        return 
    results.add(candidate, ips)
    logger.success(f"[+] {candidate:<50} {','.join(ips)}")


def brute_domain(domain: str, args, logger: Logger) -> list:
    """枚举单个域名，返回发现的 (子域名, IP列表) 列表。"""
    domain = domain.strip().lower().strip(".")
    if not domain:
        return []

    logger.info(f"[*] 开始爆破: {domain} (线程={args.threads}, 深度={args.depth}, "
                f"标签长度≤{args.label_len}, DNS={args.dns_file or '系统默认'})")

    resolver = DnsResolver(load_servers(args.dns_file), args.timeout, args.retries)
    wildcard_ips = detect_wildcard(resolver, domain, logger)
    results = ResultSet()

    labels = generate_labels(max_label_len=args.label_len)
    candidates = list(build_candidates(domain, labels, args.depth))
    logger.info(f"[*] {domain}: 共 {len(candidates)} 个待测候选，开始并发查询...")

    start = time.time()
    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        futures = {
            pool.submit(worker, domain, cand, resolver, wildcard_ips, results, logger): cand
            for cand in candidates
        }
        for future in as_completed(futures):
            try:
                future.result()
            except Exception as exc:  
                logger.error(f"[-] 任务异常 {futures[future]}: {exc}")

    elapsed = time.time() - start
    found = results.all()
    logger.info(f"[*] {domain}: 完成，用时 {elapsed:.1f}s，发现 {len(found)} 个子域名")
    return found

def load_domains(path: str) -> list:
    """从文件读取域名列表（每行一个）。"""
    domains = []
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                domains.append(line)
    return domains


def load_servers(path: str):
    """从文件读取 DNS 服务器列表；不传则返回 None（使用系统默认）。"""
    if not path:
        return None
    servers = []
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            line = line.strip()
            if line:
                servers.append(line)
    return servers

def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="纯 Python 子域名暴力爆破器（参考 subDomainsBrute 设计）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例：\n"
            "  python subdomain_brute.py baidu.com\n"
            "  python subdomain_brute.py -f domains.txt -t 100 -o out.txt\n"
            "  python subdomain_brute.py example.com -w dns.txt -r 3\n"
        ),
    )
    parser.add_argument("domain", nargs="*", help="要爆破的域名（可传多个）")
    parser.add_argument("-f", "--file", help="域名列表文件（每行一个域名）")
    parser.add_argument("-o", "--output", default=DEFAULT_RESULTS_FILE,
                        help=f"结果输出文件（默认 {DEFAULT_RESULTS_FILE}）")
    parser.add_argument("-t", "--threads", type=int, default=DEFAULT_THREADS,
                        help=f"线程数（默认 {DEFAULT_THREADS}）")
    parser.add_argument("-w", "--dns-file", help="DNS 服务器列表文件（每行一个）")
    parser.add_argument("-r", "--retries", type=int, default=DEFAULT_RETRIES,
                        help=f"每次查询最多重试次数（默认 {DEFAULT_RETRIES}）")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                        help=f"DNS 查询超时秒数（默认 {DEFAULT_TIMEOUT}）")
    parser.add_argument("--depth", type=int, default=DEFAULT_MAX_DEPTH,
                        help=f"爆破的最大前缀深度（默认 {DEFAULT_MAX_DEPTH}）")
    parser.add_argument("--label-len", type=int, default=3,
                        help="前缀标签最大字符数，1-3（默认 3，指数增长，慎用 3 以上）")
    parser.add_argument("-q", "--quiet", action="store_true", help="安静模式，不打印日志")
    parser.add_argument("--no-color", action="store_true", help="禁用彩色输出")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    logger = Logger(quiet=args.quiet, no_color=args.no_color)

    domains = list(args.domain or [])
    if args.file:
        domains += load_domains(args.file)
    domains = [d for d in domains if d.strip()]
    if not domains:
        logger.error("[-] 未指定域名！请传入域名或用 -f 指定域名文件。")
        sys.exit(1)

    all_found = []
    for domain in domains:
        all_found.extend(brute_domain(domain, args, logger))

    output = args.output
    with open(output, "w", encoding="utf-8") as fh:
        if all_found:
            for name, ips in all_found:
                fh.write(f"{name}\t{','.join(ips)}\n")
        else:
            fh.write("")
    logger.info(f"[*] 全部完成，共发现 {len(all_found)} 个子域名，已写入: {output}")

    return all_found


if __name__ == "__main__":
    main()
