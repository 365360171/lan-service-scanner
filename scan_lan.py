#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
局域网服务扫描器 —— 快速定位内网中开着指定端口的机器。
典型场景：服务器走 WiFi、IP 由 DHCP 动态分配，每次重启地址就变。
"""
import argparse
import re
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

__version__ = "1.1.0"

DESCRIPTION = """\
扫描局域网网段，找出开放指定 TCP 端口的设备。

只依赖 Python 3 标准库。使用 TCP 握手探测而非 ICMP ping，
因此不受目标机器禁用 ping 影响，且能确认端口真的在监听。
"""

EPILOG = """\
使用示例:
  python scan_lan.py                                # 默认扫 192.168.1.3-255 的 3000 端口
  python scan_lan.py -n 192.168.0                   # 换网段
  python scan_lan.py -n 192.168.1 -p 8080           # 换端口
  python scan_lan.py -n 10.0.0 --start 1 --end 100  # 指定 IP 范围
  python scan_lan.py -t 1.5 -w 300                  # 放宽超时、提高并发
  python scan_lan.py --no-bind                      # 不绑定物理网卡（确认没开代理时用）

关于代理:
  若本机开着 Clash / Surge 等代理的 TUN 模式，它会劫持所有 TCP 连接并
  让它们全部"连接成功"，导致大面积假阳性。脚本默认绑定物理网卡 IP 发包
  来规避此问题；若确认没开代理，可用 --no-bind 跳过。
"""


def network_prefix(value):
    """校验并规范化网段前缀，接受 192.168.1 / 192.168.1.0 两种写法"""
    value = value.strip()
    if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){2,3}", value):
        raise argparse.ArgumentTypeError(
            f"网段格式不对：{value!r}，应为 192.168.1 这样的前三段"
        )
    parts = [int(p) for p in value.split(".")][:3]
    if any(p < 0 or p > 255 for p in parts):
        raise argparse.ArgumentTypeError(f"网段每段须在 0-255 之间：{value!r}")
    return ".".join(str(p) for p in parts)


def port_number(value):
    try:
        port = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"端口须为整数：{value!r}")
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"端口须在 1-65535 之间：{port}")
    return port


def host_number(value):
    try:
        num = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"IP 末段须为整数：{value!r}")
    if not 1 <= num <= 255:
        raise argparse.ArgumentTypeError(f"IP 末段须在 1-255 之间：{num}")
    return num


def build_parser():
    p = argparse.ArgumentParser(
        prog="scan_lan.py",
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "-n", "--network",
        type=network_prefix, default="192.168.1", metavar="PREFIX",
        help="网段前三段，如 192.168.1（默认: %(default)s）",
    )
    p.add_argument(
        "-p", "--port",
        type=port_number, default=3000, metavar="PORT",
        help="要探测的 TCP 端口（默认: %(default)s）",
    )
    p.add_argument(
        "--start", type=host_number, default=3, metavar="N",
        help="起始 IP 末段（默认: %(default)s）",
    )
    p.add_argument(
        "--end", type=host_number, default=255, metavar="N",
        help="结束 IP 末段（默认: %(default)s）",
    )
    p.add_argument(
        "-t", "--timeout", type=float, default=0.8, metavar="SEC",
        help="单个连接超时秒数（默认: %(default)s）",
    )
    p.add_argument(
        "-w", "--workers", type=int, default=200, metavar="N",
        help="并发线程数（默认: %(default)s）",
    )
    p.add_argument(
        "--no-bind", action="store_true",
        help="不绑定物理网卡 IP，直接发包（仅在确认未开代理 TUN 时使用）",
    )
    p.add_argument(
        "-q", "--quiet", action="store_true",
        help="不显示扫描进度",
    )
    p.add_argument(
        "-V", "--version", action="version",
        version=f"%(prog)s {__version__}",
    )
    return p


def local_ip_for(prefix):
    """用 UDP connect 探出该网段对应的本机 IP（不发包，只查路由表）"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((f"{prefix}.1", 1))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def probe(ip, port, timeout, bind_ip):
    """对单个 IP:端口 发起 TCP 握手，成功则返回 (ip, 响应首行)"""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if bind_ip:
            s.bind((bind_ip, 0))
        s.connect((ip, port))
        # 连上了，顺手抓 HTTP 响应首行，方便辨认是什么服务
        banner = ""
        try:
            s.settimeout(min(timeout + 0.7, 2.0))
            req = (
                f"GET / HTTP/1.0\r\n"
                f"Host: {ip}:{port}\r\n"
                f"User-Agent: lan-scan/{__version__}\r\n\r\n"
            )
            s.sendall(req.encode())
            raw = s.recv(512).decode("utf-8", "ignore")
            for line in raw.split("\r\n"):
                if line.strip():
                    banner = line.strip()[:80]
                    break
        except OSError:
            pass
        return ip, banner
    except OSError:
        return None
    finally:
        s.close()


def main(argv=None):
    args = build_parser().parse_args(argv)

    if args.start > args.end:
        sys.exit(f"参数错误：--start ({args.start}) 不能大于 --end ({args.end})")
    if args.timeout <= 0:
        sys.exit("参数错误：--timeout 必须大于 0")
    if args.workers < 1:
        sys.exit("参数错误：--workers 必须大于等于 1")

    bind_ip = None
    if not args.no_bind:
        bind_ip = local_ip_for(args.network)
        if bind_ip is None:
            print(
                "提示：无法确定本机在该网段的 IP，本次不绑定网卡。"
                "若结果出现大量设备，请检查代理 TUN 模式。\n",
                file=sys.stderr,
            )

    total = args.end - args.start + 1
    where = f"{args.network}.{args.start}-{args.end}"
    print(f"本机 {bind_ip or '(未绑定)'}，扫描 {where} 端口 {args.port}")
    print(f"超时 {args.timeout}s / 并发 {args.workers} / 共 {total} 个地址\n")

    t0 = time.time()
    hits = []
    done = 0
    step = max(1, total // 20)   # 进度条最多刷新 20 次，避免刷屏

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = [
            pool.submit(probe, f"{args.network}.{i}", args.port, args.timeout, bind_ip)
            for i in range(args.start, args.end + 1)
        ]
        for f in as_completed(futures):
            done += 1
            if not args.quiet and (done % step == 0 or done == total):
                pct = done * 100 // total
                print(f"\r进度 {done}/{total} ({pct}%) ...", end="", flush=True)
            r = f.result()
            if r:
                hits.append(r)

    if not args.quiet:
        print("\r" + " " * 40 + "\r", end="")
    elapsed = time.time() - t0

    if hits:
        hits.sort(key=lambda x: int(x[0].split(".")[-1]))
        print(f"找到 {len(hits)} 台开放 {args.port} 端口的设备（耗时 {elapsed:.1f}s）：\n")
        for ip, banner in hits:
            print(f"  ✓  http://{ip}:{args.port}/")
            if banner:
                print(f"     └─ {banner}")
        print()
        if len(hits) == 1:
            print(f"大概率就是你要找的那台服务器：http://{hits[0][0]}:{args.port}/")
        else:
            print(f"命中多台设备，逐个访问 http://IP:{args.port}/ 确认目标。")
    else:
        print(f"没有发现开放 {args.port} 端口的设备（耗时 {elapsed:.1f}s）")
        print("\n排查建议：")
        print("  1. 服务器可能连到了别的网段（比如路由器 5G 频段是 192.168.0.x）")
        print("  2. 服务没启动，或被服务器防火墙拦了")
        print("  3. 跑一下 arp -a 看邻居表里有哪些活着的设备")
        print("  4. 若开了代理 TUN 模式，先关掉或用默认的绑定网卡模式重试")
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
