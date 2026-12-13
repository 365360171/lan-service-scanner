#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
局域网服务扫描器 —— 找出 192.168.1.3~255 中哪台机器开着 3000 端口

用法:
    python scan_lan.py                      # 默认 192.168.1.3-255 的 3000 端口
    python scan_lan.py 192.168.1 3000       # 指定网段和端口
    python scan_lan.py 192.168.1 3000 1 254 # 指定起止 IP

说明:
    脚本会强制绑定本机物理网卡 IP 再发包，这样即使开着 Clash / Surge 之类的
    代理 TUN 模式（会让所有 TCP 连接都假装"连通"），也不会误报。
"""
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

PREFIX = sys.argv[1] if len(sys.argv) > 1 else "192.168.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 3000
START = int(sys.argv[3]) if len(sys.argv) > 3 else 3
END = int(sys.argv[4]) if len(sys.argv) > 4 else 255
TIMEOUT = 0.8
WORKERS = 200


def local_ip_for(prefix):
    """用 UDP connect 探出该网段对应的本机 IP（不发包，只查路由）"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((f"{prefix}.1", 1))
        return s.getsockname()[0]
    except Exception:
        return None
    finally:
        s.close()


def probe(ip, bind_ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(TIMEOUT)
    try:
        if bind_ip:
            s.bind((bind_ip, 0))
        s.connect((ip, PORT))
        # 连上了，顺手抓一下 HTTP 响应头，方便认出是什么服务
        banner = ""
        try:
            s.settimeout(1.5)
            s.sendall(f"GET / HTTP/1.0\r\nHost: {ip}:{PORT}\r\nUser-Agent: lan-scan\r\n\r\n".encode())
            raw = s.recv(512).decode("utf-8", "ignore")
            for line in raw.split("\r\n"):
                if line.strip():
                    banner = line.strip()[:80]
                    break
        except Exception:
            pass
        return ip, banner
    except Exception:
        return None
    finally:
        s.close()


def main():
    bind_ip = local_ip_for(PREFIX)
    print(f"本机在 {bind_ip or '(未知)'}，扫描 {PREFIX}.{START}-{END} 端口 {PORT}")
    print(f"超时 {TIMEOUT}s / 并发 {WORKERS}\n")

    t0 = time.time()
    hits, total, done = [], END - START + 1, 0

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = [pool.submit(probe, f"{PREFIX}.{i}", bind_ip) for i in range(START, END + 1)]
        for f in as_completed(futures):
            done += 1
            print(f"\r进度 {done}/{total} ...", end="", flush=True)
            r = f.result()
            if r:
                hits.append(r)

    print("\r" + " " * 40 + "\r", end="")
    elapsed = time.time() - t0

    if hits:
        hits.sort(key=lambda x: int(x[0].split(".")[-1]))
        print(f"找到 {len(hits)} 台开放 {PORT} 端口的设备（耗时 {elapsed:.1f}s）：\n")
        for ip, banner in hits:
            print(f"  ✓  http://{ip}:{PORT}/")
            if banner:
                print(f"     └─ {banner}")
        print()
        if len(hits) == 1:
            print(f"大概率就是你要找的那台服务器：http://{hits[0][0]}:{PORT}/")
    else:
        print(f"没有发现开放 {PORT} 端口的设备（耗时 {elapsed:.1f}s）")
        print("\n排查建议：")
        print("  1. 服务器可能连到了别的网段（比如路由器 5G 频段是 192.168.0.x）")
        print("  2. 服务没启动，或被服务器防火墙拦了")
        print("  3. 跑一下 arp -a 看邻居表里有哪些活着的设备")


if __name__ == "__main__":
    main()
