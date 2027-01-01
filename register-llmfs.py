#!/usr/bin/env python3
"""Keep llmfs registered in the Inferno 9P registry while llmfs is running."""

import argparse
import signal
import socket
import struct
import sys
import time


running = True


def handle_sig(signum, frame):
    global running
    running = False


def pstr(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack("<H", len(b)) + b


def qword(s: str) -> str:
    if not s or any(ch in s for ch in " \t\r\n'"):
        return "'" + s.replace("'", "''") + "'"
    return s


def send9p(sock: socket.socket, mtype: int, tag: int, body: bytes):
    msg = struct.pack("<IBH", 7 + len(body), mtype, tag) + body
    sock.sendall(msg)
    hdr = b""
    while len(hdr) < 4:
        chunk = sock.recv(4 - len(hdr))
        if not chunk:
            raise EOFError("registry closed connection")
        hdr += chunk
    sz = struct.unpack("<I", hdr)[0]
    data = b""
    while len(data) < sz - 4:
        chunk = sock.recv(sz - 4 - len(data))
        if not chunk:
            raise EOFError("registry closed connection")
        data += chunk
    rtype = data[0]
    rtag = struct.unpack("<H", data[1:3])[0]
    rbody = data[3:]
    if rtype == 107:  # Rerror
        elen = struct.unpack("<H", rbody[:2])[0]
        err = rbody[2 : 2 + elen].decode("utf-8", "replace")
        raise RuntimeError(f"9P error: {err}")
    return rtype, rtag, rbody


def wait_for_local_port(host: str, port: int):
    while running:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return True
        except OSError:
            time.sleep(0.5)
    return False


def register_and_hold(reg_host: str, reg_port: int, uname: str, entry: str):
    sock = socket.create_connection((reg_host, reg_port), timeout=5.0)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        sock.settimeout(5.0)
        send9p(sock, 100, 0xFFFF, struct.pack("<I", 8192) + pstr("9P2000"))
        send9p(sock, 104, 1, struct.pack("<II", 0, 0xFFFFFFFF) + pstr(uname) + pstr(""))
        send9p(sock, 110, 2, struct.pack("<IIH", 0, 1, 1) + pstr("new"))
        send9p(sock, 112, 3, struct.pack("<IB", 1, 1))  # OWRITE = 1
        data = entry.encode("utf-8")
        send9p(sock, 118, 4, struct.pack("<IQI", 1, 0, len(data)) + data)
        print(f"register-llmfs: registered '{entry}' at {reg_host}:{reg_port}", flush=True)

        # Hold open; periodically stat root fid 0 to detect registry restart/disconnect
        sock.settimeout(10.0)
        tag = 10
        misses = 0
        while running:
            for _ in range(15):
                if not running:
                    break
                time.sleep(1.0)
            if not running:
                break
            try:
                send9p(sock, 124, tag, struct.pack("<I", 0))  # Tstat root
                misses = 0
            except socket.timeout:
                misses += 1
                if misses >= 2:
                    raise
            tag = 10 if tag > 60000 else tag + 1
    finally:
        try:
            sock.close()
        except OSError:
            pass


def main():
    signal.signal(signal.SIGTERM, handle_sig)
    signal.signal(signal.SIGINT, handle_sig)

    ap = argparse.ArgumentParser()
    ap.add_argument("--registry-host", default="192.168.0.201")
    ap.add_argument("--registry-port", type=int, default=6675)
    ap.add_argument("--local-port", type=int, default=6701)
    ap.add_argument("--svc-addr", required=True)
    ap.add_argument("--sysname", default=socket.gethostname())
    ap.add_argument("--model", default="NVIDIA-Nemotron-3-Nano-4B-Q4_K_M")
    ap.add_argument("--user", default="caerwyn")
    args = ap.parse_args()

    attrs = [
        ("resource", "llm"),
        ("proto", "styx"),
        ("auth", "none"),
        ("sysname", args.sysname),
        ("provider", "llama.cpp"),
        ("model", args.model),
        ("description", "local llama.cpp llmfs"),
    ]
    words = [qword(args.svc_addr)]
    for k, v in attrs:
        words.append(qword(k))
        words.append(qword(v))
    entry = " ".join(words)

    if not wait_for_local_port("127.0.0.1", args.local_port):
        return

    while running:
        try:
            register_and_hold(args.registry_host, args.registry_port, args.user, entry)
        except Exception as e:
            if running:
                print(f"register-llmfs: {e}; retrying in 5s", file=sys.stderr, flush=True)
                for _ in range(5):
                    if not running:
                        break
                    time.sleep(1.0)


if __name__ == "__main__":
    main()
