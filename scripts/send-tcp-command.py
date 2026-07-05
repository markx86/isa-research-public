#!/usr/bin/env python3

import sys
import socket
import struct


def gen_packet(cmd: int, data: bytes = b"") -> bytes:
    return struct.pack("<4sIII", b"ISAT", cmd, 0, len(data)) + data


def ensure_recv(sock: socket.socket, count: int) -> bytes:
    received = b""
    while len(received) < count:
        received += sock.recv(count - len(received))
    return received


def recv_packet(sock: socket.socket) -> tuple[int, bytes]:
    header = ensure_recv(sock, 16)
    magic, cmd, _, length = struct.unpack("<4sIII", header)
    assert magic == b"ISAT"
    data = ensure_recv(sock, length)
    return (cmd, data)


def response_to_string(data: bytes) -> str:
    try:
        return data.decode("ascii")
    except UnicodeDecodeError:
        return data.hex()


def gen_payload(args: str) -> bytes | None:
    tok = ""
    mode = None
    quote = None
    payload = b""
    i = 0
    while i < len(args):
        c = args[i]
        i += 1
        if c == ":":
            mode = tok
            tok = ""
        else:
            if mode == "hex":
                if c == " ":
                    payload += bytes.fromhex(tok)
                    mode = None
                    tok = ""
                    continue
                elif c not in "abcdefABCDEF1234567890":
                    print("<<< ERROR: invalid hex payload")
                    return
            elif mode == "str":
                if c == " " and quote is None:
                    payload += tok.encode()
                    mode = None
                    tok = ""
                    continue
                elif c in "\"'" and (quote is None or c == quote):
                    quote = c if quote is None else None
                    continue
                elif c == "\\":
                    c = args[i]
                    i += 1
            elif mode is not None:
                print(f"<<< ERROR: invalid mode '{mode}'")
                return
            tok += c

    if len(tok) > 0:
        if mode is None:
            print(f"ERROR: garbage at the end of the line: '{tok}'")
            return
        elif mode == "hex":
            payload += bytes.fromhex(tok)
        elif mode == "str":
            payload += tok.encode()

    return payload


def main():
    if len(sys.argv) != 2:
        print(f"USAGE: {sys.argv[0]} IP_ADDRESS", file=sys.stderr)
        exit(-1)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((sys.argv[1], 12345))

    # Authenticate
    sock.send(gen_packet(1))
    cmd, _ = recv_packet(sock)
    assert cmd == 2

    try:
        print("USAGE: COMMAND [MODE:PAYLOAD]...")
        while True:
            command = input(">>> ").strip()

            args = command.split(" ", 1)
            if len(args) == 0:
                continue

            cmd = int(args[0], 0)

            # Only the command was specified, shortcut
            if len(args) == 1:
                sock.send(gen_packet(cmd))
            else:
                if (payload := gen_payload(args[1])) is None:
                    continue
                pkt = gen_packet(int(cmd), payload)
                sock.send(pkt)

            cmd, response = recv_packet(sock)
            response = response_to_string(response)
            print(f"<<< [{hex(cmd)}] {response}")
    except KeyboardInterrupt:
        sock.close()


if __name__ == "__main__":
    main()
