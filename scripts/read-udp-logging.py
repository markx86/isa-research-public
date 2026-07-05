#!/usr/bin/env python3

import socket
import select


def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("", 12345))
    msg = b""
    try:
        while select.select([sock], [], []):
            msg = sock.recv(1024)
            if (msg_end := msg.find(b"\x00")) >= 0:
                print(msg[:msg_end].decode().strip())
                msg = msg[msg_end + 1 :]
    except KeyboardInterrupt:
        pass
    sock.close()


if __name__ == "__main__":
    main()
