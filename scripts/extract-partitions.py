#!/usr/bin/env python3

import os
import sys

PARTITIONS = {
    "Bootloader": (0x00000000, 0x00030000),
    "Config": (0x00030000, 0x00040000),
    "Factory": (0x00040000, 0x00050000),
    "Kernel": (0x00050000, 0x00400000),
    "Kernel2": (0x00450000, 0x00800000),
}


def dump_partition(dump, name, start, end):
    filename = f"{name.lower()}.bin"
    with open(filename, "wb") as part:
        os.sendfile(part.fileno(), dump.fileno(), start, end - start)


def dump_partitions(dump):
    for key, (start, end) in PARTITIONS.items():
        dump_partition(dump, key, start, end)


def main():
    if len(sys.argv) != 2:
        print(f"USAGE: {sys.argv[0]} DUMP_BIN", file=sys.stderr)
        exit(-1)
    with open(sys.argv[1], "rb") as dump:
        dump_partitions(dump)


if __name__ == "__main__":
    main()
