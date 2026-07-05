#!/usr/bin/env python3

import sys


def main():
    if len(sys.argv) > 2:
        print(f"USAGE: {sys.argv[0]} [FACTORY_PARTITION]", file=sys.stderr)
        print(
            "If FACTORY_PARTITION is not specified, it will default to 'factory.bin'",
            file=sys.stderr,
        )
        exit(-1)

    factory_part = sys.argv[1] if len(sys.argv) == 2 else "factory.bin"
    with open(factory_part, "rb") as factory:
        data = factory.read()

    mac1 = data[4 : 4 + 6].hex()
    mac2 = data[40 : 40 + 6].hex()
    key_ne = data[0x130 : 0x130 + 0xB0]

    print(f"{mac1 = }")
    print(f"{mac2 = }")
    print(f"{key_ne = }")
