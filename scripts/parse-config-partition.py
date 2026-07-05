#!/usr/bin/env python3

import sys


def main():
    if len(sys.argv) > 2:
        print(f"USAGE: {sys.argv[0]} [CONFIG_PARTITION]", file=sys.stderr)
        print(
            "If CONFIG_PARTITION is not specified, it will default to 'config.bin'",
            file=sys.stderr,
        )
        exit(-1)

    config_part = sys.argv[1] if len(sys.argv) == 2 else "config.bin"
    with open(config_part, "rb") as config:
        data = config.read()[4:]

    while (next_null_byte := data.find(b"\x00")) >= 0:
        key_val = data[:next_null_byte]
        if len(key_val) > 0:
            try:
                print(key_val.decode())
            except:
                pass
        data = data[next_null_byte + 1 :]


if __name__ == "__main__":
    main()
