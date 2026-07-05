#!/usr/bin/env python3

import sys
import struct
import lzma
from datetime import datetime

OS_NAME = {
    0: "Invalid OS",
    1: "OpenBSD",
    2: "NetBSD",
    3: "FreeBSD",
    4: "4.4BSD",
    5: "Linux",
    6: "SVR4",
    7: "Esix",
    8: "Solaris",
    9: "Irix",
    10: "SCO",
    11: "Dell",
    12: "NCR",
    13: "LynxOS",
    14: "VxWorks",
    15: "pSOS",
    16: "QNX",
    17: "Firmware",
    18: "RTEMS",
    19: "ARTOS",
    20: "Unity OS",
}

ARCH_NAME = {
    0: "Invalid CPU",
    1: "Alpha",
    2: "ARM",
    3: "Intel x86",
    4: "IA64",
    5: "MIPS",
    6: "MIPS 4 Bit",
    7: "PowerPC",
    8: "IBM S390",
    9: "SuperH",
    10: "Sparc",
    11: "Sparc 64 Bit",
    12: "M68K",
    13: "Nios-32",
    14: "MicroBlaze",
    15: "Nios-II",
}

TYPE_NAME = {
    0: "Invalid Image",
    1: "Standalone Program",
    2: "OS Kernel Image",
    3: "RAMDisk Image",
    4: "Multi-File Image",
    5: "Firmware Image",
    6: "Script file",
    7: "Filesystem Image (any type)",
}

COMPRESSION_NAME = {0: "No compression", 1: "gzip", 2: "bzip2", 3: "lzma"}


def decompress(compression_type, data):
    match compression_type:
        case 0:
            return data
        case 1:
            assert False, "gzip compression not supported yet"
        case 2:
            assert False, "bzip2 compression not supported yet"
        case 3:
            return lzma.decompress(data)


def extract_uboot_image(input_file, output_file):
    with open(input_file, "rb") as inp:
        magic, hcrc, time, size, load, ep, dcrc, os_, arch, type, comp, name = (
            struct.unpack(">IIIIIIIBBBB32s", inp.read(4 * 8 + 32))
        )
        assert magic == 0x27051956
        print(
            f"""
header crc        = {hcrc:08x}
data crc          = {dcrc:08x}
creation time     = {datetime.fromtimestamp(time).ctime()}
image size        = {size} bytes
load address      = {load:08x}
entry address     = {ep:08x}
image os          = {OS_NAME[os_]}
image arch        = {ARCH_NAME[arch]}
image type        = {TYPE_NAME[type]}
image compression = {COMPRESSION_NAME[comp]}
image name        = '{name.decode().strip()}'
            """.strip()
        )
        data = decompress(comp, inp.read())
        with open(output_file, "wb") as out:
            out.write(data)


def main():
    if len(sys.argv) != 3:
        print(f"USAGE: {sys.argv[0]} INPUT_BIN OUTPUT_IMAGE", file=sys.stderr)
        exit(-1)
    extract_uboot_image(sys.argv[1], sys.argv[2])


if __name__ == "__main__":
    main()
