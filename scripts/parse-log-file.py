#!/usr/bin/env python3

import sys
import struct
from datetime import datetime

MAGIC = b"star"
MARKER = b"$@"
MESSAGE_CHUNK_SIZE = 6
STRING_MAX_LENGTH = 0x400


def parse_header(header: bytes) -> tuple[bytes, int, int, int, int, int]:
    magic, timestamp, message_nchunks, binary_nchunks, string_size, binary_chunksz = (
        struct.unpack(f"<{len(MAGIC)}sIIIII", header[: 5 * 4 + len(MAGIC)])
    )
    return (
        magic,
        timestamp,
        message_nchunks,
        binary_nchunks,
        string_size,
        binary_chunksz,
    )


def parse_messages(data: bytes) -> list[tuple[int, str]]:
    messages = []
    for offset in range(0, len(data), MESSAGE_CHUNK_SIZE):
        message_data = data[offset : offset + MESSAGE_CHUNK_SIZE]
        timestamp, sysv_msg_type, msg_type = struct.unpack("<IBB", message_data)
        if timestamp == 0:
            break
        messages.append(
            (timestamp, f"sysv_msg_type={sysv_msg_type}, msg_type={msg_type}")
        )
    return messages


def normalize_binary_content(data: bytes) -> str:
    try:
        return data.decode("ascii")
    except UnicodeDecodeError:
        return data.hex()


def parse_binary(data: bytes) -> list[tuple[int, str]]:
    binary = []
    offset = 0
    while True:
        next_offset = data.find(MARKER, offset + 1)
        marker, length, timestamp = struct.unpack("<2sII", data[offset : offset + 10])
        # Check marker
        assert marker == MARKER, f"Fault offset {offset:08x}"
        offset += 10
        # Get content string
        content = normalize_binary_content(data[offset : offset + length - 1])
        binary.append((timestamp, content))
        if next_offset < offset:
            break
        else:
            offset = next_offset
    return binary


def parse_strings(data: bytes) -> list[tuple[int, str]]:
    strings = []
    offset = 0
    while True:
        next_offset = data.find(MARKER, offset + 1)
        # Check marker
        assert data[offset : offset + 2] == MARKER
        offset += 2
        # Parse timestamp
        timestamp = int(data[offset : offset + 16], 16)
        offset += 16
        # Get string content
        end_offset = next_offset if next_offset > offset else data.find(b"\x00", offset)
        content = data[offset:end_offset].decode()
        strings.append((timestamp, content))
        if next_offset < offset:
            break
        else:
            offset = next_offset
    return strings


def main():
    if len(sys.argv) != 2:
        print(f"USAGE: {sys.argv[0]} LOG_BIN", file=sys.stderr)
        exit(-1)

    with open(sys.argv[1], "rb") as log_file:
        (
            magic,
            timestamp,
            message_nchunks,
            binary_nchunks,
            string_size,
            binary_chunksz,
        ) = parse_header(log_file.read(0x20))

        assert magic == MAGIC, f"Invalid magic (got {magic}, expected {MAGIC})"

        messages_size = message_nchunks * MESSAGE_CHUNK_SIZE
        binary_size = binary_nchunks * binary_chunksz
        print(f"created at {datetime.fromtimestamp(timestamp)}")
        print(f"messages total size = {hex(messages_size)}")
        print(f"binary total size   = {hex(binary_size)}")
        print(f"string total size   = {hex(string_size)}")

        log_lines = []
        log_lines.extend(parse_messages(log_file.read(messages_size)))
        log_lines.extend(parse_binary(log_file.read(binary_size)))
        log_lines.extend(parse_strings(log_file.read(string_size)))

        log_lines.sort(key=lambda x: x[0])
        for line_timestamp, log_line in log_lines:
            date = datetime.fromtimestamp(line_timestamp)
            print(f"[{date}] {log_line}")


if __name__ == "__main__":
    main()
