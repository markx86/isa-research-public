#!/usr/bin/env python3

from Crypto.Cipher import AES


def read_hexdump() -> bytes:
    print("Paste packet hexdump from mitmproxy and press enter")
    bs = b""
    while len(line := input()) > 0:
        hex = line.replace("   ", "|").split("|")[1]
        bs += bytes.fromhex(hex.replace(" ", ""))
    return bs


def unmask_content(content: bytes, key: int) -> bytes:
    key_bytes = key.to_bytes(4, "big")
    return bytes([b ^ key_bytes[i % 4] for i, b in enumerate(content)])


def decrypt_message(content: bytes, key: bytes) -> bytes:
    aes = AES.new(key, AES.MODE_ECB)
    if len(content) % 16 == 0:
        return aes.decrypt(content)

    key_id_pkt_len = int.from_bytes(content[:2], "big")
    key_id_pkt = content[2 : 2 + key_id_pkt_len - 2]
    key_id_len = int.from_bytes(key_id_pkt[:2], "big")

    if key_id_len + 4 == key_id_pkt_len:
        key_id = key_id_pkt[2:].decode()
        print(f"Key ID: {key_id}")
        return aes.decrypt(content[key_id_pkt_len:])
    else:
        assert content[:2] == b"\x00\x02"
        return aes.decrypt(content[2:])


def parse_pkt(pkt: bytes):
    header_length = 2

    byte1 = pkt[0]
    if (byte1 >> 7) != 0:
        print("Final packet")
    if (byte1 >> 4) & 0b111:
        print(f"Reserved bits set! ({bin((byte1 >> 4) & 0b111)})")

    print(f"Opcode: {hex(byte1 & 0xF)}")

    byte2 = pkt[1]
    if (byte2 >> 7) != 0:
        print("Content is masked")
        header_length += 4
    else:
        print("Content is not masked")

    content_length = byte2 & 0x7F
    assert content_length != 127
    if content_length == 126:
        content_length = int.from_bytes(pkt[2:4], "big")
        header_length += 2

    print(f"Content length: {content_length}")

    if content_length != len(pkt) - header_length:
        print(
            f"Content length mismatch! Packet content is {len(pkt) - header_length} bytes long"
        )

    if (byte2 & 0x7F) == 0:
        return pkt[header_length:]
    else:
        masking_key = int.from_bytes(pkt[header_length - 4 : header_length], "big")
        return unmask_content(pkt[header_length:], masking_key)


def main():
    enc_key = input("Insert encryption key: ").encode()
    pkt = read_hexdump()
    content = parse_pkt(pkt)
    print("Content is")
    print(decrypt_message(content, enc_key).decode().strip())


if __name__ == "__main__":
    main()
