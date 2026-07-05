import json
import hashlib
import logging
from time import time
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from mitmproxy.proxy.layers import TCPLayer
from mitmproxy.proxy.layer import NextLayer
from mitmproxy.proxy.context import Context
from mitmproxy.http import HTTPFlow
from mitmproxy.tcp import TCPFlow
from mitmproxy.flow import Flow
from mitmproxy.utils import strutils
from mitmproxy.log import ALERT
from mitmproxy import contentviews, command, ctx as mitmproxy_ctx

PRODUCT_KEY: str = "6be56a2657125b85d28aa743f976da10"


def compute_signature(secret: str, form_data: dict[str, str]) -> str:
    # The form data string should have keys in alphabetical order
    sorted_names = sorted(form_data.keys())
    # Encode form data string
    form_data_string = ""
    for i, name in enumerate(sorted_names):
        value = form_data[name]
        if i > 0:
            form_data_string += f"&{name}={value}"
        else:
            form_data_string += f"{name}={value}"
    # Prepend product key to the start of the form data
    form_data_string = f"{secret}&" + form_data_string
    # The signature is the md5 of the form data string
    return hashlib.md5(form_data_string.encode()).hexdigest()


def flow_path(flow: HTTPFlow) -> str:
    return (
        flow.request.path
        if isinstance(flow.request.path, str)
        else flow.request.path.decode()
    )


def get_flows():
    return mitmproxy_ctx.master.commands.call("view.flows.resolve", "@all")


def xor_payload(payload: bytes, masking_key: bytes) -> bytes:
    return bytes(b ^ masking_key[i % 4] for i, b in enumerate(payload))


class FlowManager:
    @classmethod
    def _get_http_flow(cls, timestamp: float, path: str) -> HTTPFlow | None:
        for flow in reversed(get_flows()):
            if (
                flow.timestamp_created <= timestamp
                and isinstance(flow, HTTPFlow)
                and flow_path(flow) == path
            ):
                return flow

    @classmethod
    def _get_register_flow(cls, timestamp: float) -> HTTPFlow | None:
        return cls._get_http_flow(timestamp, "/opendevice/register")

    @classmethod
    def _get_devlogin_flow(cls, timestamp: float) -> HTTPFlow | None:
        return cls._get_http_flow(timestamp, "/opendevice/devlogin")

    @classmethod
    def _get_register_data(cls, timestamp: float):
        if flow := cls._get_register_flow(timestamp):
            data = json.loads(flow.response.content)
            assert data["result"] == "ok"
            return data

    @classmethod
    def _get_devlogin_data(cls, timestamp: float):
        if flow := cls._get_devlogin_flow(timestamp):
            data = json.loads(flow.response.content)
            assert data["result"] == "ok"
            return data

    @classmethod
    def _parse_servers(cls, addresses: str) -> set[tuple[str, int]]:
        return set(
            map(
                lambda x: (x[0], int(x[1])),
                map(lambda x: x.split(":"), addresses.split(",")),
            )
        )

    @classmethod
    def _get_servers(cls, timestamp: float) -> set[tuple[str, int]]:
        if data := cls._get_devlogin_data(timestamp):
            return cls._parse_servers(data["dev_conn_addr"])
        else:
            return set()

    @classmethod
    def is_websocket_connection(cls, context: Context | Flow) -> bool:
        if isinstance(context, Context):
            server_conn = context.server
            client_conn = context.client
        elif isinstance(context, Flow):
            server_conn = context.server_conn
            client_conn = context.client_conn
        else:
            assert False, "Unreachable"
        servers = cls._get_servers(client_conn.timestamp_start)
        return client_conn.transport_protocol == "tcp" and any(
            (server_conn.address and server_conn.address == ws_address)
            or (client_conn.sni and client_conn.sni == ws_address[0])
            for ws_address in servers
        )

    @classmethod
    def get_websocket_encryption_key(cls, flow: Flow) -> bytes | None:
        if data := cls._get_devlogin_data(flow.timestamp_created):
            return data["encrypt_key"].encode()

    @classmethod
    def get_signature_secret(cls, flow: HTTPFlow) -> str:
        if flow_path(flow) == "/opendevice/register":
            return PRODUCT_KEY
        elif data := cls._get_register_data(flow.timestamp_created):
            return data["data"]["access_secret"]
        assert False

    @classmethod
    def get_websocket_flow(cls) -> TCPFlow | None:
        for flow in reversed(get_flows()):
            if (
                flow.live
                and cls.is_websocket_connection(flow)
                and isinstance(flow, TCPFlow)
            ):
                return flow


class Multipart:
    def __init__(self, content: bytes):
        self._content = content

    @property
    def content(self) -> bytes:
        return self._content

    def get_data(self) -> dict[str, str]:
        name_start = 0
        form_data = {}

        while (name_start := self._content.find(b'name="', name_start)) > 0:
            name_start += 6
            name_end = self._content.find(b'"', name_start)
            name = self._content[name_start:name_end].decode()
            value_start = self._content.find(b"\r\n\r\n", name_end) + 4
            value_end = self._content.find(b"\r\n", value_start)
            value = self._content[value_start:value_end].decode()
            form_data[name] = value

        return form_data

    def set_data(self, name: str, value: str):
        name_idx = self._content.find(f'name="{name}"'.encode())
        if name_idx < 0:
            return
        value_start = self._content.find(b"\r\n\r\n", name_idx) + 4
        value_end = self._content.find(b"\r\n", value_start)
        self._content = (
            self._content[:value_start] + value.encode() + self._content[value_end:]
        )


class ReplaceTimestamp:
    def __init__(self):
        # TODO: Make this generic and move it to the FlowManager
        self._ts = 0
        self._ts_time = 0

    def _get_ts(self) -> int:
        return int(time() - self._ts_time) + self._ts

    def _set_ts(self, ts: int):
        self._ts = ts
        self._ts_time = time()

    def request(self, flow: HTTPFlow):
        path = flow_path(flow)
        if path == "/opendevice/register" or path == "/opendevice/devlogin":
            content = flow.request.content
            mp = Multipart(content)
            mp.set_data("timestamp", str(self._get_ts()))  # override timestamp
            form_data = mp.get_data()
            form_data.pop("signature")  # remove signature from dict
            secret = FlowManager.get_signature_secret(flow)
            signature = compute_signature(secret, form_data)  # recompute signature
            mp.set_data("signature", signature)
            content = mp.content
            flow.request.content = content

    def response(self, flow: HTTPFlow):
        path = flow_path(flow)
        if path == "/opendevice/startup_data":
            content = flow.response.content
            data = json.loads(content)
            self._set_ts(data["timestamp"])
            data["timestamp"] = 1600000000  # random timestamp
            content = json.dumps(data).encode()
            flow.response.content = content


class FixMeShareWebSocket:
    def next_layer(self, nextlayer: NextLayer):
        context = nextlayer.context
        if FlowManager.is_websocket_connection(context):
            nextlayer.layer = TCPLayer(context)


class InjectMeShareWebSocket:
    def _encrypt(self, flow: TCPFlow, payload: bytes) -> bytes | None:
        if key := FlowManager.get_websocket_encryption_key(flow):
            cipher = Cipher(algorithms.AES(key), modes.ECB())
            encryptor = cipher.encryptor()
            if (block_overflow := len(payload) % 16) > 0:
                payload += b"\x00" * (16 - block_overflow)
            return encryptor.update(payload) + encryptor.finalize()

    def _create_ws_frame(
        self, payload: bytes, masking_key: int | None = None
    ) -> bytes | None:
        header = [
            0b11000001,  # FIN + RSV1 + Opcode::Text
        ]
        is_masked = (1 if masking_key is not None else 0) << 7

        if (payload_len := len(payload)) < 126:
            header.append(payload_len | is_masked)
        elif payload_len < 0x10000:
            header.append(126 | is_masked)
            header.extend(payload_len.to_bytes(2, "big"))
        else:
            return None

        if masking_key is not None:
            masking_key_bytes = masking_key.to_bytes(4, "big")
            header.extend(masking_key_bytes)
            payload = xor_payload(payload, masking_key_bytes)

        return bytes(header) + payload

    @command.command("inject.meshare")
    def inject(self, json_string: str):
        if not (flow := FlowManager.get_websocket_flow()):
            logging.log(ALERT, "Could find an active MeShare WebSocket flow")
        elif not (payload := self._encrypt(flow, json_string.encode())):
            logging.log(ALERT, "Could not encrypt payload!")
        else:
            ws_frame = self._create_ws_frame(payload)
            mitmproxy_ctx.master.commands.call("inject.tcp", flow, True, ws_frame)


class MeShareWebSocket(contentviews.Contentview):
    def _decode_websocket_frame(
        self, data: bytes
    ) -> tuple[bool, bool, bool, bool, int, int, bytes]:
        header_length = 2

        fin = bool((data[0] >> 7) & 1)
        rsv1 = bool((data[0] >> 6) & 1)
        rsv2 = bool((data[0] >> 5) & 1)
        rsv3 = bool((data[0] >> 4) & 1)
        opcode = data[0] & 0xF

        masked = bool(data[1] >> 7)
        content_length = data[1] & 0x7F

        if content_length == 126:
            content_length = int.from_bytes(data[2:4], "big")
            header_length += 2
        elif content_length == 127:
            content_length = int.from_bytes(data[2:10], "big")
            header_length += 8

        payload = data[header_length:]
        if masked:
            payload = xor_payload(payload[4:], payload[:4])
            content_length -= 4

        return (fin, rsv1, rsv2, rsv3, opcode, content_length, payload)

    def _data_to_str(self, data: bytes) -> str:
        try:
            # Unsafe, but who cares at this point
            return data.decode().strip()
        except UnicodeDecodeError:
            return "\n".join(f"{o}: {x}  {s}" for o, x, s in strutils.hexdump(data))

    def _format_websocket(
        self,
        fin: bool,
        rsv1: bool,
        rsv2: bool,
        rsv3: bool,
        opcode: int,
        content_length: int,
        header_info: dict[str, str],
        data: bytes,
    ):
        info_str = f"""
WebSocket frame info:
- Bits: [ {"FIN" if fin else "   "} {"RSV1" if rsv1 else "    "} {"RSV2" if rsv2 else "    "} {"RSV3" if rsv3 else "    "} ]
- Opcode: {opcode}
- Content length: {content_length}
        """.strip()
        data_str = self._data_to_str(data)
        if len(header_info) > 0:
            header_info_str = "MeShare header info:\n"
            header_info_str += "\n".join(
                f"- {name}: {value}" for name, value in header_info.items()
            )
        else:
            # Shut up pyright
            header_info_str = None
        return (
            f"{info_str}\r\n\r\n{header_info_str}\r\n\r\n{data_str}"
            if len(header_info) > 0
            else f"{info_str}\r\n\r\n{data_str}"
        )

    def _decrypt(self, flow: Flow, data: bytes) -> bytes:
        if not (key := FlowManager.get_websocket_encryption_key(flow)):
            raise Exception("Could not find decryption key in flows :(")
        cipher = Cipher(algorithms.AES(key), modes.ECB())
        decryptor = cipher.decryptor()
        return decryptor.update(data) + decryptor.finalize()

    def _parse_key_id(self, ident: int, payload: bytes) -> None | str:
        key_id_pkt = payload[2 : 2 + ident - 2]
        key_id_len = int.from_bytes(key_id_pkt[:2], "big")
        if key_id_len + 4 == ident:
            return key_id_pkt[2:].decode()

    def _decode_message(self, flow: Flow, data: bytes, from_client: bool) -> str:
        fin, rsv1, rsv2, rsv3, opcode, content_length, payload = (
            self._decode_websocket_frame(data)
        )

        header_info = {}
        if from_client:
            header_length = int.from_bytes(payload[:2], "big")
            header_info["Length"] = str(header_length)
            if key_id := self._parse_key_id(header_length, payload):
                header_info["Key ID"] = key_id
            payload = payload[header_length:]

        decrypted = self._decrypt(flow, payload)

        return self._format_websocket(
            fin,
            rsv1,
            rsv2,
            rsv3,
            opcode,
            content_length,
            header_info,
            decrypted,
        )

    def prettify(self, data: bytes, metadata: contentviews.Metadata) -> str:
        if metadata.tcp_message is None:
            return "Not a TCP message!"
        elif b"HTTP/1.1" in data:
            return data.decode()
        else:
            from_client = metadata.tcp_message.from_client
            return self._decode_message(metadata.flow, data, from_client)

    def render_priority(self, _: bytes, metadata: contentviews.Metadata) -> float:
        if metadata.flow and FlowManager.is_websocket_connection(metadata.flow):
            return 2
        else:
            return 0


contentviews.add(MeShareWebSocket)
addons = [ReplaceTimestamp(), FixMeShareWebSocket(), InjectMeShareWebSocket()]
