"""Ask a Device for its system description over SNMPv2c with the default "public" community."""

from __future__ import annotations

import asyncio
import random

from .model import Detail

SYS_DESCR = "1.3.6.1.2.1.1.1.0"
SYS_NAME = "1.3.6.1.2.1.1.5.0"

_INTEGER, _OCTET_STRING, _NULL, _OID, _SEQUENCE = 0x02, 0x04, 0x05, 0x06, 0x30
_GET_REQUEST, _RESPONSE = 0xA0, 0xA2


async def query(ip: str, timeout: float = 1.5) -> list[Detail]:
    loop = asyncio.get_running_loop()
    request_id = random.randrange(1, 2**31)
    answer: asyncio.Future[bytes] = loop.create_future()

    class Protocol(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr) -> None:
            if not answer.done():
                answer.set_result(data)

    transport, _ = await loop.create_datagram_endpoint(Protocol, remote_addr=(ip, 161))
    try:
        transport.sendto(encode_get(request_id, [SYS_DESCR, SYS_NAME]))
        values = decode_response(await asyncio.wait_for(answer, timeout), request_id)
    except (TimeoutError, ValueError, OSError):
        return []
    finally:
        transport.close()

    found = []
    if values.get(SYS_DESCR):
        found.append(Detail("system", values[SYS_DESCR], "snmp", "observed"))
    if values.get(SYS_NAME):
        found.append(Detail("hostname", values[SYS_NAME], "snmp", "observed"))
    return found


def encode_get(request_id: int, oids: list[str], community: str = "public") -> bytes:
    bindings = b"".join(_tlv(_SEQUENCE, _tlv(_OID, _encode_oid(oid)) + _tlv(_NULL, b"")) for oid in oids)
    pdu = _tlv(_GET_REQUEST, _int(request_id) + _int(0) + _int(0) + _tlv(_SEQUENCE, bindings))
    return _tlv(_SEQUENCE, _int(1) + _tlv(_OCTET_STRING, community.encode()) + pdu)


def decode_response(data: bytes, request_id: int) -> dict[str, str]:
    """Map OID -> string value for every OCTET STRING in a GetResponse. Raises ValueError if malformed."""
    tag, message, _ = _read(data, 0)
    if tag != _SEQUENCE:
        raise ValueError("not an SNMP message")
    parts = _children(message)
    if len(parts) < 3 or parts[2][0] != _RESPONSE:
        raise ValueError("not a GetResponse")
    pdu = _children(parts[2][1])
    if len(pdu) < 4 or _to_int(pdu[0][1]) != request_id or _to_int(pdu[1][1]) != 0:
        raise ValueError("unexpected request id or error status")
    values = {}
    for _, binding in _children(pdu[3][1]):
        pair = _children(binding)
        if len(pair) == 2 and pair[0][0] == _OID and pair[1][0] == _OCTET_STRING:
            values[_decode_oid(pair[0][1])] = pair[1][1].decode(errors="replace").strip()
    return values


def _tlv(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 0x80:
        length = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + value


def _int(value: int) -> bytes:
    return _tlv(_INTEGER, value.to_bytes((value.bit_length() + 8) // 8 or 1, "big", signed=True))


def _encode_oid(oid: str) -> bytes:
    nums = [int(n) for n in oid.split(".")]
    out = bytearray([40 * nums[0] + nums[1]])
    for n in nums[2:]:
        chunk = [n & 0x7F]
        while n > 0x7F:
            n >>= 7
            chunk.append(0x80 | (n & 0x7F))
        out.extend(reversed(chunk))
    return bytes(out)


def _decode_oid(raw: bytes) -> str:
    if not raw:
        raise ValueError("empty OID")
    nums = [raw[0] // 40, raw[0] % 40]
    n = 0
    for byte in raw[1:]:
        n = (n << 7) | (byte & 0x7F)
        if not byte & 0x80:
            nums.append(n)
            n = 0
    return ".".join(map(str, nums))


def _to_int(raw: bytes) -> int:
    return int.from_bytes(raw, "big", signed=True)


def _read(data: bytes, pos: int) -> tuple[int, bytes, int]:
    """Read one TLV at pos; return (tag, value, position after it)."""
    if pos + 2 > len(data):
        raise ValueError("truncated")
    tag, length = data[pos], data[pos + 1]
    pos += 2
    if length & 0x80:
        size = length & 0x7F
        if size == 0 or size > 4 or pos + size > len(data):
            raise ValueError("bad length")
        length = int.from_bytes(data[pos : pos + size], "big")
        pos += size
    if pos + length > len(data):
        raise ValueError("truncated")
    return tag, data[pos : pos + length], pos + length


def _children(data: bytes) -> list[tuple[int, bytes]]:
    items, pos = [], 0
    while pos < len(data):
        tag, value, pos = _read(data, pos)
        items.append((tag, value))
    return items
