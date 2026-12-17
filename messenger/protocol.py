"""Length-prefixed UTF-8 JSON protocol over a reliable TCP stream."""
import json
import struct
import base64
from pathlib import Path

MAX_FILE = 5 * 1024 * 1024
MAX_FRAME = 8 * 1024 * 1024
MAX_TEXT = 4000

class ProtocolError(Exception):
    """A malformed or oversized protocol frame."""

def receive_exact(sock, count):
    """TCP recv may return fewer bytes than requested."""
    chunks = bytearray()
    while len(chunks) < count:
        part = sock.recv(count - len(chunks))
        if not part:
            raise EOFError("Connection closed")
        chunks.extend(part)
    return bytes(chunks)

def receive(sock):
    (size,) = struct.unpack("!I", receive_exact(sock, 4))
    if not 0 < size <= MAX_FRAME:
        raise ProtocolError("Invalid frame size")
    try:
        obj = json.loads(receive_exact(sock, size).decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ProtocolError("Invalid JSON") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("Expected JSON object")
    return obj

def send(sock, obj):
    payload = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()
    if not 0 < len(payload) <= MAX_FRAME:
        raise ProtocolError("Frame exceeds limit")
    sock.sendall(struct.pack("!I", len(payload)) + payload)

def encode_file(path):
    path = Path(path)
    with path.open("rb") as f:
        data = f.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise ValueError("Maximum file size is 5 MiB")
    return path.name, base64.b64encode(data).decode("ascii")

def decode_file(value):
    if not isinstance(value, str) or len(value) > ((MAX_FILE + 2)//3)*4:
        raise ValueError("Invalid or oversized file")
    data = base64.b64decode(value, validate=True)
    if len(data) > MAX_FILE:
        raise ValueError("Maximum file size is 5 MiB")
    return data

def safe_name(name):
    # Never treat a sender-controlled name as an actual filesystem path.
    if not isinstance(name, str) or not name or len(name) > 180 or name in {".", ".."} or any(c in name for c in '/\\:\x00') or any(ord(c)<32 for c in name):
        raise ValueError("Invalid filename")
    return name
