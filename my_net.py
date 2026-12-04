# my_net.py
# Sending and receiving whole messages over a TCP socket.
#
# In M2 the client sent ONE message and closed, so the server just read until
# the connection closed. Now there are several messages (handshake + many
# transactions), so each message is sent as:
#     [4-byte length][JSON bytes]
# The receiver reads the 4-byte length first, then exactly that many bytes.

import json
import struct   # standard library: pack numbers into bytes

MAX_MESSAGE = 1_000_000     # refuse anything bigger than 1 MB (stops memory attacks)


def send_msg(sock, obj):
    """Send a Python dict as one message."""
    data = json.dumps(obj).encode()
    sock.sendall(struct.pack(">I", len(data)) + data)   # ">I" = 4-byte big-endian number


def recv_exact(sock, n):
    """Keep calling recv until we have exactly n bytes (TCP may split data)."""
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:                    # other side closed the connection
            return None
        data += chunk
    return data


def recv_msg(sock):
    """Receive one message and return it as a dict (None if the connection closed)."""
    header = recv_exact(sock, 4)
    if header is None:
        return None
    (length,) = struct.unpack(">I", header)
    if length > MAX_MESSAGE:
        raise ValueError("Message too large")
    data = recv_exact(sock, length)
    if data is None:
        return None
    return json.loads(data.decode())