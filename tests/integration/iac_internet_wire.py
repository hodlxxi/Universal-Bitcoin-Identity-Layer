"""Bounded TURN UDP acceptance probe for the disposable peer namespace."""

import base64
import hashlib
import hmac
import os
import socket
import struct
import sys
import time
from contextlib import closing
from pathlib import Path

HEADER = struct.Struct("!HHI12s")
ATTR = struct.Struct("!HH")
MAGIC = 0x2112A442
ALLOCATE = ((0x19, b"\x11\x00\x00\x00"),)
RELAY_PORTS = range(20000, 20016)


def require(condition, reason):
    if not condition:
        sys.exit("IAC Internet transport gate: " + reason)


def attribute(kind, value):
    return ATTR.pack(kind, len(value)) + value + b"\x00" * (-len(value) % 4)


def message(method, transaction, fields, key=None):
    body = b"".join(attribute(kind, value) for kind, value in fields)
    header = HEADER.pack(method, len(body) + (24 if key else 0), MAGIC, transaction)
    integrity = attribute(8, hmac.digest(key, header + body, "sha1")) if key else b""
    return header + body + integrity


def parse(packet):
    kind, size, magic, transaction = HEADER.unpack_from(packet)
    require(magic == MAGIC and HEADER.size + size == len(packet), "invalid TURN response")
    fields = {}
    offset = HEADER.size
    while offset < len(packet):
        field, length = ATTR.unpack_from(packet, offset)
        end = offset + ATTR.size + length
        require(end <= len(packet), "truncated TURN response")
        fields.setdefault(field, (packet[offset + ATTR.size : end], offset))
        offset = end + (-length % 4)
    return kind, transaction, fields


def xor_address(address, port):
    numeric = int.from_bytes(socket.inet_aton(address), "big")
    return struct.pack("!HHI", 1, port ^ (MAGIC >> 16), numeric ^ MAGIC)


def decode_address(encoded):
    family, port, address = struct.unpack("!HHI", encoded)
    require(family == 1, "relay did not advertise IPv4")
    return socket.inet_ntoa((address ^ MAGIC).to_bytes(4, "big")), port ^ (MAGIC >> 16)


class Allocation:
    def __init__(self, source, server):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(2)
        self.sock.bind((source, 0))
        self.sock.connect((server, 13478))
        self.key = None
        self.auth = ()

    def close(self):
        self.sock.close()

    def request(self, method, fields):
        transaction = os.urandom(12)
        self.sock.send(message(method, transaction, (*self.auth, *fields), self.key))
        try:
            reply = self.sock.recv(2048)
        except TimeoutError:
            sys.exit(f"IAC Internet transport gate: timed out waiting for TURN method {method:#x}")
        kind, rx, received = parse(reply)
        require(rx == transaction and kind in (method | 0x100, method | 0x110), "unexpected TURN response")
        if kind & 0x10:
            code = received[9][0]
            return code[2] * 100 + code[3], received
        require(self.key is not None and 8 in received, "unsigned TURN success")
        signature, offset = received[8]
        header = HEADER.pack(kind, offset + 24 - HEADER.size, MAGIC, transaction)
        expected = hmac.digest(self.key, header + reply[HEADER.size : offset], "sha1")
        require(hmac.compare_digest(signature, expected), "TURN success integrity mismatch")
        return 200, {field: entry for field, entry in received.items() if entry[1] < offset}

    def reserve(self, secret, expiry, label):
        status, fields = self.request(3, ALLOCATE)
        require(status == 401, "anonymous request did not receive a 401 challenge")
        realm = fields[0x14][0]
        nonce = fields[0x15][0]
        require(realm == b"call.hodlxxi.com" and nonce, "unexpected TURN realm or nonce")
        user = f"{int(time.time()) + expiry}:{label}".encode()
        password = base64.b64encode(hmac.digest(secret, user, "sha1"))
        # RFC TURN long-term credentials use MD5 as the integrity key derivation.
        self.key = hashlib.md5(b":".join((user, realm, password)), usedforsecurity=False).digest()
        self.auth = ((6, user), (0x14, realm), (0x15, nonce))
        status, fields = self.request(3, ALLOCATE)
        return status, decode_address(fields[0x16][0]) if status == 200 else None

    def permission(self, endpoint):
        return self.request(8, ((0x12, xor_address(*endpoint)),))[0]

    def send(self, endpoint, payload):
        self.sock.send(message(0x16, os.urandom(12), ((0x12, xor_address(*endpoint)), (0x13, payload))))

    def receive(self, endpoint, payload):
        try:
            packet = self.sock.recv(2048)
        except TimeoutError:
            sys.exit("IAC Internet transport gate: timed out waiting for relayed payload")
        kind, _, fields = parse(packet)
        require(
            kind == 0x17 and decode_address(fields[0x12][0]) == endpoint and fields[0x13][0] == payload,
            "relayed payload or sender did not match",
        )

    def release(self):
        require(self.request(4, ((0x0D, b"\x00" * 4),))[0] == 200, "allocation release failed")


def blocked(source, server, port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(0.25)
        sock.bind((source, 0))
        sock.connect((server, port))
        sock.send(message(3, os.urandom(12), ALLOCATE))
        try:
            sock.recv(1024)
        except (TimeoutError, ConnectionRefusedError):
            return
        require(False, "unauthorized ingress received a response")


def main(secret_file, address, edge, allowed, third):
    require({name for _, name in socket.if_nameindex()} == {"lo", "iac-peer"}, "unexpected peer network")
    secret = Path(secret_file).read_bytes().strip()
    for credential, expiry in ((b"wrong", 300), (secret, -30)):
        with closing(Allocation(allowed, address)) as invalid:
            status, _ = invalid.reserve(credential, expiry, "denied")
            require(status in (401, 441), "invalid or expired TURN credential allowed")

    with closing(Allocation(allowed, address)) as alice, closing(Allocation(allowed, address)) as bob:
        a_ok, a = alice.reserve(secret, 300, "synthetic-alice")
        b_ok, b = bob.reserve(secret, 300, "synthetic-bob")
        require(a_ok == b_ok == 200 and a != b, "independent TURN allocations failed")
        require(all(ip == address and port in RELAY_PORTS for ip, port in (a, b)), "unexpected advertised relay")
        require(alice.permission((edge, 20000)) == 403, "unrelated peer permission was allowed")
        require(alice.permission(b) == bob.permission(a) == 200, "local relay peer permission failed")
        blocked(third, address, 13478)
        for port in RELAY_PORTS:
            blocked(allowed, address, port)
        for _ in range(2):
            for sender, recipient, source, target in ((alice, bob, a, b), (bob, alice, b, a)):
                payload = os.urandom(16)
                sender.send(target, payload)
                recipient.receive(source, payload)
        # TURN permissions authorize IPs, so the independent UID firewall must enforce the port range.
        alice.send((address, 19999), b"dropped-off-range-fixture")
        with (
            closing(Allocation(allowed, address)) as second_alice,
            closing(Allocation(allowed, address)) as second_bob,
            closing(Allocation(allowed, address)) as excess,
        ):
            alice_code, second_a = second_alice.reserve(secret, 300, "synthetic-alice")
            bob_code, second_b = second_bob.reserve(secret, 300, "synthetic-bob")
            require(alice_code == bob_code == 200 and len({a, b, second_a, second_b}) == 4, "four grants must fit")
            require(excess.reserve(secret, 300, "synthetic-excess")[0] == 486, "fifth allocation exceeded quota")
            second_alice.release()
            second_bob.release()
        alice.release()
        bob.release()
    print(
        "Wire gate: two exact bounded relay allocations exchanged 4/4 UDP payloads. "
        "Four allocations fit; a fifth, invalid and expired credentials, and unrelated peer permissions were denied."
    )


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except (OSError, KeyError, struct.error) as error:
        sys.exit("IAC Internet transport gate aborted: " + type(error).__name__)
