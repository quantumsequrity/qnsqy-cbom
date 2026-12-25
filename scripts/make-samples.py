#!/usr/bin/env python3
"""Make the sample files of docs/samples that docs/GUIDE.md works on.

    make-samples.py            write them again
    make-samples.py --check    stop with 1 when a file is not what this makes

Everything in them is made up for the pages. No key, no password and no
connection of anybody is in them: where a format wants random bytes or a key,
the bytes just count upwards. The one certificate is the one of the sample
server, and its private key was thrown away when it was made.
"""

import base64
import io
import json
import os
import struct
import sys
import tarfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, "docs", "samples")


def filler(length):
    """Bytes that count upwards."""
    return bytes(n % 251 for n in range(length))


def certificate():
    with open(os.path.join(SAMPLES, "server/etc/ssl/shop.pem"), encoding="ascii") as handle:
        lines = [line for line in handle.read().split("\n") if line and not line.startswith("-----")]
    return base64.b64decode("".join(lines))


# A recording of two connections -------------------------------------------

def extension(number, body):
    return struct.pack(">HH", number, len(body)) + body


def handshake(kind, body):
    return bytes([kind]) + len(body).to_bytes(3, "big") + body


def record(body, version=0x0303):
    return struct.pack(">BHH", 22, version, len(body)) + body


def hello(kind, version, suites, extensions):
    """A ClientHello (1) or a ServerHello (2)."""
    body = struct.pack(">H", version) + filler(32) + b"\0"
    if kind == 1:
        body += struct.pack(">H", 2 * len(suites)) + b"".join(struct.pack(">H", s) for s in suites) + b"\1\0"
    else:
        body += struct.pack(">H", suites[0]) + b"\0"
    listed = b"".join(extensions)
    return handshake(kind, body + struct.pack(">H", len(listed)) + listed)


def server_name(name):
    entry = b"\0" + struct.pack(">H", len(name)) + name
    return extension(0, struct.pack(">H", len(entry)) + entry)


def groups(*numbers):
    return extension(10, struct.pack(">H", 2 * len(numbers)) + b"".join(struct.pack(">H", n) for n in numbers))


def key_shares(group, length, of_client):
    share = struct.pack(">HH", group, length) + filler(length)
    return extension(51, struct.pack(">H", len(share)) + share if of_client else share)


def packets(port, client_says, server_says):
    """The packets of one TCP connection: who sends, flags, and what."""
    client, server = 1000, 5000
    yield port, 443, client, 0, 0x02, b""
    yield 443, port, server, client + 1, 0x12, b""
    client, server = client + 1, server + 1
    yield port, 443, client, server, 0x10, b""
    for sender, message in ((0, client_says), (1, server_says)):
        for at in range(0, len(message), 1400):
            part = message[at:at + 1400]
            if sender == 0:
                yield port, 443, client, server, 0x18, part
                client += len(part)
            else:
                yield 443, port, server, client, 0x18, part
                server += len(part)


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def capture():
    certificates = len(certificate()).to_bytes(3, "big") + certificate()
    certificates = handshake(11, len(certificates).to_bytes(3, "big") + certificates)
    connections = [
        # An old till: TLS 1.0, the key sent under RSA, Triple DES.
        (49152,
         record(hello(1, 0x0301, [0x002F, 0x000A], [server_name(b"shop.example")]), 0x0301),
         record(hello(2, 0x0301, [0x000A], []) + certificates + handshake(14, b""), 0x0301)),
        # A new browser: TLS 1.3 with a hybrid key exchange.
        (49153,
         record(hello(1, 0x0303, [0x1302, 0x1301],
                      [server_name(b"shop.example"), groups(0x11EC, 29), extension(43, b"\x02\x03\x04"),
                       key_shares(0x11EC, 1216, True)]), 0x0301),
         record(hello(2, 0x0303, [0x1302], [extension(43, b"\x03\x04"), key_shares(0x11EC, 1120, False)]))),
    ]
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    seconds = 1797940800
    names = {443: bytes([192, 0, 2, 10])}
    for port, client_says, server_says in connections:
        names[port] = bytes([192, 0, 2, 77])
        for number, (source, goal, sent, seen, flags, data) in enumerate(packets(port, client_says, server_says)):
            tcp = struct.pack(">HHIIBBHHH", source, goal, sent, seen, 0x50, flags, 65535, 0, 0)
            pseudo = names[source] + names[goal] + struct.pack(">BBH", 0, 6, len(tcp) + len(data))
            tcp = tcp[:16] + struct.pack(">H", checksum(pseudo + tcp + data)) + tcp[18:]
            ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 40 + len(data), number, 0x4000, 64, 6, 0,
                             names[source], names[goal])
            ip = ip[:10] + struct.pack(">H", checksum(ip)) + ip[12:]
            frame = bytes(12) + b"\x08\x00" + ip + tcp + data
            out += struct.pack("<IIII", seconds, number * 1000, len(frame), len(frame)) + frame
        seconds += 1
    return out


# A container image --------------------------------------------------------

def tar(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in files:
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            entry.mode = 0o644
            archive.addfile(entry, io.BytesIO(data))
    return out.getvalue()


def compact(value):
    return json.dumps(value, separators=(",", ":")).encode()


def image():
    """An image as `docker save` writes it. Its second layer removes a file of the first."""
    with open(os.path.join(SAMPLES, "server/etc/nginx/nginx.conf"), "rb") as handle:
        settings = handle.read()
    with open(os.path.join(SAMPLES, "server/etc/ssl/shop.pem"), "rb") as handle:
        shop = handle.read()
    first = tar([("etc/nginx/nginx.conf", settings), ("etc/ssl/shop.pem", shop)])
    second = tar([("etc/ssl/.wh.shop.pem", b""),
                  ("app/Hash.java", b'class Hash {\n  static Object of() throws Exception {\n'
                                    b'    return java.security.MessageDigest.getInstance("MD5");\n  }\n}\n')])
    config = compact({"architecture": "amd64", "os": "linux", "config": {},
                      "rootfs": {"type": "layers", "diff_ids": []}})
    manifest = compact([{"Config": "config.json", "RepoTags": ["shop:1"],
                         "Layers": ["layer1/layer.tar", "layer2/layer.tar"]}])
    return tar([("config.json", config), ("layer1/layer.tar", first), ("layer2/layer.tar", second),
                ("manifest.json", manifest)])


# Lists of key services, and an SBOM ---------------------------------------

def pretty(value):
    return (json.dumps(value, indent=2) + "\n").encode()


def aws(number, spec, usage):
    return {"KeyMetadata": {
        "AWSAccountId": "000000000000", "KeyId": f"00000000-0000-0000-0000-{number:012}",
        "Arn": f"arn:aws:kms:eu-west-1:000000000000:key/00000000-0000-0000-0000-{number:012}",
        "CreationDate": "2024-05-02T09:00:00+00:00", "Enabled": True, "Description": "",
        "KeyUsage": usage, "KeyState": "Enabled", "Origin": "AWS_KMS", "KeyManager": "CUSTOMER",
        "KeySpec": spec, "MultiRegion": False}}


def google(name, algorithm, level, purpose):
    path = f"projects/example/locations/europe-west1/keyRings/shop/cryptoKeys/{name}"
    return {"name": path, "purpose": purpose, "createTime": "2024-05-02T09:00:00Z",
            "versionTemplate": {"algorithm": algorithm, "protectionLevel": level}}


FILES = {
    "key-services/aws.json": lambda: pretty(aws(1, "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT"))
    + pretty(aws(2, "RSA_2048", "ENCRYPT_DECRYPT")) + pretty(aws(3, "ECC_NIST_P256", "SIGN_VERIFY")),
    "key-services/google.json": lambda: pretty([
        google("invoices", "EC_SIGN_P256_SHA256", "HSM", "ASYMMETRIC_SIGN"),
        google("backups", "GOOGLE_SYMMETRIC_ENCRYPTION", "SOFTWARE", "ENCRYPT_DECRYPT")]),
    "shop.sbom.json": lambda: pretty({
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "serialNumber": "urn:uuid:00000000-0000-4000-8000-000000000001", "version": 1,
        "metadata": {"component": {"type": "application", "bom-ref": "shop", "name": "shop", "version": "1.0"}},
        "components": [{"type": "library", "bom-ref": "pkg:maven/org.example/receipts@2.1", "name": "receipts",
                        "version": "2.1", "purl": "pkg:maven/org.example/receipts@2.1"}],
        "dependencies": [{"ref": "shop", "dependsOn": ["pkg:maven/org.example/receipts@2.1"]}]}),
    "shop.pcap": capture,
    "shop-image.tar": image,
}


def main():
    check = "--check" in sys.argv[1:]
    differ = []
    for name, make in FILES.items():
        path, data = os.path.join(SAMPLES, name), make()
        if check:
            if not os.path.exists(path) or open(path, "rb").read() != data:
                differ.append(name)
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(data)
        print(f"{name}: {len(data)} bytes")
    if differ:
        sys.exit("not what this script makes: " + ", ".join(differ))


if __name__ == "__main__":
    main()
