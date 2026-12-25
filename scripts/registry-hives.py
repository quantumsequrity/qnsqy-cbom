#!/usr/bin/env python3
"""Write what the checks of the registry of Windows need.

    registry-hives.py <folder> <certificate in DER>

For each hive there are two files: the settings as an export (`SYSTEM.reg`),
and a hive with nothing in it (`SYSTEM`), into which a real program writes
them. The layout of the empty hive is the one of the description of the format
by Maxim Suhanov. No key and no password is in them: what stands for a secret
is filler.
"""

import pathlib
import struct
import sys

MACHINE = "HKEY_LOCAL_MACHINE"
SCHANNEL = r"ControlSet001\Control\SecurityProviders\SCHANNEL"
SSL = r"Cryptography\Configuration"
VERSION = r"Microsoft\Windows\CurrentVersion"
ALL = 0xFFFFFFFF


def text(value):
    return '"' + value + '"'


def words(values):
    data = ("\0".join(values) + "\0\0").encode("utf-16-le")
    return "hex(7):" + ",".join(f"{byte:02x}" for byte in data)


def data(content):
    return "hex:" + ",".join(f"{byte:02x}" for byte in content)


def entry(certificate, *more):
    """An entry of a certificate store: a list of properties, of which the one
    with the number 32 is the certificate."""
    parts = [*more, (32, certificate)]
    return data(b"".join(struct.pack("<III", n, 1, len(c)) + c for n, c in parts))


def hives(certificate):
    stores = r"Microsoft\SystemCertificates"
    yield "SYSTEM", MACHINE + r"\SYSTEM", [
        ("Select", "Current", 1),
        (SCHANNEL + r"\Protocols\TLS 1.0\Server", "Enabled", ALL),
        (SCHANNEL + r"\Protocols\TLS 1.0\Server", "DisabledByDefault", 0),
        (SCHANNEL + r"\Protocols\TLS 1.2\Client", "Enabled", 1),
        (SCHANNEL + r"\Protocols\SSL 3.0\Client", "Enabled", 0),
        (SCHANNEL + r"\Ciphers\RC4 128/128", "Enabled", ALL),
        (SCHANNEL + r"\Hashes\MD5", "Enabled", 1),
        (SCHANNEL + r"\KeyExchangeAlgorithms\Diffie-Hellman", "ClientMinKeyBitLength", 1024),
        (SCHANNEL + r"\KeyExchangeAlgorithms\PKCS", "ClientMinKeyBitLength", 2048),
        (r"ControlSet001\Control" + "\\" + SSL + r"\Local\SSL\00010002", "Functions",
         words(["TLS_AES_256_GCM_SHA384", "TLS_RSA_WITH_RC4_128_MD5"])),
        (r"ControlSet001\Control\Lsa", "LmCompatibilityLevel", 3),
        (r"ControlSet001\Control\Lsa\FipsAlgorithmPolicy", "Enabled", 1),
        (r"ControlSet001\Services\LanmanServer\Parameters", "RequireSecuritySignature", 1),
        (r"ControlSet001\Control\Terminal Server", "fDenyTSConnections", 0),
        (r"ControlSet001\Control\Terminal Server\WinStations\RDP-Tcp", "SecurityLayer", 0),
        (r"ControlSet001\Control\Terminal Server\WinStations\RDP-Tcp", "MinEncryptionLevel", 3),
        # An older set, which does not count.
        (r"ControlSet002\Control\SecurityProviders\SCHANNEL\Hashes\SHA", "Enabled", 1),
    ]
    yield "SOFTWARE", MACHINE + r"\SOFTWARE", [
        ("Policies\\Microsoft\\" + SSL + r"\SSL\00010002", "Functions",
         text("TLS_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA")),
        ("Policies\\Microsoft\\" + SSL + r"\SSL\00010002", "EccCurves",
         words(["NistP384", "curve25519"])),
        (r"Microsoft\.NETFramework\v4.0.30319", "SchUseStrongCrypto", 1),
        (VERSION + r"\Internet Settings\WinHttp", "DefaultSecureProtocols", 0xA00),
        (VERSION + r"\Policies\System\Kerberos\Parameters", "SupportedEncryptionTypes", 0x1C),
        (stores + r"\ROOT\Certificates\0011", "Blob", entry(certificate, (3, b"\x07" * 20))),
        (stores + r"\Disallowed\Certificates\0011", "Blob", entry(certificate)),
    ]
    yield "NTUSER.DAT", "HKEY_CURRENT_USER", [
        ("Software\\" + VERSION + r"\Internet Settings", "SecureProtocols", 0xA80),
        ("Software\\" + stores + r"\My\Certificates\0022", "Blob",
         entry(certificate, (2, b"FILLER of the container of a key"))),
    ]
    yield "SAM", MACHINE + r"\SAM", [
        (r"SAM\Domains\Account\Users\000001F4", "V", data(b"FILLER of a password hash")),
    ]


def export(root, settings):
    """The keys in their order, each behind the one it is in."""
    keys = {}
    for path, name, value in settings:
        parts = path.split("\\")
        for end in range(1, len(parts) + 1):
            keys.setdefault("\\".join(parts[:end]), [])
        if isinstance(value, int):
            value = f"dword:{value:08x}"
        keys[path].append(f'"{name}"={value}')
    lines = ["Windows Registry Editor Version 5.00", ""]
    for path, values in keys.items():
        lines += [f"[{root}\\{path}]", *values, ""]
    return "\n".join(lines) + "\n"


def cell(content):
    size = (len(content) + 4 + 7) // 8 * 8
    return struct.pack("<i", -size) + content.ljust(size - 4, b"\0")


def empty():
    """A hive with one key, which has nothing in it."""
    none = 0xFFFFFFFF
    # Rights that are given to nobody, in a cell of their own.
    rights = struct.pack("<BBHIIII", 1, 0, 0x8000, 0, 0, 0, 0)
    owner = 32
    rights = cell(b"sk\0\0" + struct.pack("<IIII", owner, owner, 1, len(rights)) + rights)
    key = bytearray(b"nk" + struct.pack("<H", 0x2C) + bytes(72))
    for at, number in ((16, none), (28, none), (32, none), (40, none), (44, owner), (48, none)):
        struct.pack_into("<I", key, at, number)
    struct.pack_into("<H", key, 72, 4)
    first = owner + len(rights)
    area = b"hbin" + struct.pack("<II", 0, 4096) + bytes(20) + rights + cell(bytes(key) + b"ROOT")
    area += struct.pack("<i", 4096 - len(area))
    head = bytearray(b"regf".ljust(4096, b"\0"))
    for at, number in ((4, 1), (8, 1), (20, 1), (24, 5), (32, 1), (36, first), (40, 4096), (44, 1)):
        struct.pack_into("<I", head, at, number)
    check = 0
    for (group,) in struct.iter_unpack("<I", bytes(head[:508])):
        check ^= group
    struct.pack_into("<I", head, 508, check)
    return bytes(head) + area.ljust(4096, b"\0")


def main():
    folder = pathlib.Path(sys.argv[1])
    certificate = pathlib.Path(sys.argv[2]).read_bytes()
    for name, root, settings in hives(certificate):
        (folder / name).write_bytes(empty())
        (folder / (name + ".reg")).write_text(export(root, settings), encoding="ascii")
        (folder / (name + ".root")).write_text(root + "\n", encoding="ascii")


if __name__ == "__main__":
    main()
