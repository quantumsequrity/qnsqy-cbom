#!/usr/bin/env python3
"""Old files and old settings, for scripts/legacy-check.sh.

    legacy-files.py make <folder>             make them, one folder for each
    legacy-files.py judge <program> <folder> [--update]
                                              scan each, compare with the table

The table is scripts/legacy-expected.tsv. It says for each thing how far the
tool gets with it, and which findings a full result holds.

Every key is made here, at run time, by the real tool or from filler bytes, in
the folder that is given. Passwords and secrets in the settings are filler.
Nothing of a key is printed.
"""

import base64
import json
import os
import re
import shutil
import struct
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
TABLE = os.path.join(HERE, "legacy-expected.tsv")
FILLER = b"Z" * 1024
OLD = "-provider legacy -provider default"
# The table of MD2 (RFC 1319, section 3.2).
MD2 = bytes.fromhex(
    "292e43c9a2d87c013d3654a1ecf0061362a705f3c0c7738c98932bd9bc4c82ca1e9b573cfdd4e01667426f18"
    "8a17e512be4ec4d6da9ede49a0fbf58ebb2fee7aa968799115b2073f94c210890b225f21807f5d9a5a903227"
    "353ecce7bff79703ff1930b348a5b5d1d75e922aac56aac64fb838d296a47db676fc6be29c7404f1459d7059"
    "64718720865bcf65e62da8021b6025adaeb0b9f61c46616934407e0f5547a323dd51af3ac35cf9cebac5ea26"
    "2c530d6e85288409d3dfcdf441814d526adc37c86cc1abfa24e17b080cbdb14a7888958be363e86de9cbd5fe"
    "3b001d39f2efb70e6658d0e4a67772f8eb754b0a314450b48fed1f1adb998d339f118314"
)


def md2(data):
    """The digest of RFC 1319. No tool makes it any more."""
    rest = 16 - len(data) % 16
    data += bytes([rest]) * rest
    check, last = bytearray(16), 0
    for at, byte in enumerate(data):
        last = check[at % 16] = check[at % 16] ^ MD2[byte ^ last]
    data += bytes(check)
    state = bytearray(48)
    for at in range(0, len(data), 16):
        block = data[at:at + 16]
        state[16:] = block + bytes(a ^ b for a, b in zip(state, block))
        last = 0
        for turn in range(18):
            for k in range(48):
                last = state[k] = state[k] ^ MD2[last]
            last = (last + turn) % 256
    return bytes(state[:16])


class Maker:
    def __init__(self, folder):
        self.root = os.path.join(folder, "things")
        self.keys = os.path.join(folder, "keys")
        os.makedirs(self.root)
        os.makedirs(self.keys)
        os.makedirs(os.path.join(folder, "gnupg"), mode=0o700)
        self.config = os.path.join(folder, "openssl.cnf")
        self.env = {**os.environ, "OPENSSL_CONF": self.config, "LC_ALL": "C", "K": self.keys,
                    "GNUPGHOME": os.path.join(folder, "gnupg")}
        self.settle("")

    def settle(self, start):
        """The settings of OpenSSL for everything that is made here, not those of the system."""
        with open(self.config, "w", encoding="ascii") as handle:
            handle.write(start + "[req]\ndistinguished_name = dn\n[dn]\n")

    def folder(self, thing):
        path = os.path.join(self.root, thing)
        os.makedirs(path, exist_ok=True)
        return path

    def write(self, thing, name, data):
        path = os.path.join(self.folder(thing), name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(data if isinstance(data, bytes) else data.encode())

    def run(self, command, cwd):
        return subprocess.run(["bash", "-c", "set -e; " + command], cwd=cwd, env=self.env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              stdin=subprocess.DEVNULL, check=False).returncode == 0

    def tool(self, thing, command):
        """Make a thing with the real tool. What cannot be made here is left out: judge() says so."""
        if not self.run(command, self.folder(thing)):
            shutil.rmtree(self.folder(thing))

    def output(self, command):
        return subprocess.run(["bash", "-c", command], cwd=self.keys, env=self.env, check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout

    def key(self, name):
        with open(os.path.join(self.keys, name), "rb") as handle:
            return handle.read()


def lines(data, width=64):
    text = base64.b64encode(data).decode()
    return "\n".join(text[i:i + width] for i in range(0, len(text), width))


def pem(label, data):
    return f"-----BEGIN {label}-----\n{lines(data)}\n-----END {label}-----\n"


def tlv(tag, body):
    size = bytes([len(body)]) if len(body) < 128 else bytes([0x81, len(body)])
    return bytes([tag]) + size + body


def ec_key(curve, size, point):
    """An EC private key whose secret number is 1. The point is the generator of the curve."""
    return pem("EC PRIVATE" + " KEY", tlv(0x30, tlv(2, b"\x01") + tlv(4, b"\0" * (size - 1) + b"\x01")
               + tlv(0xA0, tlv(6, bytes.fromhex(curve)))
               + tlv(0xA1, tlv(3, b"\0" + bytes.fromhex(point)))))


def mpi1(number):
    """A number as SSH version 1 and OpenPGP write it."""
    return struct.pack(">H", number.bit_length()) + number.to_bytes((number.bit_length() + 7) // 8, "big")


def mpi2(number):
    """A number as SSH version 2 writes it."""
    body = number.to_bytes(number.bit_length() // 8 + 1, "big")
    return struct.pack(">I", len(body)) + body


def string(body):
    return struct.pack(">I", len(body)) + body


def short(body):
    return struct.pack(">H", len(body)) + body


def compress(data):
    """What the Unix program compress writes: LZW with codes of 9 to 16 bits."""
    codes = {bytes([i]): i for i in range(256)}
    out, held, filled, width, written, free = bytearray(b"\x1f\x9d\x90"), 0, 0, 9, 0, 257

    def put(code):
        nonlocal held, filled, written
        held |= code << filled
        filled += width
        written += 1
        while filled >= 8:
            out.append(held & 0xFF)
            held >>= 8
            filled -= 8

    word = b""
    for value in data:
        longer = word + bytes([value])
        if longer in codes:
            word = longer
            continue
        put(codes[word])
        if free > (1 << width) - 1 and width < 16:
            # Codes are written in groups of eight, and a new width starts a new group.
            while written % 8:
                put(0)
            width += 1
        if free < 1 << 16:
            codes[longer] = free
            free += 1
        word = bytes([value])
    if word:
        put(codes[word])
    if filled:
        out.append(held & 0xFF)
    return bytes(out)


def make_keys(m):
    keys = """
        openssl genrsa -traditional -out r512.pem 512
        openssl genrsa -traditional -out r1024.pem 1024
        openssl dsaparam -genkey -out dsap.pem 1024
        openssl dsa -in dsap.pem -out d1024.pem"""
    certificates = """
        openssl req -x509 -new -key r1024.pem -md5 -subj '/O=Old Corp/CN=old.example' -days 9000 -out md5.crt
        openssl req -x509 -new -key r1024.pem -sha1 -subj '/O=Old Corp/CN=sha1.example' -days 9000 -out sha1.crt
        openssl req -x509 -new -key d1024.pem -sha1 -subj '/O=Old Corp/CN=dsa.example' -days 9000 -out dsa.crt
        openssl x509 -in md5.crt -outform DER -out md5.der"""
    if m.run(keys, m.keys):
        if m.run(certificates, m.keys):
            return
        # Fedora and Red Hat refuse signatures with SHA-1 unless it is asked for.
        m.settle("openssl_conf = start\n[start]\nalg_section = evp\n[evp]\nrh-allow-sha1-signatures = yes\n")
        if m.run(certificates, m.keys):
            return
    sys.exit("the OpenSSL of this computer cannot make the old keys and certificates (RSA 512, "
             "DSA 1024, MD5, SHA-1): nothing was checked")


def word_file_with_a_password():
    """The smallest file in the form of Word 97: a compound file ([MS-CFB]) with the stream
    WordDocument in the first sector, whose first record says "encrypted" ([MS-DOC] 2.5.2)."""
    header = bytes.fromhex("d0cf11e0a1b11ae1") + b"\0" * 16
    header += struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + b"\0" * 10
    # One sector of the table of sectors (2), the directory in sector 1.
    header += struct.pack("<IIIIIIII", 1, 1, 0, 4096, 0xFFFFFFFE, 0, 0xFFFFFFFE, 0)
    header += struct.pack("<I", 2) + b"\xff" * (512 - 80)
    record = struct.pack("<HHHHHHHI", 0xA5EC, 0xC1, 0, 0x409, 0, 0x1300, 0xBF, 52)
    document = record + FILLER[:512 - len(record)]
    def entry(name, kind, start, size):
        text = name.encode("utf-16-le")
        return (text.ljust(64, b"\0") + struct.pack("<HBB", len(text) + 2, kind, 1) + b"\xff" * 12
                + b"\0" * 36 + struct.pack("<IQ", start, size))
    directory = entry("Root Entry", 5, 0xFFFFFFFE, 0) + entry("WordDocument", 2, 0, 512)
    sectors = struct.pack("<III", 0xFFFFFFFE, 0xFFFFFFFE, 0xFFFFFFFD) + b"\xff" * 500
    return header[:512] + document + directory.ljust(512, b"\0") + sectors


def make_old_files(m):
    make_keys(m)
    modulus = int(m.output("openssl rsa -in r1024.pem -noout -modulus").split("=")[1], 16)
    text = m.output("openssl dsa -in d1024.pem -noout -text")

    def number(name):
        found = re.search(name + r":\s*((?:[ \t]*[0-9a-f:]+\n)+)", text)
        return int(re.sub(r"[:\s]", "", found.group(1)), 16)

    # Keys and keystores.
    m.tool("A01 RSA 512 private key, old PEM", "cp $K/r512.pem server.key")
    m.tool("A02 DSA 1024 private key, old PEM", "openssl dsa -in $K/d1024.pem -traditional -out dsa.key || cp $K/d1024.pem dsa.key")
    m.tool("A03 DH parameters 1024", "openssl dhparam -dsaparam -out dh1024.pem 1024")
    curves = "A04 EC keys on secp160r1, P-192 and sect163k1"
    m.write(curves, "a.pem", ec_key("2b81040008", 21, "044A96B5688EF573284664698968C38BB913CBFC8223A628553168947D59DCC912042351377AC5FB32"))
    m.write(curves, "b.pem", ec_key("2a8648ce3d030101", 24, "04188DA80EB03090F67CBF20EB43A18800F4FF0AFD82FF101207192B95FFC8DA78631011ED6B24CDD573F977A11E794811"))
    m.write(curves, "c.pem", ec_key("2b81040001", 21, "0402FE13C0537BBC11ACAA07D793DE4E6D5E5C94EEE80289070FB05D38FF58321F2E800536D538CCDAA3D9"))
    m.tool("A05 PEM key locked with single DES", f"openssl rsa {OLD} -in $K/r1024.pem -traditional -des -passout pass:x -out k.pem")
    m.tool("A06 PEM key locked with 3DES", f"openssl rsa {OLD} -in $K/r1024.pem -traditional -des3 -passout pass:x -out k.pem")
    m.tool("A07 PKCS 8 key locked with MD5 and DES", f"openssl pkcs8 {OLD} -topk8 -v1 PBE-MD5-DES -in $K/r1024.pem -passout pass:x -out k.p8")
    m.tool("A08 PKCS 12 with RC2-40 and SHA-1", "openssl pkcs12 -legacy -export -inkey $K/r1024.pem -in $K/sha1.crt -passout pass:x -out old.p12")
    m.tool("A09 Java keystore, JKS", "keytool -genkeypair -storetype JKS -keystore old.jks -storepass changeit -keypass changeit -alias a -dname CN=old -keyalg RSA -keysize 1024 -sigalg SHA1withRSA")
    m.tool("A10 Java keystore, JCEKS", "keytool -genkeypair -storetype JCEKS -keystore old.jceks -storepass changeit -keypass changeit -alias a -dname CN=old -keyalg DSA -keysize 1024")
    m.write("A11 SSH version 1 private key", "identity", b"SSH PRIVATE KEY FILE FORMAT 1.1\n\0" + b"\x03" + b"\0" * 4 + struct.pack(">I", 1024) + mpi1(modulus) + mpi1(65537) + string(b"old@host") + FILLER[:400])
    m.write("A12 SSH version 1 public key line", "authorized_keys", f"1024 65537 {modulus} old@host\n")
    dss = string(b"ssh-dss") + b"".join(mpi2(number(name)) for name in ("P", "Q", "G", "pub"))
    m.write("A13 ssh-dss public key line", "authorized_keys", f"ssh-dss {base64.b64encode(dss).decode()} old@host\n")
    rsa = lines(string(b"ssh-rsa") + mpi2(65537) + mpi2(modulus))
    m.write("A14 PuTTY key file version 2", "old.ppk", f"PuTTY-User-Key-File-2: ssh-rsa\nEncryption: aes256-cbc\nComment: old\nPublic-Lines: {rsa.count(chr(10)) + 1}\n{rsa}\nPrivate-Lines: 1\nAAAA\nPrivate-MAC: {'0' * 40}\n")
    inner = b"\x3f\x6f\xf9\xeb" + struct.pack(">I", 300) + string(b"if-modn{sign{rsa-pkcs1-sha1},encrypt{rsa-pkcs1v2-oaep}}") + string(b"3des-cbc") + FILLER[:200]
    label = "SSH2 ENCRYPTED PRIVATE" + " KEY"
    m.write("A15 private key of ssh.com", "id_old", f"---- BEGIN {label} ----\nComment: \"1024-bit rsa\"\n{lines(inner)}\n---- END {label} ----\n")
    m.tool("A16 OpenPGP key, DSA 1024 and ElGamal 1024", r"printf '%%no-protection\nKey-Type: DSA\nKey-Length: 1024\nSubkey-Type: ELG-E\nSubkey-Length: 1024\nName-Real: Old\nExpire-Date: 0\n%%commit\n' | gpg --batch --gen-key; gpg --batch --export > pub.gpg; test -s pub.gpg")
    body = b"\x03" + struct.pack(">I", 800000000) + b"\0\0" + b"\x01" + mpi1(modulus) + mpi1(65537)
    m.write("A17 PGP 2 key, version 3 packet", "pubring.pgp", b"\x99" + short(body) + b"\xb4\x08old user")
    gpg = "gpg --batch --pinentry-mode loopback --passphrase x --allow-old-cipher-algos"
    m.tool("A18 OpenPGP message with 3DES", f"echo x | {gpg} --cipher-algo 3DES --s2k-digest-algo SHA1 -c -o m.gpg")
    m.tool("A19 OpenPGP message with CAST5, no integrity check", f"echo x | {gpg} --rfc2440 --disable-mdc --cipher-algo CAST5 -c -o m.gpg")
    m.tool("A20 Microsoft PVK file and key blob", f"openssl rsa {OLD} -in $K/r1024.pem -outform PVK -pvk-none -out k.pvk; openssl rsa -in $K/r1024.pem -outform MSBLOB -out k.snk")
    m.tool("A21 Netscape SPKAC", "openssl spkac -key $K/r1024.pem -challenge x -out k.spkac")
    m.tool("A22 NSS database (cert9.db, key4.db)", "certutil -N -d sql:. --empty-password; certutil -A -d sql:. -n old -t C,, -i $K/sha1.crt")
    der = m.key("md5.der")
    m.write("A23 NSS database of an old Firefox (cert8.db)", "cert8.db", b"\x00\x06\x15\x61\x00\x00\x00\x02\x00\x00\x04\xd2" + b"\0" * 500 + der + b"\0" * 300)
    gskit = "A24 IBM GSKit key database (.kdb)"
    m.write(gskit, "key.kdb", b"\x00\x00\x00\x01IBM" + FILLER[:600])
    m.write(gskit, "key.sth", FILLER[:129])
    m.write("A25 Bouncy Castle keystore (.bks)", "old.bks", struct.pack(">I", 2) + struct.pack(">I", 20) + FILLER[:20] + struct.pack(">I", 1024) + FILLER[:500])
    m.tool("A26 certificates signed with MD5 and SHA-1", "cp $K/md5.crt a.crt; cp $K/sha1.crt b.crt; cp $K/dsa.crt c.crt")
    # No tool signs with MD2 any more. The name of the hash stands two times in
    # the certificate and once in the block that the key signs.
    root = der.replace(bytes.fromhex("2a864886f70d010104"), bytes.fromhex("2a864886f70d010102"))
    assert root[0:2] == root[4:6] == b"\x30\x82"
    signed = root[4:8 + struct.unpack(">H", root[6:8])[0]]
    with open(os.path.join(m.keys, "md2.block"), "wb") as block:
        block.write(bytes.fromhex("3020300c06082a864886f70d020205000410") + md2(signed))
    m.output("openssl pkeyutl -sign -inkey r1024.pem -in md2.block -out md2.signature")
    m.write("A27 certificate signed with MD2", "root.cer", root[:-128] + m.key("md2.signature"))
    m.tool("A28 S-MIME message with RC2-40", rf"printf 'x\n' | openssl smime {OLD} -encrypt -rc2-40 -out m.eml $K/sha1.crt")
    m.tool("A29 S-MIME message with single DES", rf"printf 'x\n' | openssl cms {OLD} -encrypt -des-cbc -outform DER -out m.p7m $K/sha1.crt")
    m.tool("A30 output of openssl enc, DES", rf"printf 'x\n' | openssl enc {OLD} -des-cbc -k x -md md5 -out f.enc")

    # Settings.
    m.write("A31 Apache 1.3 or 2.0 with mod_ssl", "ssl.conf", "<VirtualHost _default_:443>\nSSLEngine on\nSSLProtocol all\nSSLCipherSuite ALL:!ADH:!EXPORT56:RC4+RSA:+HIGH:+MEDIUM:+LOW:+SSLv2:+EXP:+eNULL\nSSLCertificateFile /etc/x.crt\n</VirtualHost>\n")
    m.write("A32 Tomcat server.xml", "server.xml", "<Server><Service><Connector port=\"8443\" SSLEnabled=\"true\" scheme=\"https\" secure=\"true\" sslProtocol=\"SSLv3\" sslEnabledProtocols=\"SSLv3,TLSv1\" ciphers=\"SSL_RSA_WITH_RC4_128_MD5,SSL_RSA_WITH_3DES_EDE_CBC_SHA\"/></Service></Server>\n")
    base = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL"
    registry = f"Windows Registry Editor Version 5.00\r\n\r\n[{base}\\Protocols\\SSL 2.0\\Server]\r\n\"Enabled\"=dword:00000001\r\n\r\n[{base}\\Protocols\\TLS 1.0\\Server]\r\n\"Enabled\"=dword:ffffffff\r\n\r\n[{base}\\Ciphers\\RC4 40/128]\r\n\"Enabled\"=dword:ffffffff\r\n"
    m.write("A33 Windows registry export, SCHANNEL", "schannel.reg", b"\xff\xfe" + registry.encode("utf-16-le"))
    m.write("A34 IBM HTTP Server", "httpd.conf", "<VirtualHost *:443>\nSSLEnable\nSSLProtocolDisable TLSv12\nSSLCipherSpec SSL_RSA_WITH_DES_CBC_SHA\nSSLCipherSpec 62\nKeyFile /opt/IBM/key.kdb\n</VirtualHost>\n")
    m.write("A35 Oracle sqlnet.ora", "sqlnet.ora", "SQLNET.ENCRYPTION_SERVER = REQUIRED\nSQLNET.ENCRYPTION_TYPES_SERVER = (DES40, RC4_40, 3DES168)\nSQLNET.CRYPTO_CHECKSUM_TYPES_SERVER = (MD5)\nSSL_VERSION = 3.0\nSSL_CIPHER_SUITES = (SSL_RSA_WITH_3DES_EDE_CBC_SHA, SSL_DH_anon_WITH_RC4_128_MD5)\n")
    m.write("A36 sendmail.cf", "sendmail.cf", "O CipherList=HIGH:MEDIUM:RC4-SHA:DES-CBC3-SHA\nO ServerSSLOptions=+SSL_OP_NO_SSLv2\nO ClientSSLOptions=+SSL_OP_NO_SSLv2\nO DHParameters=1024\n")
    m.write("A37 vsftpd.conf", "vsftpd.conf", "ssl_enable=YES\nssl_sslv2=YES\nssl_sslv3=YES\nssl_tlsv1=YES\nssl_ciphers=DES-CBC3-SHA\n")
    m.write("A38 stunnel, old", "stunnel.conf", "[pop3s]\naccept = 995\nconnect = 110\nsslVersion = SSLv3\nciphers = RC4-MD5:DES-CBC3-SHA\n")
    m.write("A39 OpenVPN, old", "server.conf", "dev tun\nport 1194\nproto udp\ncipher BF-CBC\nauth MD5\ntls-cipher DHE-RSA-DES-CBC3-SHA\ndh dh1024.pem\nremote-cert-tls client\n")
    m.write("A40 OpenSSH, old", "sshd_config", "Protocol 2,1\nServerKeyBits 768\nCiphers 3des-cbc,arcfour,blowfish-cbc,cast128-cbc\nMACs hmac-md5,hmac-sha1-96\nKexAlgorithms diffie-hellman-group1-sha1\nHostKeyAlgorithms ssh-dss\n")
    m.write("A41 strongSwan or Openswan, old", "ipsec.conf", "conn old\n  ike=3des-md5-modp768\n  esp=des-md5\n  keyexchange=ikev1\n  authby=secret\n")
    m.write("A42 racoon.conf (KAME)", "racoon.conf", "remote anonymous {\n exchange_mode aggressive;\n proposal {\n  encryption_algorithm des;\n  hash_algorithm md5;\n  authentication_method pre_shared_key;\n  dh_group 1;\n }\n}\nsainfo anonymous {\n pfs_group 1;\n encryption_algorithm 3des;\n authentication_algorithm hmac_md5;\n compression_algorithm deflate;\n}\n")
    m.write("A43 Kerberos settings with DES and RC4", "krb5.conf", "[libdefaults]\n default_realm = EXAMPLE.TEST\n allow_weak_crypto = true\n default_tkt_enctypes = des-cbc-crc des-cbc-md5 rc4-hmac\n permitted_enctypes = des-cbc-md5 arcfour-hmac-exp\n")
    entry = struct.pack(">H", 1) + short(b"EXAMPLE.TEST") + short(b"host") + struct.pack(">I", 1) + struct.pack(">I", 900000000) + b"\x01" + struct.pack(">H", 3) + short(b"ZZZZZZZZ")
    m.write("A44 Kerberos key table with DES", "krb5.keytab", b"\x05\x02" + struct.pack(">i", len(entry)) + entry)
    record = base64.b64encode(b"\x03\x01\x00\x01" + b"Z" * 128).decode()
    m.write("A45 DNSSEC zone with RSAMD5, DSA and RSASHA1", "example.zone", f"example.test. 3600 IN DNSKEY 256 3 1 {record}\nexample.test. 3600 IN DNSKEY 256 3 3 {record}\nexample.test. 3600 IN DNSKEY 257 3 5 {record}\n")
    m.write("A46 BIND key for updates, HMAC-MD5", "rndc.key", "key \"rndc-key\" {\n algorithm hmac-md5;\n secret \"WlpaWlpaWlpaWlpaWlpaWg==\";\n};\n")
    m.write("A47 Wi-Fi client with WEP and TKIP", "wpa_supplicant.conf", "network={\n ssid=\"old\"\n key_mgmt=NONE\n wep_key0=\"zzzzz\"\n wep_tx_keyidx=0\n}\nnetwork={\n ssid=\"old2\"\n proto=WPA\n key_mgmt=WPA-PSK\n pairwise=TKIP\n group=TKIP WEP104\n}\n")
    m.write("A48 Wi-Fi access point with TKIP", "hostapd.conf", "interface=wlan0\nssid=old\nwpa=1\nwpa_key_mgmt=WPA-PSK\nwpa_pairwise=TKIP\n")
    m.write("A49 SNMP version 3 with MD5 and DES", "snmpd.conf", "rocommunity public\ncreateUser old MD5 \"zzzzzzzz\" DES \"zzzzzzzz\"\nrouser old authPriv\n")
    m.write("A50 NTP keys, MD5", "ntp.keys", "1 M zzzzzzzz\n2 MD5 zzzzzzzz\n")
    m.write("A50 NTP keys, MD5", "chrony.keys", "1 MD5 ASCII:zzzzzzzz\n")
    m.write("A51 Samba with NT1 and LANMAN", "smb.conf", "[global]\n server min protocol = NT1\n lanman auth = yes\n ntlm auth = yes\n client plaintext auth = yes\n")
    m.write("A52 smbpasswd, LM and NT hashes", "smbpasswd", "old:500:" + "0123456789ABCDEF" * 2 + ":" + "FEDCBA9876543210" * 2 + ":[U          ]:LCT-3B9ACA00:\n")
    m.write("A53 Cisco IOS", "router-confg", "version 12.2\nhostname r1\nenable secret 5 $1$zzzz$zzzzzzzzzzzzzzzzzzzzz.\nusername a password 7 0000000000\ncrypto isakmp policy 10\n encr des\n hash md5\n authentication pre-share\n group 1\ncrypto ipsec transform-set OLD esp-des esp-md5-hmac\nip ssh version 1\nsnmp-server user u g v3 auth md5 zzzzzzzz priv des zzzzzzzz\n")
    m.write("A54 Juniper Junos", "junos.conf", "system { root-authentication { encrypted-password \"$1$zzzzzzzz$zzzzzzzzzzzzzzzzzzzzz.\"; } }\nsecurity { ike { proposal p1 { authentication-method pre-shared-keys; dh-group group1; authentication-algorithm md5; encryption-algorithm des-cbc; } } ipsec { proposal p2 { protocol esp; authentication-algorithm hmac-md5-96; encryption-algorithm des-cbc; } } }\n")
    m.write("A55 password hashes, DES crypt and MD5 crypt", "shadow", "a:zzzzzzzzzzzzz:12000:0:99999:7:::\nb:$1$zzzzzzzz$zzzzzzzzzzzzzzzzzzzzz.:12000:0:99999:7:::\n")
    m.write("A56 password hashes in LDAP, MD5 and DES crypt", "users.ldif", "dn: uid=a,dc=x\nuserPassword: {MD5}WlpaWlpaWlpaWlpaWlpaWg==\n\ndn: uid=b,dc=x\nuserPassword: {crypt}zzzzzzzzzzzzz\n")
    m.write("A57 pptpd with MPPE and MS-CHAP", "options.pptpd", "name pptpd\nrequire-mschap-v2\nrequire-mppe-40\nrefuse-pap\n")
    # crypttab(5): with "luks" the options for the cipher and the hash are ignored, with "plain" they count.
    m.write("A58 EncFS and crypttab, old", "crypttab", "old /dev/sda5 none plain,cipher=des-cbc-plain,hash=ripemd160\n")
    m.write("A58 EncFS and crypttab, old", ".encfs6.xml", "<?xml version=\"1.0\"?><boost_serialization><cfg><cipherAlg><name>ssl/blowfish</name></cipherAlg><keySize>160</keySize></cfg></boost_serialization>\n")
    m.write("A59 openssl.cnf with old defaults", "openssl.cnf", "[ req ]\ndefault_bits = 512\ndefault_md = md5\ndistinguished_name = dn\n[ CA_default ]\ndefault_md = md5\n")
    m.write("A60 PostgreSQL and MySQL, old", "postgresql.conf", "ssl = on\nssl_ciphers = 'ALL:!ADH:!LOW:!EXP:!MD5:@STRENGTH'\npassword_encryption = md5\n")
    m.write("A60 PostgreSQL and MySQL, old", "my.cnf", "[mysqld]\nold_passwords=1\nssl-cipher=DES-CBC3-SHA\ntls_version=TLSv1\n")

    # Ways to write text.
    certificate = m.key("sha1.crt").decode()
    settings = "# r\xe9glages\nCiphers 3des-cbc,arcfour\nMACs hmac-md5\n"
    m.write("A61 text in EBCDIC, certificate and settings", "cert.txt", certificate.replace("\n", "\x85").encode("cp037"))
    m.write("A61 text in EBCDIC, certificate and settings", "sshd_config", settings.replace("\n", "\x85").encode("cp037"))
    m.write("A62 text in UTF-16, certificate", "cert.txt", b"\xff\xfe" + certificate.replace("\n", "\r\n").encode("utf-16-le"))
    m.write("A63 text in Latin-1, settings", "sshd_config", settings.encode("latin-1"))
    m.write("A64 text with the line ends of an old Mac", "sshd_config", settings.replace("\n", "\r").encode("latin-1"))

    # Containers.
    m.tool("A65 ZIP with the old ZIP encryption", "echo hello-hello-hello > a.txt; zip -q -P x old.zip a.txt; rm a.txt")
    m.tool("A66 PDF with RC4-40", "gs -q -dNOPAUSE -dBATCH -sDEVICE=pdfwrite -dCompatibilityLevel=1.3 -dEncryptionR=2 -dKeyLength=40 -sOwnerPassword=o -sUserPassword=u -sOutputFile=old.pdf -c showpage")
    m.write("A67 KeePass 1 database (.kdb)", "old.kdb", bytes.fromhex("03d9a29a65fb4bb5") + struct.pack("<II", 3, 0x00030002) + FILLER[:308])
    m.write("A68 old Office file with a password (.doc)", "old.doc", word_file_with_a_password())
    m.tool("A69 key in old tar.Z and cpio archives", "mkdir t; cp $K/r512.pem t/server.key; find t | cpio -o -H odc > b.cpio; tar cf a.tar t; rm -r t")
    archive = os.path.join(m.root, "A69 key in old tar.Z and cpio archives", "a.tar")
    if os.path.exists(archive):
        with open(archive, "rb") as handle:
            m.write("A69 key in old tar.Z and cpio archives", "a.tar.Z", compress(handle.read()))
        os.remove(archive)
    m.tool("A70 key in an old tar archive, plain and gzip", "mkdir t; cp $K/r512.pem t/server.key; tar --format=v7 -cf a.tar t; tar --format=v7 -czf b.tgz t; rm -r t")

    # Source code.
    m.write("A71 Java source", "Old.java", "import javax.crypto.*; import java.security.*;\nclass Old { void f() throws Exception { Cipher c = Cipher.getInstance(\"DES/ECB/PKCS5Padding\"); MessageDigest m = MessageDigest.getInstance(\"MD5\"); KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(512); } }\n")
    m.write("A72 C source", "old.c", "#include <openssl/evp.h>\n#include <openssl/md5.h>\nint f(void){ MD5_CTX c; MD5_Init(&c); EVP_CIPHER_CTX *x=EVP_CIPHER_CTX_new(); EVP_EncryptInit_ex(x, EVP_des_ecb(), 0, k, iv); SSL_CTX_new(SSLv3_method()); return RSA_generate_key_ex(r,512,e,0); }\n")
    m.write("A73 C# source", "Old.cs", "using System.Security.Cryptography;\nclass Old { void F(){ var d = new DESCryptoServiceProvider(); var m = MD5.Create(); var r = new RSACryptoServiceProvider(512); ServicePointManager.SecurityProtocol = SecurityProtocolType.Ssl3; } }\n")
    m.write("A74 Python source", "old.py", "import hashlib\nfrom Crypto.Cipher import DES, ARC4\nh = hashlib.md5(b'x').hexdigest()\nc = DES.new(key, DES.MODE_ECB)\n")
    m.write("A75 PHP source", "old.php", "<?php $c = mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $k, $d, MCRYPT_MODE_ECB); $h = md5($p); $e = openssl_encrypt($d, 'des-ecb', $k); ?>\n")
    m.write("A76 COBOL source (ICSF)", "OLD.cbl", "       IDENTIFICATION DIVISION.\n       PROGRAM-ID. OLD.\n       DATA DIVISION.\n       WORKING-STORAGE SECTION.\n       01 RULE-COUNT PIC S9(8) COMP VALUE 2.\n       01 RULE-ARRAY PIC X(16) VALUE 'MD5     ONLY    '.\n       PROCEDURE DIVISION.\n           CALL 'CSNBENC' USING RC RSN EXL EXD KEYID TLEN CT ICV.\n           CALL 'CSNBOWH' USING RC RSN EXL EXD RULE-COUNT RULE-ARRAY\n                TLEN TXT CTXL CTX HASHL HASH.\n")
    m.write("A77 Visual Basic 6 source (CryptoAPI)", "old.bas", "Const CALG_RC4 = &H6801\nConst CALG_MD5 = &H8003\nPrivate Declare Function CryptCreateHash Lib \"advapi32.dll\" (ByVal hProv As Long, ByVal Algid As Long, ByVal hKey As Long, ByVal dwFlags As Long, phHash As Long) As Long\nPrivate Declare Function CryptDeriveKey Lib \"advapi32.dll\" (ByVal hProv As Long, ByVal Algid As Long, ByVal hBaseData As Long, ByVal dwFlags As Long, phKey As Long) As Long\nSub Old(ByVal hProv As Long)\n  Dim hHash As Long, hKey As Long\n  If CryptCreateHash(hProv, CALG_MD5, 0, 0, hHash) = 0 Then Exit Sub\n  CryptDeriveKey hProv, CALG_RC4, hHash, 0, hKey\nEnd Sub\n")
    quoted = "\n".join(f'"{line}\\n"' for line in m.key("r512.pem").decode().strip().split("\n"))
    # A setting of Red Hat, two policies of Sequoia and the list of modules of
    # NSS: small files that decide what every program accepts or offers.
    m.write("A79 openssl.cnf that allows signatures over SHA-1", "openssl.cnf", "openssl_conf = start\n[start]\nalg_section = evp\nproviders = all\n[evp]\nrh-allow-sha1-signatures = yes\n[all]\ndefault = on\nlegacy = on\n[on]\nactivate = 1\n")
    m.write("A80 policy of Sequoia PGP", "sequoia.config", "[hash_algorithms]\nmd5.collision_resistance = \"never\"\nmd5.second_preimage_resistance = \"never\"\nsha256 = \"always\"\ndefault_disposition = \"never\"\n[symmetric_algorithms]\ntripledes = \"never\"\naes256 = \"always\"\n[asymmetric_algorithms]\nrsa1024 = \"never\"\nrsa2048 = \"always\"\n")
    m.write("A81 policy of Sequoia for packages, with SHA-1 and DSA", "rpm-sequoia.config", "[hash_algorithms]\nsha1.collision_resistance = \"always\"\nsha1.second_preimage_resistance = \"always\"\ndefault_disposition = \"never\"\n[asymmetric_algorithms]\ndsa1024 = \"always\"\n")
    m.write("A82 list of modules of NSS (pkcs11.txt)", "pkcs11.txt", "library=\nname=NSS Internal PKCS #11 Module\nparameters=configdir='sql:.' certPrefix='' keyPrefix='' secmod='secmod.db' flags= updatedir='' updateCertPrefix='' updateKeyPrefix='' updateid='' updateTokenDescription='' \nNSS=Flags=internal,critical trustOrder=75 cipherOrder=100 slotParams=(1={slotFlags=[ECC,RSA,DSA,DH,RC2,RC4,DES,RANDOM,SHA1,MD5,MD2,SSL,TLS,AES,Camellia,SEED,SHA256,SHA512] askpw=any timeout=30})\n")
    m.write("A78 key pasted into old source code", "keys.h", f"static const char *key =\n{quoted};\n")


def make_settings(m):
    """Settings files of programs that are still in wide use, with old values in them."""
    rc4, triple, cbc = "TLS_RSA_WITH_RC4_128_SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_RSA_WITH_AES_128_CBC_SHA"
    m.write("B01 Tomcat server.xml, new style", "conf/server.xml", f'<?xml version="1.0"?>\n<Server port="8005"><Service name="Catalina">\n<Connector port="8443" SSLEnabled="true" scheme="https" secure="true">\n<SSLHostConfig protocols="TLSv1+TLSv1.1+TLSv1.2" ciphers="{triple}:{cbc}">\n<Certificate certificateKeystoreFile="conf/k.jks" type="RSA"/>\n</SSLHostConfig></Connector></Service></Server>\n')
    m.write("B02 Spring Boot properties", "application.properties", f"server.port=8443\nserver.ssl.enabled=true\nserver.ssl.key-store-type=PKCS12\nserver.ssl.enabled-protocols=TLSv1,TLSv1.1,TLSv1.2\nserver.ssl.ciphers={triple},{cbc}\n")
    m.write("B03 Spring Boot YAML", "application.yml", f"server:\n  port: 8443\n  ssl:\n    enabled: true\n    enabled-protocols: TLSv1,TLSv1.1\n    ciphers: {triple},{cbc}\n")
    m.write("B04 Kafka server.properties", "config/server.properties", f"listeners=SSL://:9093\nssl.enabled.protocols=TLSv1,TLSv1.1\nssl.cipher.suites={triple}\nssl.keystore.type=JKS\nsasl.enabled.mechanisms=SCRAM-SHA-256\n")
    m.write("B05 Elasticsearch", "elasticsearch.yml", f'xpack.security.enabled: true\nxpack.security.http.ssl.enabled: true\nxpack.security.http.ssl.supported_protocols: [ "TLSv1.1", "TLSv1" ]\nxpack.security.http.ssl.cipher_suites: [ "{cbc}" ]\n')
    m.write("B06 MongoDB", "mongod.conf", "net:\n  port: 27017\n  tls:\n    mode: requireTLS\n    certificateKeyFile: /etc/ssl/mongodb.pem\n    disabledProtocols: TLS1_0\nsetParameter:\n  opensslCipherConfig: DES-CBC3-SHA:AES128-SHA\n")
    m.write("B07 RabbitMQ", "rabbitmq.conf", "listeners.ssl.default = 5671\nssl_options.versions.1 = tlsv1.1\nssl_options.versions.2 = tlsv1\nssl_options.ciphers.1 = ECDHE-RSA-DES-CBC3-SHA\n")
    m.write("B08 Cassandra", "cassandra.yaml", f"client_encryption_options:\n  enabled: true\n  protocol: TLSv1\n  cipher_suites: [{cbc}]\n")
    m.write("B09 OpenLDAP slapd.conf", "slapd.conf", "include /etc/openldap/schema/core.schema\nTLSCipherSuite HIGH:MEDIUM:+SSLv3:RC4-SHA\nTLSProtocolMin 3.1\nTLSCertificateFile /etc/openldap/certs/x.pem\npassword-hash {MD5}\n")
    m.write("B10 BIND named.conf", "named.conf", 'options { directory "/var/named"; dnssec-enable yes; };\nkey "ddns-key" { algorithm hmac-md5; secret "AAAAAAAAAAAAAAAAAAAAAA=="; };\ndnssec-policy "old" { keys { ksk lifetime unlimited algorithm rsasha1 1024; }; };\n')
    m.write("B11 Exim", "exim.conf", "tls_advertise_hosts = *\ntls_certificate = /etc/exim/x.pem\ntls_require_ciphers = ALL:RC4-SHA:DES-CBC3-SHA\nopenssl_options = -no_sslv3\n")
    m.write("B12 Cyrus IMAP", "imapd.conf", "configdirectory: /var/lib/imap\ntls_server_cert: /etc/ssl/x.pem\ntls_versions: ssl3 tls1_0 tls1_1\ntls_ciphers: RC4-SHA:DES-CBC3-SHA\n")
    m.write("B13 ProFTPD", "proftpd.conf", "<IfModule mod_tls.c>\nTLSEngine on\nTLSProtocol SSLv3 TLSv1\nTLSCipherSuite RC4-SHA:DES-CBC3-SHA\n</IfModule>\n")
    m.write("B14 Squid", "squid.conf", "https_port 3129 tls-cert=/etc/squid/x.pem options=NO_SSLv2 cipher=RC4-SHA:DES-CBC3-SHA tls-min-version=1.0\ntls_outgoing_options min-version=1.0 cipher=DES-CBC3-SHA\n")
    m.write("B15 FreeRADIUS", "mods-available/eap", 'eap {\n default_eap_type = md5\n tls-config tls-common {\n  cipher_list = "DES-CBC3-SHA:RC4-SHA"\n  tls_min_version = "1.0"\n  tls_max_version = "1.2"\n }\n}\n')
    m.write("B16 Asterisk sip.conf", "sip.conf", "[general]\ntlsenable=yes\ntlscertfile=/etc/asterisk/x.pem\ntlscipher=DES-CBC3-SHA\ntlsclientmethod=sslv3\n")
    m.write("B17 JBoss or WildFly standalone.xml", "standalone.xml", f'<server xmlns="urn:jboss:domain:4.0"><subsystem xmlns="urn:jboss:domain:undertow:3.0"><server name="d">\n<https-listener name="https" socket-binding="https" security-realm="A" enabled-cipher-suites="{rc4}" enabled-protocols="TLSv1,TLSv1.1"/>\n</server></subsystem></server>\n')
    m.write("B18 WebLogic config.xml", "config.xml", f"<domain><server><name>a</name><ssl><enabled>true</enabled><ciphersuite>{rc4}</ciphersuite><minimum-tls-protocol-version>TLSv1.0</minimum-tls-protocol-version></ssl></server></domain>\n")
    m.write("B19 WebSphere security.xml", "security.xml", '<security:Security><repertoire alias="NodeDefaultSSLSettings"><setting clientAuthentication="false" securityLevel="CUSTOM" enabledCiphers="SSL_RSA_WITH_RC4_128_MD5 SSL_RSA_WITH_3DES_EDE_CBC_SHA" sslProtocol="SSLv3"/></repertoire></security:Security>\n')
    m.write("B20 Jetty", "jetty-ssl.xml", '<?xml version="1.0"?>\n<!DOCTYPE Configure PUBLIC "-//Jetty//Configure//EN" "http://www.eclipse.org/jetty/configure_9_3.dtd">\n<Configure id="sslContextFactory" class="org.eclipse.jetty.util.ssl.SslContextFactory">\n<Set name="IncludeProtocols"><Array type="String"><Item>TLSv1</Item></Array></Set>\n<Set name="IncludeCipherSuites"><Array type="String"><Item>SSL_RSA_WITH_RC4_128_MD5</Item></Array></Set>\n</Configure>\n')
    m.write("B21 ASP.NET web.config", "web.config", '<configuration><system.web><machineKey validation="SHA1" decryption="3DES" compatibilityMode="Framework20SP1"/></system.web>\n<system.serviceModel><bindings><netTcpBinding><binding><security mode="Transport"><transport sslProtocols="Tls,Tls11"/></security></binding></netTcpBinding></bindings></system.serviceModel></configuration>\n')
    m.write("B22 gpg.conf", "gpg.conf", "cipher-algo 3DES\ndigest-algo SHA1\ncert-digest-algo MD5\npersonal-cipher-preferences CAST5 3DES\n")
    m.write("B23 cert-manager, order for a certificate", "certificate.yaml", "apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: web\nspec:\n  secretName: web-tls\n  privateKey:\n    algorithm: RSA\n    size: 2048\n  dnsNames: [web.example.org]\n")
    m.write("B24 Kubernetes ingress ConfigMap", "ingress-configmap.yaml", 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ingress-nginx-controller\ndata:\n  ssl-protocols: "TLSv1 TLSv1.1 TLSv1.2"\n  ssl-ciphers: "ECDHE-RSA-DES-CBC3-SHA:AES128-SHA"\n')
    m.write("B25 Terraform", "main.tf", 'resource "aws_lb_listener" "x" {\n  protocol   = "HTTPS"\n  ssl_policy = "ELBSecurityPolicy-TLS-1-0-2015-04"\n}\nresource "tls_private_key" "k" {\n  algorithm = "RSA"\n  rsa_bits  = 1024\n}\n')
    m.write("B26 FortiGate", "fortigate.conf", "config vpn ipsec phase1-interface\n    edit \"site\"\n        set ike-version 1\n        set proposal des-md5 3des-sha1\n        set dhgrp 2\n    next\nend\n")
    m.write("B27 F5 BIG-IP", "bigip.conf", "ltm profile client-ssl /Common/old {\n    ciphers DEFAULT:RC4-SHA:DES-CBC3-SHA\n    options { no-tlsv1.3 }\n}\n")
    m.write("B28 Palo Alto", "running-config.xml", '<config><network><ike><crypto-profiles><ike-crypto-profiles><entry name="old"><encryption><member>3des</member></encryption><hash><member>md5</member></hash><dh-group><member>group2</member></dh-group></entry></ike-crypto-profiles></crypto-profiles></ike></network></config>\n')
    m.write("B29 MikroTik", "export.rsc", "/ip ipsec proposal\nset [ find default=yes ] auth-algorithms=md5 enc-algorithms=3des,des pfs-group=modp768\n/ip ipsec profile\nset [ find default=yes ] dh-group=modp1024 enc-algorithm=3des hash-algorithm=md5\n")
    m.write("B30 pfSense config.xml", "config.xml", "<pfsense><ipsec><phase1><iketype>ikev1</iketype><encryption><item><encryption-algorithm><name>3des</name></encryption-algorithm><hash-algorithm>md5</hash-algorithm><dhgroup>2</dhgroup></item></encryption></phase1></ipsec></pfsense>\n")
    m.write("B31 IBM MQ channels", "channels.mqsc", "DEFINE CHANNEL('TO.BANK') CHLTYPE(SVRCONN) TRPTYPE(TCP) SSLCIPH(TRIPLE_DES_SHA_US) SSLCAUTH(REQUIRED)\nDEFINE CHANNEL('TO.OLD') CHLTYPE(SVRCONN) TRPTYPE(TCP) SSLCIPH(RC4_MD5_US)\n")
    m.write("B32 Citrix ICA file", "app.ica", "[WFClient]\nVersion=2\n[App]\nEncryptionLevelSession=EncRC5-128\nSSLEnable=On\nSSLCiphers=all\n")
    m.write("B33 easy-rsa settings", "vars", 'export KEY_SIZE=1024\nset_var EASYRSA_KEY_SIZE 1024\nset_var EASYRSA_DIGEST "md5"\n')
    m.write("B34 PostgreSQL, password hashing in pg_hba.conf", "pg_hba.conf", "hostssl all all 0.0.0.0/0 md5\nhost all all 10.0.0.0/8 password\n")
    m.write("B35 Linux login.defs and PAM", "etc/login.defs", "UID_MIN 1000\nMD5_CRYPT_ENAB yes\nENCRYPT_METHOD DES\n")
    m.write("B35 Linux login.defs and PAM", "etc/system-auth", "password sufficient pam_unix.so md5 shadow nullok try_first_pass use_authtok\n")
    m.write("B36 SAP profile", "DEFAULT.PFL", "ssl/ciphersuites = MEDIUM:HIGH:+e3DES\nssl/client_ciphersuites = 918:PFS:HIGH::EC_P256\nsnc/enable = 1\nlogin/password_downwards_compatibility = 5\n")
    m.write("B37 Oracle listener.ora", "listener.ora", "SSL_VERSION = 3.0\nSSL_CIPHER_SUITES = (SSL_RSA_WITH_3DES_EDE_CBC_SHA, SSL_RSA_WITH_RC4_128_SHA)\nWALLET_LOCATION = (SOURCE=(METHOD=FILE)(METHOD_DATA=(DIRECTORY=/w)))\n")
    m.write("B38 curl and wget settings", ".curlrc", "tlsv1.0\nciphers = DES-CBC3-SHA\ninsecure\n")
    m.write("B38 curl and wget settings", ".wgetrc", "secure_protocol = TLSv1\ncheck_certificate = off\n")
    m.write("B39 iOS Info.plist", "Info.plist", '<?xml version="1.0"?>\n<plist version="1.0"><dict><key>NSAppTransportSecurity</key><dict><key>NSExceptionDomains</key><dict><key>example.org</key><dict><key>NSExceptionMinimumTLSVersion</key><string>TLSv1.0</string><key>NSExceptionRequiresForwardSecrecy</key><false/></dict></dict></dict></dict></plist>\n')
    m.write("B40 Java start script", "start.sh", "#!/bin/sh\nexec java -Dhttps.protocols=TLSv1,TLSv1.1 -Djdk.tls.client.protocols=TLSv1 -Dhttps.cipherSuites=SSL_RSA_WITH_RC4_128_MD5 -jar app.jar\n")


# --- judging ---------------------------------------------------------------

STATES = ["missed", "listed", "part", "found"]


def read_table():
    """The table: number -> [state, wanted findings, title], and its opening lines."""
    head, rows = [], {}
    with open(TABLE, encoding="utf-8") as handle:
        for line in handle.read().splitlines():
            if line.startswith("#") or not line:
                head.append(line)
                continue
            number, state, wanted, title = line.split("\t")
            if state not in STATES or number in rows:
                sys.exit(f"{TABLE}: a wrong line: {number}")
            rows[number] = [state, wanted, title]
    return head, rows


def scan(program, folder):
    """What one scan says: (number of assets, some asset was read, findings by rule and severity,
    the report says that something was met and not read)."""
    done = subprocess.run([program, "scan", folder, "--quiet", "--format", "cyclonedx"],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
    if done.returncode != 0:
        return None
    assets, read, findings = 0, False, set()
    document = json.loads(done.stdout)
    facts = document.get("metadata", {}).get("properties", [])
    listed = any(fact["name"].startswith(("qnsqy-cbom:scan.notUnderstoodPath", "qnsqy-cbom:scan.notOpened."))
                 for fact in facts)
    for component in document.get("components", []):
        if "cryptoProperties" not in component:
            continue
        assets += 1
        values = {}
        for entry in component.get("properties", []):
            values.setdefault(entry["name"].removeprefix("qnsqy-cbom:"), []).append(entry["value"])
        if "false" not in values.get("read", []):
            read = True
        for finding in values.get("finding", []):
            rule, severity = finding.split(" ")[:2]
            findings.add(f"{rule}{severity.rstrip(':')}")
    return assets, read, findings, listed


def state_of(result, wanted):
    """How far the tool got, and which wanted findings are not there."""
    assets, read, findings, listed = result
    rules = {finding.split("[")[0] for finding in findings}
    lost = [w for w in wanted if w not in (findings if "[" in w else rules)]
    if assets == 0:
        return "listed" if listed else "missed", lost
    return ("found" if read and not lost else "part"), lost


def judge(program, folder, update):
    root = os.path.join(folder, "things")
    head, rows = read_table()
    made = {thing.split(" ", 1)[0]: thing for thing in sorted(os.listdir(root))}
    unknown = sorted(set(made) - set(rows))
    if unknown:
        sys.exit(f"these are made and are not in the table: {', '.join(unknown)}")
    with ThreadPoolExecutor(4) as pool:
        results = dict(zip(made, pool.map(lambda t: scan(program, os.path.join(root, t)), made.values())))
    count = {state: 0 for state in STATES}
    worse, better, skipped = [], [], []
    for number, row in rows.items():
        state, wanted, title = row
        if number not in made:
            skipped.append(f"{number} {title}")
            continue
        result = results[number]
        if result is None:
            worse.append(f"{number} {title}: the scan failed")
            continue
        now, lost = state_of(result, [] if wanted == "-" else wanted.split(" "))
        if wanted == "?":
            now = "part" if result[0] else "listed" if result[3] else "missed"
            lost = []
        count[now] += 1
        if STATES.index(now) < STATES.index(state):
            worse.append(f"{number} {title}: was {state}, is {now}"
                         + (f", without {', '.join(lost)}" if lost else ""))
        elif STATES.index(now) > STATES.index(state):
            better.append(f"{number} {title}: was {state}, is {now}")
            row[0] = now
            if now == "found":
                # From here on every finding of today is to stay.
                stays = sorted(f for f in result[2] if not f.startswith("review/"))
                row[1] = " ".join(stays) or "-"
    for line in worse:
        print(f"WORSE   {line}")
    for line in better:
        print(f"BETTER  {line}")
    for line in skipped:
        print(f"SKIPPED {line}: the tools of this computer do not make it")
    if update and better:
        with open(TABLE, "w", encoding="utf-8") as handle:
            for line in head:
                handle.write(line + "\n")
            for number, row in rows.items():
                handle.write("\t".join([number, *row]) + "\n")
        print(f"the table is moved up in {len(better)} places")
    elif better:
        print("run it again with --update to move these up in the table")
    print(f"found {count['found']}, in part {count['part']}, listed as not read {count['listed']}, "
          f"missed {count['missed']}, "
          f"skipped {len(skipped)}; worse than the table: {len(worse)}")
    return 1 if worse else 0


def main(arguments):
    if len(arguments) == 2 and arguments[0] == "make":
        maker = Maker(arguments[1])
        try:
            make_old_files(maker)
            make_settings(maker)
        finally:
            # gpg starts an agent by itself, and that would live on for hours.
            maker.run("gpgconf --kill all", maker.root)
        return 0
    if len(arguments) in (3, 4) and arguments[0] == "judge" and arguments[3:] in ([], ["--update"]):
        return judge(arguments[1], arguments[2], bool(arguments[3:]))
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
