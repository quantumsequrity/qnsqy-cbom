#!/usr/bin/env bash
# Record real connections between real programs into capture files, for
# scripts/interop-check.sh.
#
#   scripts/make-captures.sh <folder>
#
# The programs talk to each other on the loopback interface of a network
# namespace of their own: nothing leaves it, and no rights are needed on a
# system that lets a user make one. Every key is made here and thrown away.
# Exit code 77 when a tool or the right to make a namespace is missing.
set -u -o pipefail

out="${1:?usage: make-captures.sh <folder>}"
if [ "${2:-}" != inside ]; then
  for tool in unshare tcpdump openssl ssh sshd ssh-keygen python3 ip; do
    PATH="$PATH:/usr/sbin:/sbin" command -v "$tool" >/dev/null 2>&1 || { echo "missing: $tool"; exit 77; }
  done
  unshare -rn true 2>/dev/null || { echo "no right to make a network namespace"; exit 77; }
  mkdir -p "$out"
  PATH="$PATH:/usr/sbin:/sbin" exec timeout 120 unshare -rn --kill-child=KILL --fork --pid bash "$0" "$(realpath "$out")" inside
fi

cd "$out" || exit 1
ip link set lo up
work="$out/work"
mkdir -p "$work"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/rsa.key" -out "$work/rsa.crt" -subj "/CN=capture.interop.test" -days 30 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$work/ec.key" -out "$work/ec.crt" -subj "/CN=capture-ec.interop.test" -days 30 2>/dev/null
ssh-keygen -q -t ed25519 -N "" -f "$work/host" </dev/null

# record <name> <command...>: what the command says on the loopback interface
record() {
  local name="$1"; shift
  tcpdump -i lo -U --immediate-mode -w "$out/$name.pcap" -Z root 2>"$work/$name.tcpdump" &
  local dump=$!
  for _ in $(seq 100); do grep -q "listening on" "$work/$name.tcpdump" 2>/dev/null && break; sleep 0.05; done
  "$@"
  # The last packets are on their way to the file.
  sleep 0.3
  kill -INT "$dump"; wait "$dump" 2>/dev/null
}

# reach <port>: wait until a server listens
reach() {
  for _ in $(seq 100); do
    [ -n "$(ss -Hltun "sport = :$1" 2>/dev/null)" ] && return
    sleep 0.05
  done
}

# tls <port> <client options> -- <server options>
tls() {
  local port="$1"; shift
  local client=()
  while [ "$1" != -- ]; do client+=("$1"); shift; done
  shift
  openssl s_server -accept "$port" -quiet "$@" >/dev/null 2>&1 &
  local server=$!
  reach "$port"
  timeout 5 openssl s_client -connect "127.0.0.1:$port" "${client[@]}" </dev/null > "$work/client.$port" 2>&1
  kill "$server"; wait "$server" 2>/dev/null
}

rsa=(-cert "$work/rsa.crt" -key "$work/rsa.key")
ec=(-cert "$work/ec.crt" -key "$work/ec.key")
old="AES128-SHA:@SECLEVEL=0"
record tls12-ecdhe tls 4001 -tls1_2 -- "${rsa[@]}" -tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256 -groups P-256
record tls12-ecdsa tls 4002 -tls1_2 -- "${ec[@]}" -tls1_2 -cipher ECDHE-ECDSA-AES256-GCM-SHA384 -groups P-384
record tls12-dhe tls 4003 -tls1_2 -- "${rsa[@]}" -tls1_2 -cipher DHE-RSA-AES256-SHA256
record tls12-rsa tls 4004 -tls1_2 -- "${rsa[@]}" -tls1_2 -cipher AES128-SHA
# A system can forbid the signature that TLS 1.0 makes with a DHE or ECDHE
# suite; the key transport of RSA has none.
record tls10 tls 4005 -tls1 -cipher "$old" -- "${rsa[@]}" -tls1 -cipher "$old"
record tls13-classical tls 4006 -tls1_3 -- "${rsa[@]}" -tls1_3 -groups X25519
record dtls12 tls 4007 -dtls1_2 -- "${rsa[@]}" -dtls1_2 -cipher ECDHE-RSA-AES256-GCM-SHA384 -groups X25519
if openssl list -kem-algorithms 2>/dev/null | grep -qi x25519mlkem768; then
  record tls13-hybrid tls 4008 -tls1_3 -groups X25519MLKEM768:X25519 -- "${rsa[@]}" -tls1_3 -groups X25519MLKEM768
  record tls13-not-taken tls 4009 -tls1_3 -groups X25519MLKEM768:X25519 -- "${rsa[@]}" -tls1_3 -groups X25519
fi

# A mail server that changes to TLS in the middle of its connection.
cat > "$work/mail.py" <<'PY'
import socket, ssl, sys, threading
cert, key = sys.argv[1:]
server = socket.create_server(("::1", 4010), family=socket.AF_INET6)
def serve():
    peer, _ = server.accept()
    peer.sendall(b"220 mail.interop.test ESMTP\r\n"); peer.recv(1000)
    peer.sendall(b"250-mail.interop.test\r\n250 STARTTLS\r\n"); peer.recv(1000)
    peer.sendall(b"220 Ready to start TLS\r\n")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers("ECDHE-RSA-CHACHA20-POLY1305")
    with context.wrap_socket(peer, server_side=True) as inner:
        inner.recv(10)
thread = threading.Thread(target=serve); thread.start()
client = socket.create_connection(("::1", 4010))
client.recv(1000); client.sendall(b"EHLO client.interop.test\r\n"); client.recv(1000)
client.sendall(b"STARTTLS\r\n"); client.recv(1000)
context = ssl.create_default_context()
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE
with context.wrap_socket(client) as inner:
    inner.sendall(b"QUIT\r\n")
thread.join()
PY
record starttls python3 "$work/mail.py" "$work/rsa.crt" "$work/rsa.key"

# SSH. The client is not let in, which is late enough.
cat > "$work/sshd_config" <<EOC
ListenAddress 127.0.0.1:4011
HostKey $work/host
PidFile none
UsePAM no
StrictModes no
KexAlgorithms +diffie-hellman-group14-sha256
EOC
# The server runs as an ordinary user: as root it would want to change to
# other users, and in here there are none.
talk_ssh() {
  unshare -U --map-user=1000 --map-group=1000 "$(command -v sshd)" -D -e -f "$work/sshd_config" 2>"$work/sshd.log" &
  local server=$!
  reach 4011
  timeout 5 ssh -F none -p 4011 -o BatchMode=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o IdentityFile=none -v "$@" 127.0.0.1 true >/dev/null 2>"$work/ssh.log"
  kill "$server"; wait "$server" 2>/dev/null
}
record ssh talk_ssh -o Ciphers=aes256-ctr -o MACs=hmac-sha2-256
grep -E 'kex: (algorithm|host key algorithm|server->client)' "$work/ssh.log" > "$out/ssh.agreed"
record ssh-old talk_ssh -o KexAlgorithms=diffie-hellman-group14-sha256 -o Ciphers=aes128-gcm@openssh.com

# What nmap says about three servers: old suites, TLS 1.3, and SSH.
if command -v nmap >/dev/null 2>&1; then
  openssl s_server -accept 4021 -quiet "${rsa[@]}" -tls1_2 -cipher AES128-SHA:ECDHE-RSA-AES128-GCM-SHA256 -groups P-256 >/dev/null 2>&1 &
  one=$!
  openssl s_server -accept 4022 -quiet "${ec[@]}" -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384 -groups P-384 >/dev/null 2>&1 &
  two=$!
  unshare -U --map-user=1000 --map-group=1000 "$(command -v sshd)" -D -e -f "$work/sshd_config" -o KexAlgorithms=curve25519-sha256 -o Ciphers=aes128-ctr -o MACs=hmac-sha2-512 2>/dev/null &
  three=$!
  reach 4021; reach 4022; reach 4011
  timeout 60 nmap -n -Pn -p 4011,4021,4022 --script "ssl-enum-ciphers,ssl-cert,+ssh2-enum-algos,+ssh-hostkey" -oX "$out/nmap.xml" 127.0.0.1 >/dev/null 2>&1
  kill "$one" "$two" "$three" 2>/dev/null
fi
