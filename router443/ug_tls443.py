#!/usr/bin/python3 -I
"""UserrTM • Native Shadowsocks or GOST TLS on 443, reverse mTLS to Node."""
import argparse
import base64
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import signal
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

VERSION = "3.3.3"
DIGESTS = {
    "x86_64": ("amd64", "f4c1255dc892a7014c0ad6e5f1c3573108f7bea4403f04f21873406ab58aa666"),
    "aarch64": ("arm64", "4c704c92df6eeea8a3b08d0de4fd3c44343095a20136b3b6cf334f98d2f174ab"),
}
SERVICE = "ug-tls443.service"
ROOT = Path("/etc/ug-tls443")
BIN = Path("/usr/local/lib/ug-tls443")
UNIT = Path("/etc/systemd/system") / SERVICE
CRED = Path("/run/credentials") / SERVICE
HOOK = Path("/etc/letsencrypt/renewal-hooks/deploy/80-ug-tls443")
LE = Path("/etc/letsencrypt/live")
TARGET = 1194
TLS_PORT = 8443
VPN_PORT = 443
BRIDGE = 12910
LOCAL = "127.0.0.1"
ANY = "0.0.0.0"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def cmd(*args, **kwargs):
    return subprocess.run(list(map(str, args)), check=True, **kwargs)


def output(*args):
    return cmd(*args, stdout=subprocess.PIPE, text=True).stdout.strip()


def domain_name(raw):
    name = raw.strip().lower().rstrip(".")
    pieces = name.split(".")
    require(len(name) <= 235 and len(pieces) > 1 and not pieces[-1].isdigit()
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s)
                    for s in pieces), "Geçerli bir alan adı yazın. https, port veya IP eklemeyin.")
    return name


def vpn_port(raw):
    require(str(raw) == "443", "Bu sürüm sadece 443 kabul eder.")
    return VPN_PORT


def download_gost(dest):
    arch, expected = DIGESTS[platform.machine()]
    name = f"gost_{VERSION}_linux_{arch}.tar.gz"
    url = f"https://github.com/go-gost/gost/releases/download/v{VERSION}/{name}"
    print(f"GOST {VERSION} ({arch}) indiriliyor…", flush=True)
    with tempfile.TemporaryFile() as archive:
        digest = hashlib.sha256()
        with urllib.request.urlopen(url, timeout=60) as response:
            require(response.geturl().startswith("https://"), "Güvensiz indirme.")
            while chunk := response.read(1024 * 256):
                require(archive.tell() + len(chunk) <= 64 * 1024**2, "Arşiv çok büyük.")
                digest.update(chunk)
                archive.write(chunk)
        require(digest.hexdigest() == expected, "GOST SHA-256 uyuşmadı. Kurulum iptal edildi.")
        archive.seek(0)
        with tarfile.open(fileobj=archive, mode="r:gz") as package:
            part = package.getmember("gost")
            require(part.isfile(), "GOST dosyası bulunamadı.")
            with package.extractfile(part) as src, dest.open("xb") as dst:
                shutil.copyfileobj(src, dst)
    dest.chmod(0o755)


def client_identity(work):
    """Keep only one client key. Discard the temporary signing key."""
    def openssl(*args):
        cmd("openssl", *args, cwd=work, stdout=subprocess.DEVNULL)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        signer = Path(tmp).absolute() / "issuer.key"
        request = signer.with_name("request.pem")
        ext = signer.with_name("client.ext")
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                       "extendedKeyUsage=clientAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
        for key in (signer, "client.key"):
            openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", key)
        openssl("req", "-new", "-x509", "-sha256", "-days", "760", "-key", signer,
                "-subj", "/CN=UG Router Node CA", "-out", "ca.pem",
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        openssl("req", "-new", "-key", "client.key", "-subj", "/CN=UG Node", "-out", request)
        openssl("x509", "-req", "-in", request, "-CA", "ca.pem", "-CAkey", signer,
                "-set_serial", "0x" + os.urandom(16).hex(), "-days", "730", "-sha256",
                "-extfile", ext, "-out", "client.pem")
        openssl("verify", "-purpose", "sslclient", "-CAfile", "ca.pem", "client.pem")
    (work / "client.key").chmod(0o600)


def pairing_code(work, domain, port):
    der = ssl.PEM_cert_to_DER_cert((work / "ca.pem").read_text())
    return f"UG443:{domain}:{port}:" + base64.b64encode(der).decode()


def unpack_code(code, work):
    fields = code.strip().split(":")
    require(len(fields) == 4 and fields[0] == "UG443" and len(code) < 4096,
            "Node eşleştirme kodu eksik veya hatalı.")
    domain, port = domain_name(fields[1]), vpn_port(fields[2])
    raw = base64.b64decode(fields[3], validate=True)
    ca = work / "ca.pem"
    ca.write_text(ssl.DER_cert_to_PEM_cert(raw))
    require(cmd("openssl", "x509", "-in", ca, "-outform", "DER",
                stdout=subprocess.PIPE).stdout == raw, "CA biçimi hatalı.")
    require("CA:TRUE" in output("openssl", "x509", "-in", ca, "-noout", "-ext", "basicConstraints"),
            "CA sertifikası gerekli.")
    cmd("openssl", "verify", "-check_ss_sig", "-CAfile", ca, ca)
    return domain, port


def entry_config(creds, allowed_ip, bind_host, tls_port, public_port, bridge_port):
    tls = {"certFile": str(creds / "server.pem"), "keyFile": str(creds / "server.key"),
           "caFile": str(creds / "ca.pem"), "options": {"minVersion": "VersionTLS13"}}
    public_tls = {k: v for k, v in tls.items() if k != 'caFile'}
    public = {"name": "vpn", "addr": f"{bind_host}:{public_port}",
              "listener": {"type": "tls", "tls": public_tls},
              "handler": {"type": "relay", "metadata": {"bind": False, "readTimeout": "10s",
                                                        "udpBufferSize": 65535}},
              "forwarder": {"nodes": [{"name": "ss-only", "addr": f"{LOCAL}:{bridge_port}"}]}}
    return {
        "admissions": [{"name": "node-only", "whitelist": True, "matchers": [allowed_ip + "/32"]}],
        "services": [public, {"name": "entry", "addr": f"{bind_host}:{tls_port}", "admission": "node-only",
                      "listener": {"type": "tls", "tls": tls},
                      "handler": {"type": "relay", "metadata": {"bind": True, "udpBufferSize": 65535}}}],
        "log": {"level": "warn", "output": "stderr"},
    }


def native_config(config, public_port=VPN_PORT, bridge_port=BRIDGE):
    """Keep admission and the mTLS listener. The public listeners never choose destinations."""
    public, tunnel = config["services"]
    bind_host = public["addr"].rsplit(":", 1)[0]
    require(public["name"] == "vpn" and tunnel["name"] == "entry" and
            public["addr"] == f"{bind_host}:{public_port}", "Giriş ayarları tanınmadı.")
    services = []
    for mode in ("tcp", "udp"):
        listener = {"type": mode}
        if mode == "udp":
            listener["metadata"] = {"ttl": "60s", "readBufferSize": 65535, "readQueueSize": 128}
        services.append({"name": "ss-" + mode, "addr": public["addr"],
                         "listener": listener, "handler": {"type": mode},
                         "forwarder": {"nodes": [{"name": "ss-only", "addr": f"{LOCAL}:{bridge_port}"}]}})
    return {**config, "services": services + [tunnel]}


def node_config(creds, domain, connect_host, tls_port, bind_host, ss_port, target_port, server_ca=None):
    tls = {"secure": True, "serverName": domain, "certFile": str(creds / "client.pem"),
           "keyFile": str(creds / "client.key"), "options": {"minVersion": "VersionTLS13"}}
    if server_ca:
        tls["caFile"] = str(server_ca)
    hop = {"name": "entry", "addr": f"{connect_host}:{tls_port}", "connector": {"type": "relay"},
           "dialer": {"type": "tls", "tls": tls}}
    services = []
    for mode in ("rtcp", "rudp"):
        listener = {"type": mode, "chain": "uplink"}
        if mode == "rudp":
            listener["metadata"] = {"ttl": "60s", "readBufferSize": 65535, "readQueueSize": 128}
        services.append({"name": mode, "addr": f"{bind_host}:{ss_port}",
                         "listener": listener, "handler": {"type": mode},
                         "forwarder": {"nodes": [{"name": "ss", "addr": f"{LOCAL}:{target_port}"}]}})
    return {"services": services, "chains": [{"name": "uplink", "hops": [{"name": "edge", "nodes": [hop]}]}],
            "log": {"level": "warn", "output": "stderr"}}


def gateway_config(domain, connect_host, public_port, local_host, local_port, allowed_ip, server_ca=None):
    tls = {"secure": True, "serverName": domain, "options": {"minVersion": "VersionTLS13"}}
    if server_ca:
        tls["caFile"] = str(server_ca)
    hop = {"name": "vpn", "addr": f"{connect_host}:{public_port}",
           "connector": {"type": "relay"}, "dialer": {"type": "tls", "tls": tls}}
    services = []
    for mode in ("tcp", "udp"):
        listener = {"type": mode}
        if mode == "udp":
            listener["metadata"] = {"ttl": "60s", "readBufferSize": 65535, "readQueueSize": 128}
        services.append({"name": "local-" + mode, "addr": f"{local_host}:{local_port}",
                         "listener": listener, "admission": "router-only",
                         "handler": {"type": mode, "chain": "certified"},
                         "forwarder": {"nodes": [{"name": "ss", "addr": f"{LOCAL}:{BRIDGE}"}]}})
    return {"services": services, "chains": [{"name": "certified", "hops": [{"name": "edge", "nodes": [hop]}]}],
            "admissions": [{"name": "router-only", "whitelist": True, "matchers": [allowed_ip + "/32"]}],
            "log": {"level": "warn", "output": "stderr"}}


def loopback(binary, work, native=False):
    """Run disposable GOST peers and an echo target on IPv4 loopback only."""
    host, name = "127.0.0.1", "router.test"
    client_identity(work)

    def issue(*args):
        subprocess.run(["openssl", *args], cwd=work, check=True, timeout=10,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    issue("req", "-x509", *key, "-days", "1", "-subj", "/CN=Router Test CA",
          "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
          "-keyout", "test-ca.key", "-out", "test-ca.pem")
    issue("req", "-new", *key, "-subj", f"/CN={name}", "-keyout", "server.key", "-out", "test.csr")
    (work / "test.ext").write_text(f"subjectAltName=DNS:{name}\nbasicConstraints=critical,CA:FALSE\n"
                                   "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")
    issue("x509", "-req", "-in", "test.csr", "-days", "1", "-CA", "test-ca.pem",
          "-CAkey", "test-ca.key", "-CAcreateserial", "-extfile", "test.ext", "-out", "server.pem")
    (work / "test-ca.key").unlink()

    def stop(proc):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)

    with contextlib.ExitStack() as stack:
        def start(role, config):
            folder = work / role
            folder.mkdir(mode=0o700)
            (folder / "test.json").write_text(json.dumps(config))
            log = stack.enter_context((folder / "run.log").open("wb"))
            proc = subprocess.Popen([str(binary), "-C", "test.json"], cwd=folder,
                                    env=dict(os.environ, HOME=str(folder)), stdout=log,
                                    stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
            stack.callback(stop, proc)
            return proc

        def reserve(port=0, kind=socket.SOCK_STREAM):
            sock = stack.enter_context(socket.socket(socket.AF_INET, kind))
            sock.settimeout(3)
            sock.bind((host, port))
            return sock

        def dial(port, proc):
            deadline = time.monotonic() + 15
            while proc.poll() is None:
                try:
                    return socket.create_connection((host, port), timeout=2)
                except ConnectionRefusedError:
                    if time.monotonic() >= deadline:
                        break
                    time.sleep(0.1)
            raise RuntimeError(f"GOST yerel test portu {port} açılamadı.")

        target = reserve()
        target.listen()
        target_port = target.getsockname()[1]
        udp_target = reserve(target_port, socket.SOCK_DGRAM)
        tls, front = reserve(), reserve()
        tls_port, ss_port = tls.getsockname()[1], front.getsockname()[1]
        front_udp = reserve(ss_port, socket.SOCK_DGRAM)
        public, bridge = reserve(), reserve()
        public_port, bridge_port = public.getsockname()[1], bridge.getsockname()[1]
        if native:
            public_udp = reserve(public_port, socket.SOCK_DGRAM)
        bridge_udp = reserve(bridge_port, socket.SOCK_DGRAM)
        public.close()
        tls.close()
        config = entry_config(work, host, host, tls_port, public_port, bridge_port)
        if native:
            public_udp.close()
            config = native_config(config, public_port, bridge_port)
        server = start("entry", config)
        trust = work / "test-ca.pem"
        ctx = ssl.create_default_context(cafile=str(trust))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        with dial(tls_port, server) as raw:
            try:
                with ctx.wrap_socket(raw, server_hostname=name) as conn:
                    # In TLS 1.3 the client may see the alert only on first read.
                    conn.recv(1)
            except ssl.SSLError as exc:
                if exc.reason != "TLSV13_ALERT_CERTIFICATE_REQUIRED":
                    raise
            else:
                raise RuntimeError("GOST istemci sertifikası zorunluluğu doğrulanamadı.")

        bridge.close()
        bridge_udp.close()
        node = start("node", node_config(work, name, host, tls_port, host, bridge_port, target_port, trust))
        with dial(bridge_port, node):
            with target.accept()[0]:
                pass
        front.close()
        front_udp.close()
        if native:
            gateway, ss_port = server, public_port
        else:
            gateway = start("gateway", gateway_config(name, host, public_port, host, ss_port, host, trust))
        data = os.urandom(1024)

        def receive(sock):
            result = bytearray()
            while len(result) < len(data):
                chunk = sock.recv(len(data) - len(result))
                if not chunk:
                    break
                result.extend(chunk)
            if result != data:
                raise RuntimeError("TCP veri kontrolü başarısız.")

        with dial(ss_port, gateway) as client:
            client.sendall(data)
            with target.accept()[0] as peer:
                peer.settimeout(3)
                receive(peer)
                peer.sendall(data)
                receive(client)

        # The independent UDP bind may finish after the TCP bind.
        udp_target.settimeout(0.4)
        sender = reserve(0, socket.SOCK_DGRAM)
        for _ in range(25):
            sender.sendto(data, (host, ss_port))
            try:
                payload, addr = udp_target.recvfrom(65535)
            except socket.timeout:
                continue
            udp_target.sendto(payload, addr)
            if sender.recvfrom(65535) != (data, (host, ss_port)):
                raise RuntimeError("UDP veri kontrolü başarısız.")
            break
        else:
            raise RuntimeError("GOST üzerinden yerel UDP verisi alınamadı.")
    front_type = "Doğrudan TCP/UDP" if native else "İstemci TLS"
    print(f"Yerel test geçti. {front_type}, Node mTLS ve TCP/UDP veri dönüşü doğrulandı.")


def unit_text(role, domain, port, native=False, worker=False):
    root = ROOT / "links" / "%i" if worker else ROOT
    runtime = "ug443-%i" if worker else "ug-tls443"
    credentials_path = link_credentials("%i") if worker else CRED
    files = {"config.json": root / "config.json"}
    limits = "CapabilityBoundingSet="
    if role == "entry":
        cert = LE / ("ug-tls443-" + domain)
        files.update({"ca.pem": ROOT / "ca.pem", "server.pem": cert / "fullchain.pem",
                      "server.key": cert / "privkey.pem"})
        limits = f"""AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
SocketBindAllow=tcp:{TLS_PORT}
SocketBindAllow=tcp:{port}
SocketBindAllow=tcp:{BRIDGE}
SocketBindAllow=udp:{BRIDGE}
SocketBindDeny=any"""
        if native:
            limits = limits.replace("SocketBindDeny=any", f"SocketBindAllow=udp:{port}\nSocketBindDeny=any")
    else:
        files.update({"client.pem": root / "client.pem", "client.key": root / "client.key"})
    credentials = "\n".join(f"LoadCredential={k}:{v}" for k, v in files.items())
    return f"""[Unit]
Description=UserrTM Router ({role})
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=exec
DynamicUser=yes
{credentials}
ExecStart={BIN}/gost -C {credentials_path}/config.json
Restart=always
RestartSec=5
TimeoutStopSec=15
UMask=0077
{limits}
Environment=HOME=/run/{runtime}
RuntimeDirectory={runtime}
RuntimeDirectoryMode=0700
WorkingDirectory=/run/{runtime}
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictSUIDSGID=yes
LockPersonality=yes
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
"""


def check_free(port, udp=False):
    for kind in ([socket.SOCK_STREAM, socket.SOCK_DGRAM] if udp else [socket.SOCK_STREAM]):
        with socket.socket(socket.AF_INET, kind) as s:
            try:
                s.bind((ANY, port))
            except OSError as exc:
                proto = "TCP" if kind == socket.SOCK_STREAM else "UDP"
                raise RuntimeError(f"{port}/{proto} kullanılamıyor. Mevcut servisi durdurmadım.") from exc


def check_target():
    listing = output("ss", "-Hlnut", f"sport = :{TARGET}")
    for proto in ("tcp", "udp"):
        require(any(row.split()[0] == proto and row.split()[4] in
                    (f"{ANY}:{TARGET}", f"{LOCAL}:{TARGET}", f"*:{TARGET}", f"[::]:{TARGET}")
                    for row in listing.splitlines() if len(row.split()) >= 5),
                f"Node üzerinde {LOCAL}:{TARGET}/{proto} dinleyicisi görünmüyor. "
                "Marzban Node, host ağı ve Shadowsocks TCP+UDP ayarını kontrol edin.")
    with socket.create_connection((LOCAL, TARGET), timeout=3):
        pass


def resolve_entry(domain):
    hosts = {addr[4][0] for addr in socket.getaddrinfo(domain, TLS_PORT, type=socket.SOCK_STREAM)}
    require(len(hosts) == 1, "Tek A kaydı kullanın. Eski AAAA veya ek A kayıtlarını kaldırın.")
    ip = ipaddress.IPv4Address(hosts.pop())
    require(ip.is_global and not ip.is_multicast, "Genel IPv4 adresi gerekli.")
    print(f"DNS  {domain} → {ip}  (giriş VPS)")
    return str(ip)


def say_yes(prompt):
    require(input(prompt + " [evet/H] ").strip().lower() in ("evet", "e", "yes", "y"), "İptal edildi.")


def prerequisites(role):
    missing = [pkg for exe, pkg in [("openssl", "openssl"), ("ss", "iproute2")]
               if not shutil.which(exe)]
    if not Path("/etc/ssl/certs/ca-certificates.crt").is_file():
        missing.append("ca-certificates")
    if role == "entry" and not Path("/usr/bin/certbot").is_file():
        require(not shutil.which("certbot"), "Başka bir Certbot kurulumu bulundu. APT sürümü gerekli.")
        missing.append("certbot")
    if missing:
        print("Eksik APT paketleri", ", ".join(missing))
        cmd("apt-get", "update", umask=0o022)
        cmd("apt-get", "install", "-y", "--no-install-recommends", *missing, umask=0o022)


def automatic_certificate(domain, email, agree_tos):
    """Reuse a named lineage across IP changes. Return True only for a new leaf."""
    domain = domain_name(domain)
    name = "ug-tls443-" + domain
    path = LE / name
    renewal = LE.parent / "renewal" / (name + ".conf")
    leaf, chain = path / "cert.pem", path / "chain.pem"
    full, key = path / "fullchain.pem", path / "privkey.pem"

    def verify():
        require(renewal.is_file(), "Certbot yenileme kaydı eksik. Sertifikayı kontrol edin.")
        current = leaf.read_bytes()
        require(full.read_bytes().split() == current.split() + chain.read_bytes().split(),
                "Sertifika zinciri değişti veya eksik. Certbot işlemi bitince tekrar deneyin.")
        cmd("openssl", "verify", "-purpose", "sslserver", "-verify_hostname", domain,
            "-untrusted", chain, leaf)
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(full, key, password=b"")
        require(current == leaf.read_bytes(), "Sertifika değişti. Tekrar deneyin.")
        return current

    exists = path.is_dir()
    require(exists == renewal.is_file(), "Certbot kayıtları eksik. Mevcut dosyalar korunuyor.")
    old = leaf.read_bytes() if exists else None
    if not exists:
        email = (email or input("Let's Encrypt için e-posta adresiniz: ")).strip()
        require(re.fullmatch(r"[^\s@-][^\s@]*@[^\s@]+\.[^\s@]+", email), "E-posta geçersiz.")
        check_free(80)
        print("Alan adı sertifika şeffaflık kayıtlarına girer. Koşullar https://letsencrypt.org/repository/")
        if not agree_tos:
            say_yes("Let's Encrypt koşullarını kabul edip sertifika almak istiyor musunuz?")
        cmd("/usr/bin/certbot", "certonly", "--standalone", "--preferred-challenges", "http",
            "--non-interactive", "--agree-tos", "--email", email, "--keep-until-expiring",
            "--cert-name", name, "-d", domain)
    elif subprocess.run(["openssl", "x509", "-in", leaf, "-noout", "-checkend", "2592000"],
                        stdout=subprocess.DEVNULL).returncode:
        # Certbot decides whether renewal is due and serializes access with its own locks.
        cmd("/usr/bin/certbot", "renew", "--cert-name", name, "--non-interactive")
    current = verify()
    cmd("systemctl", "enable", "--now", "certbot.timer")
    print("Sertifika alındı veya yenilendi." if old != current else "Geçerli sertifika korundu.")
    return old != current


def verified_tunnel(domain, ip):
    """Check that the server requires our certificate and accepts this client."""
    for present in (False, True):
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        if present:
            ctx.load_cert_chain(ROOT / "client.pem", ROOT / "client.key")
        try:
            with socket.create_connection((ip, TLS_PORT), timeout=6) as raw:
                with ctx.wrap_socket(raw, server_hostname=domain) as conn:
                    conn.settimeout(1.0)
                    try:
                        conn.recv(1)
                    except socket.timeout:
                        if present:
                            print("Alan adı ve karşılıklı TLS 1.3 kontrolü geçti.")
                            return
        except ssl.SSLError as exc:
            if not present and exc.reason == "TLSV13_ALERT_CERTIFICATE_REQUIRED":
                continue
            raise
        raise RuntimeError("mTLS kontrolü başarısız. Node IP, sertifika ve 8443/TCP ayarını kontrol edin.")


def service_active():
    return subprocess.run(["systemctl", "is-active", "--quiet", SERVICE]).returncode == 0


def sockets_ok(role, port, native=False):
    pid = output("systemctl", "show", "-p", "MainPID", "--value", SERVICE)
    if not pid.isdigit() or int(pid) == 0:
        return False
    if role == "node":
        rows = output("ss", "-Hntp", "state", "established", f"dport = :{TLS_PORT}")
        return sum(f"pid={pid}," in s for s in rows.splitlines()) >= 2
    if not owns_listeners(pid, native):
        return False
    rows = output("ss", "-Hlnutp", f"sport = :{BRIDGE}")
    return {"tcp", "udp"} <= {s.split()[0] for s in rows.splitlines()
                             if f"pid={pid}," in s and s.split()[4] == f"{LOCAL}:{BRIDGE}"}


def owns_listeners(pid, native=False):
    ports = [("-Hlntp", TLS_PORT), ("-Hlntp", VPN_PORT)]
    if native:
        ports.append(("-Hlnup", VPN_PORT))
    return pid.isdigit() and int(pid) > 0 and all(
        f"pid={pid}," in output("ss", flags, f"sport = :{p}") for flags, p in ports)


def report(message, *, file=None):
    # A closed SSH session must not interrupt a rollback.
    with contextlib.suppress(OSError):
        print(message, file=file, flush=True)


def show_status(state, wait=0):
    role, domain, port = state["role"], state["domain"], state["port"]
    native = state.get("native") is True
    front = "Shadowsocks TCP/UDP" if native else "GOST Relay + TLS"
    if role == "node":
        front = "müşteri protokolü giriş VPS'de belirlenir"
    report(f"{role}  |  {domain}:{TLS_PORT} mTLS  |  {domain}:{port} {front}  |  Node {LOCAL}:{TARGET}")
    cert = (ROOT / "client.pem" if role == "node" else LE / ("ug-tls443-" + domain) / "cert.pem")
    report(output("openssl", "x509", "-in", cert, "-noout", "-enddate"))
    if not service_active():
        report("Servis etkin değil." + (" Hazırsa 'ug-tls443 connect' çalıştırın." if role == "node" else ""))
        return False
    deadline = time.monotonic() + wait
    while not sockets_ok(role, port, native):
        if time.monotonic() >= deadline:
            report("Servis açık, tünel henüz doğrulanmadı. 'ug-tls443 logs' ile kontrol edin.")
            return False
        time.sleep(0.5)
    report(f"Girişte 443 {front}, 8443/mTLS ve yerel TCP/UDP tüneli açık." if role == "entry" else
          "Node üzerinde iki tünel bağlantısı açık. Girişte de 'ug-tls443 status' çalıştırın.")
    return True


def print_code(state):
    require(state["role"] == "node", "Bu işlem yalnızca Node üzerinde kullanılabilir.")
    print("Yeni VPS'ye aşağıdaki UG443 satırının tamamını kopyalayın. Özel anahtar içermez.")
    print(pairing_code(ROOT, state["domain"], state["port"]))
    print(output("openssl", "x509", "-in", ROOT / "ca.pem", "-noout", "-fingerprint", "-sha256"))
    print("Giriş kurulunca bu Node üzerinde 'sudo ug-tls443 connect' çalıştırın.")


MANAGER = Path("/usr/local/sbin/ug-tls443")


def hook_text(domain):
    return f"""#!/bin/sh
set -eu
if [ "${{RENEWED_LINEAGE:-}}" = "{LE}/ug-tls443-{domain}" ]; then
    /usr/bin/systemctl try-restart {SERVICE}
fi
"""


def install(role, port, native=False, setup=None):
    require(not any(os.path.lexists(p) for p in (ROOT, UNIT, BIN, MANAGER, HOOK)),
            "Kurulum yolu dolu. 'ug-tls443 status' ile kontrol edin. Üzerine yazılmadı.")
    query = subprocess.run(["systemctl", "show", "-p", "LoadState", "--value", SERVICE],
                           text=True, stdout=subprocess.PIPE)
    require(query.returncode in (0, 4) and query.stdout.strip() == "not-found",
            "Aynı adda servis var veya systemd durumuna erişilemedi.")
    require(int(output("systemctl", "--version").split()[1]) >= 249, "systemd 249+ gerekli.")
    with tempfile.TemporaryDirectory(prefix="ug-tls443-", dir="/var/tmp") as tmp:
        work = Path(tmp)
        if role == "node":
            domain = domain_name(input("Yeni VPS'ye yönlenen alan adı: "))
            entry_ip = resolve_entry(domain)
            print(f"Node → {domain}:{TLS_PORT} mTLS, Node hedefi {LOCAL}:{TARGET}.")
            print(f"{port} üzerindeki müşteri protokolünü giriş VPS belirler.")
            say_yes("DNS adresi yeni giriş VPS'nize mi ait? Node hazırlansın mı?")
            prerequisites(role)
            check_target()
            client_identity(work)
            config = node_config(CRED, domain, entry_ip, TLS_PORT, LOCAL, BRIDGE, TARGET)
        else:
            check_free(VPN_PORT, udp=native)
            check_free(TLS_PORT)
            check_free(BRIDGE, udp=True)
            if setup:
                args, requested, address = setup
                confirm_address(address)
                code = args.pair or input("Node'dan aldığınız UG443 satırı: ").strip()
                require(code.startswith(f"UG443:{requested}:443:"), "Node kodu farklı bir alan adına ait.")
            else:
                code = input("Node'dan aldığınız UG443 satırı: ").strip()
            prerequisites(role)
            domain, port = unpack_code(code, work)
            entry_ip = resolve_entry(domain)
            if setup:
                require(entry_ip == address, "Kurulum sırasında DNS değişti. Tekrar deneyin.")
            allowed = ipaddress.IPv4Address((args.node_ip if setup else None) or
                                           input("Node VPS'nin genel çıkış IPv4 adresi: ").strip())
            require(allowed.is_global and not allowed.is_multicast and str(allowed) != entry_ip,
                    "Node ve giriş farklı genel IPv4 adresleri kullanmalı.")
            print(output("openssl", "x509", "-in", work / "ca.pem", "-noout", "-fingerprint", "-sha256"))
            front = "standart Shadowsocks TCP/UDP" if native else "GOST Relay + TLS"
            print(f"Node {allowed} → {domain}:{TLS_PORT}/TCP (mTLS). Müşteri {front} → {domain}:{port}.")
            if not setup or not args.pair:
                say_yes("DNS bu VPS'ye mi ait ve SHA-256 parmak izi Node ile aynı mı?")
            config = entry_config(CRED, str(allowed), ANY, TLS_PORT, VPN_PORT, BRIDGE)
            if native:
                config = native_config(config)
        binary = work / "gost"
        download_gost(binary)
        with tempfile.TemporaryDirectory(dir=tmp) as test:
            loopback(binary, Path(test), native)
        if setup:
            require(resolve_entry(domain) == entry_ip, "DNS değişti. Sertifika talep edilmedi.")
            automatic_certificate(domain, args.email, args.agree_tos)
        elif role == "entry":
            automatic_certificate(domain, None, False)
        state = dict(role=role, domain=domain, port=port, ip=entry_ip)
        if native:
            state["native"] = True
        publish_files(work, state, config)
        print("Yönetim komutu  sudo ug-tls443")
        if setup:
            return
        if role == "node":
            print_code(state)
        elif native:
            print("Giriş hazır. Node'da 'sudo ug-tls443 connect' çalıştırın. Girişte 'sudo ug-tls443 status' ile kontrol edin.")
            print(f"Standart Shadowsocks  {domain}:{port} TCP/UDP. Parola ve yöntem Marzban'dan alınır.")
        else:
            print("Giriş hazır. GOST istemci ayarı için 12 seçin. Node üzerinde 'sudo ug-tls443 connect' çalıştırın.")
            print(f"Ardından burada 'sudo ug-tls443 status' ile {port}/TLS ve tüneli kontrol edin.")


def publish_files(work, state, config):
    role, domain, port = state["role"], state["domain"], state["port"]
    created = []

    def write(path, data, mode):
        with path.open("xb") as f:
            created.append(path)
            f.write(data)
        path.chmod(mode)

    try:
        for folder in (BIN.parent, MANAGER.parent):
            if not folder.exists():
                folder.mkdir(mode=0o755)
                folder.chmod(0o755)
        for folder, mode in ((ROOT, 0o700), (BIN, 0o755)):
            folder.mkdir(mode=mode)
            created.append(folder)
            folder.chmod(mode)
        write(BIN / "gost", (work / "gost").read_bytes(), 0o755)
        for f in (["ca.pem", "client.pem", "client.key"] if role == "node" else ["ca.pem"]):
            write(ROOT / f, (work / f).read_bytes(), 0o600)
        write(ROOT / "config.json", json.dumps(config, indent=2).encode(), 0o600)
        write(ROOT / "state.json", json.dumps(state).encode(), 0o600)
        native = state.get("native") is True
        write(UNIT, unit_text(role, domain, port, native).encode(), 0o644)
        write(MANAGER, Path(__file__).read_bytes(), 0o755)
        if role == "entry":
            HOOK.parent.mkdir(parents=True, exist_ok=True)
            write(HOOK, hook_text(domain).encode(), 0o700)
        cmd("systemctl", "daemon-reload")
        if role == "entry":
            cmd("systemctl", "enable", "--now", SERVICE)
            for _ in range(20):
                time.sleep(0.25)
                require(service_active(), "Servis açılamadı. journalctl -u ug-tls443.service ile kontrol edin.")
                pid = output("systemctl", "show", "-p", "MainPID", "--value", SERVICE)
                if owns_listeners(pid, native):
                    break
            else:
                raise RuntimeError("GOST 443/TCP ve 8443/TCP portlarını birlikte açamadı.")
    except BaseException:
        if UNIT in created:
            subprocess.run(["systemctl", "disable", "--now", SERVICE], check=False)
        for path in reversed(created):
            if path.is_dir():
                path.rmdir()
            else:
                path.unlink(missing_ok=True)
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        raise


def remove(state):
    role = state["role"]
    require(role in ("node", "entry"), "Geçersiz rol.")
    if role == "node":
        say_yes("NODE üzerindesiniz. Node anahtarı da silinecek ve yeniden eşleştirme gerekecek. Kaldırılsın mı?")
        disable_follow()
        (ROOT / "pending-ip.json").unlink(missing_ok=True)
    else:
        say_yes(f"{state['domain']} için yalnız bu VPS'deki giriş kaldırılsın mı? Certbot kayıtları kalır.")
    cmd("systemctl", "disable", "--now", SERVICE)
    if state["role"] == "entry":
        HOOK.unlink(missing_ok=True)
        (ROOT / "before-native.json").unlink(missing_ok=True)
    for path in [UNIT, MANAGER, BIN / "gost"] + [ROOT / f for f in
                 ("ca.pem", "client.key", "client.pem", "config.json", "state.json")]:
        path.unlink(missing_ok=True)
    cmd("systemctl", "daemon-reload")
    for folder in (ROOT, BIN):
        if not any(folder.iterdir()):
            folder.rmdir()
    print("Bu makinedeki tünel kaldırıldı. Certbot kayıtları, paketler ve diğer servisler korundu.")


# The previous public release installed the verified file itself as the manager.
LEGACY_SHA256 = "04397ce3b053204424329c68ecf8171a952a2f51e3d64c03d105add6fa8808d8"


def atomic_write(path, data, mode):
    """Write a complete sibling before atomically replacing one managed file."""
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def managed_paths():
    return {"config": (ROOT / "config.json", 0o600), "unit": (UNIT, 0o644),
            "manager": (MANAGER, 0o755), "state": (ROOT / "state.json", 0o600)}


def native_files(old):
    """Recognize only the standard entry installation. Do not silently drop local edits."""
    state = json.loads(old["state"])
    require(state.get("role") == "entry" and state.get("port") == VPN_PORT and
            not state.get("native"), "Önceki 443/TLS giriş VPS kurulumu gerekli.")
    domain = domain_name(state["domain"])
    require(state["domain"] == domain, "Beklenmeyen alan adı.")
    config = json.loads(old["config"])
    node = ipaddress.IPv4Interface(config["admissions"][0]["matchers"][0])
    original = entry_config(CRED, str(node.ip), ANY, TLS_PORT, VPN_PORT, BRIDGE)
    require(config == original, "Özel GOST ayarları bulundu. Dosyalara dokunulmadı.")
    require(old["unit"] == unit_text("entry", domain, VPN_PORT).encode(),
            "Servis ayarları değiştirilmiş. Dosyalara dokunulmadı.")
    manager = Path(__file__).read_bytes()
    require(hashlib.sha256(old["manager"]).hexdigest() in KNOWN_RELEASES or old["manager"] == manager,
            "Kurulu yönetici sürümü tanınmadı. Dosyalara dokunulmadı.")
    return {"config": json.dumps(native_config(config), indent=2).encode(),
            "unit": unit_text("entry", domain, VPN_PORT, native=True).encode(),
            "manager": manager, "state": json.dumps({**state, "native": True}).encode()}


def publish_mode(files):
    for name, (path, mode) in managed_paths().items():
        if not path.exists() or path.read_bytes() != files[name]:
            atomic_write(path, files[name], mode)
    cmd("systemctl", "daemon-reload", timeout=45)
    cmd("systemctl", "restart", SERVICE, timeout=50)
    report("Giriş yeniden başladı. Node tünelleri bekleniyor…")
    return show_status(json.loads(files["state"]), wait=60)


def switch_entry(rollback=False):
    """In-place change only on the entry. No account data, certificates or Node files are written."""
    backup = ROOT / "before-native.json"
    paths = managed_paths()
    require(ROOT.is_dir() and not ROOT.is_symlink() and (ROOT / "state.json").is_file(),
            "Önce mevcut 443 giriş VPS'sine bağlanın.")
    state = json.loads((ROOT / "state.json").read_bytes())
    require(state["role"] == "entry" and state["port"] == VPN_PORT,
            "Yalnız 443 giriş VPS üzerinde çalıştırın. Node ayarları korunuyor.")
    require(all(p.is_file() and not p.is_symlink() for p, _ in paths.values())
            and not backup.is_symlink(), "Dosya yapısı tanınmadı.")
    current = {name: p.read_bytes() for name, (p, _) in paths.items()}
    if rollback:
        require(backup.is_file(), "Bu girişte kayıtlı geçiş yedeği yok.")
        saved = json.loads(backup.read_bytes())
        old = {k: base64.b64decode(saved[k], validate=True) for k in paths}
        new = native_files(old)
        if state.get("native") and json.loads(new["state"])["ip"] != state["ip"]:
            ip = public_ip(state["ip"])
            new["state"] = json.dumps({**json.loads(new["state"]), "ip": ip}).encode()
            old["state"] = json.dumps({**json.loads(old["state"]), "ip": ip}).encode()
        require(all(current[k] in (old[k], new[k]) for k in paths),
                "Geçişten sonra yerel değişiklik yapılmış. Yedek korunuyor, üzerine yazılmadı.")
        print("Önceki GOST TLS girişine dönülüyor…", flush=True)
        require(publish_mode(old), "Eski ayarlar yazıldı. Tünel henüz doğrulanmadı, yedek korundu.")
        backup.unlink()
        print("Geri dönüş tamamlandı. 443 yeniden GOST Relay + TLS kullanıyor.")
        return True
    if state.get("native") is True:
        print("Standart Shadowsocks zaten seçili. Servis yeniden başlatılmadı.")
        return show_status(state, wait=10)

    new = native_files(current)
    snapshot = json.dumps({k: base64.b64encode(v).decode("ascii") for k, v in current.items()}).encode()
    require(not backup.exists() or backup.read_bytes() == snapshot,
            "Farklı bir yedek bulundu. Önce 'rollback' ile kontrol edin.")
    require(service_active() and sockets_ok("entry", VPN_PORT),
            "Önce mevcut tüneli kontrol edin: sudo ug-tls443 status")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        try:
            udp.bind((ANY, VPN_PORT))
        except OSError as exc:
            raise RuntimeError("443/UDP kullanılamıyor. Mevcut servise dokunulmadı.") from exc
    with tempfile.TemporaryDirectory(prefix="ug-native-", dir="/var/tmp") as tmp:
        loopback(BIN / "gost", Path(tmp), native=True)
    print(f"{state['domain']}:443 → standart Shadowsocks TCP/UDP. Node 8443/mTLS korunuyor.", flush=True)
    if not backup.exists():
        atomic_write(backup, snapshot, 0o600)
    print(f"Yedek hazır  {backup}. Giriş kısa süreliğine yeniden başlatılacak.", flush=True)
    try:
        require(publish_mode(new), "Yeni giriş ve iki Node tüneli birlikte doğrulanamadı.")
    except BaseException:
        report("Geçiş başarısız oldu. Eski giriş ayarları geri yükleniyor…", file=sys.stderr)
        try:
            if publish_mode(current):
                backup.unlink()
                report("Eski GOST TLS girişi geri yüklendi.", file=sys.stderr)
            else:
                report("Eski dosyalar geri yüklendi. Node bağlantısını kontrol edin.", file=sys.stderr)
        except BaseException as exc:
            raise RuntimeError(f"Geri dönüş tamamlanamadı. Yedek {backup}. İndirdiğiniz dosyayla 'rollback' çalıştırın.") from exc
        raise
    print("HAZIR  Standart ss:// profiliyle bağlanın. GOST istemcisi gerekmez.")
    print("Geri dönüş  sudo ug-tls443 rollback")
    return True


def interrupted(signum, frame):
    raise KeyboardInterrupt


# DNS tracking only runs on the Node. The existing domain and client identity stay fixed.
PREVIOUS_SHA256 = "9b8d064a169ef37e6ab8f9513c328786f595ff1bd5c65f6d9803173fb03db7b4"
SINGLE_SHA256 = "e679f02ffb4f2e322f6af63efdd1cadb094218ddf187637ecf31493371d649e2"
KNOWN_RELEASES = (LEGACY_SHA256, PREVIOUS_SHA256, SINGLE_SHA256)
DNS_SERVICE = "ug-tls443-dns.service"
DNS_TIMER = "ug-tls443-dns.timer"


def check_manager():
    require(MANAGER.is_file() and not MANAGER.is_symlink() and ROOT.is_dir() and not ROOT.is_symlink(),
            "Kurulu ug-tls443 yöneticisi bulunamadı.")
    old = MANAGER.read_bytes()
    require(hashlib.sha256(old).hexdigest() in KNOWN_RELEASES
            or old == Path(__file__).read_bytes(), "Özel yönetici dosyasının üzerine yazılmadı.")
    return old


def node_ready(ip):
    pid = output("systemctl", "show", "-p", "MainPID", "--value", SERVICE)
    if not pid.isdigit() or int(pid) == 0:
        return False
    rows = output("ss", "-Hntp", "state", "established", f"dport = :{TLS_PORT}")
    peers = {f"{ip}:{TLS_PORT}", f"[::ffff:{ip}]:{TLS_PORT}"}
    return sum(f"pid={pid}," in row and bool(set(row.split()) & peers)
               for row in rows.splitlines()) >= 2


def node_settings(domain, ip):
    return node_config(CRED, domain, ip, TLS_PORT, LOCAL, BRIDGE, TARGET)


def node_state():
    state = json.loads((ROOT / "state.json").read_bytes())
    require(state.get("role") == "node" and state.get("port") == VPN_PORT,
            "Bu işlem yalnızca mevcut Marzban Node üzerinde çalışır.")
    require(domain_name(state["domain"]) == state["domain"], "Alan adı geçersiz.")
    ipaddress.IPv4Address(state["ip"])
    return state


def recover_target(state):
    # A power loss between the two replacements leaves the state file as the commit point.
    journal = ROOT / "pending-ip.json"
    if not journal.exists():
        return
    pending = json.loads(journal.read_bytes())
    domain, saved = state["domain"], state["ip"]
    require(domain == pending["domain"] and saved in (pending["old"], pending["new"]),
            "Yarım kalmış işlemin alan adı veya adresi uyuşmuyor.")
    path = ROOT / "config.json"
    variants = [node_settings(domain, str(ipaddress.IPv4Address(pending[k]))) for k in ("old", "new")]
    require(json.loads(path.read_bytes()) in variants, "Yerel Node değişikliği bulundu.")
    atomic_write(path, json.dumps(node_settings(domain, saved), indent=2).encode(), 0o600)
    if service_active():
        cmd("systemctl", "restart", SERVICE, timeout=50)
    journal.unlink()


def retarget_node(state, ip, allow_start=False):
    """Check the new endpoint before interrupting the existing connection."""
    require(state["role"] == "node" and state == node_state(), "Node durumu değişmiş.")
    domain, old_ip = state["domain"], state["ip"]
    ip = str(ipaddress.IPv4Address(ip))
    recover_target(state)
    if ip == old_ip:
        return False
    path = ROOT / "config.json"
    old = path.read_bytes()
    require(json.loads(old) == node_settings(domain, old_ip), "Node ayarları özelleştirilmiş, değiştirilmedi.")
    was_running = service_active()
    require(was_running or allow_start, "Node servisi kapalı, otomatik geçiş yapılmadı.")
    check_target()
    verified_tunnel(domain, ip)
    statefile, journal = ROOT / "state.json", ROOT / "pending-ip.json"
    original = statefile.read_bytes()
    change = {"domain": domain, "old": old_ip, "new": ip}
    atomic_write(journal, json.dumps(change).encode(), 0o600)
    try:
        atomic_write(path, json.dumps(node_settings(domain, ip), indent=2).encode(), 0o600)
        cmd("systemctl", "restart", SERVICE, timeout=50)
        deadline = time.monotonic() + 30
        while not node_ready(ip):
            require(time.monotonic() < deadline, "Yeni IP'de iki tünel açılamadı.")
            time.sleep(0.5)
        time.sleep(0.6)
        require(node_ready(ip), "Yeni bağlantı kalıcı olmadı.")
        atomic_write(statefile, json.dumps({**state, "ip": ip}).encode(), 0o600)
        journal.unlink()
    except BaseException:
        report("Yeni IP kullanılamadı, önceki Node ayarları geri yükleniyor.", file=sys.stderr)
        atomic_write(path, old, 0o600)
        atomic_write(statefile, original, 0o600)
        cmd("systemctl", "restart" if was_running else "stop", SERVICE, timeout=50)
        journal.unlink(missing_ok=True)
        raise
    report(f"Node bağlantısı taşındı  {domain}  {old_ip} → {ip}:{TLS_PORT} mTLS")
    return True


def sync_node():
    state = node_state()
    if not service_active():
        return
    recover_target(state)
    with contextlib.redirect_stdout(None):
        target = resolve_entry(state["domain"])
    if target != state["ip"]:
        retarget_node(state, target)


def dns_units():
    service = f"""[Unit]
Description=UserrTM Node verified DNS update
After=network-online.target
ConditionPathExists={ROOT}/follow.json

[Service]
Type=oneshot
ExecStart={MANAGER} sync
TimeoutStartSec=210
UMask=0077
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
ProtectSystem=full
ReadWritePaths={ROOT}
"""
    timer = f"""[Unit]
Description=UserrTM Node DNS timer

[Timer]
OnActiveSec=12s
OnUnitInactiveSec=30s
AccuracySec=3s
Unit={DNS_SERVICE}

[Install]
WantedBy=timers.target
"""
    return {UNIT.parent / DNS_SERVICE: service.encode(), UNIT.parent / DNS_TIMER: timer.encode()}


def public_ip(value):
    ip = ipaddress.IPv4Address(value)
    require(ip.is_global and not ip.is_multicast, "Genel IPv4 adresi gerekli.")
    return str(ip)


def show_install_command():
    state = node_state()
    settings = json.loads((ROOT / "follow.json").read_bytes())
    print_setup_command(ROOT, state, settings)


def print_setup_command(folder, state, settings):
    ref = settings["ref"]
    require(re.fullmatch(r"[a-f0-9]{40}|router-mtls", ref), "GitHub sürümü hatalı.")
    url = f"https://raw.githubusercontent.com/userrtm/vps-auto/{ref}/router443/ug_tls443.py"
    digest = hashlib.sha256(MANAGER.read_bytes()).hexdigest()
    code = pairing_code(folder, state["domain"], VPN_PORT)
    args = ["sudo", "/usr/bin/python3", "-I", "ug443.py", "setup", "--email", settings["email"],
            "--node-ip", public_ip(settings["node_ip"]), "--pair", code]
    if settings.get("agree_tos"):
        args.append("--agree-tos")
    report("Yeni giriş VPS'sinde aşağıdaki satırın tamamını çalıştırın. Node özel anahtarı içermez.")
    report("cd ~ && curl -fsSL " + url + " -o ug443.py && echo '" + digest +
           "  ug443.py' | sha256sum -c - && " + shlex.join(args))


def enable_follow(args, *, multiple=False):
    state = node_state()
    old = check_manager()
    recover_target(state)
    require(json.loads((ROOT / "config.json").read_bytes()) == node_settings(state["domain"], state["ip"]),
            "Özel Node yapılandırması korunuyor.")
    require(service_active(), "Önce Node servisini başlatın. Kapalı servis otomatik açılmaz.")
    pairing_code(ROOT, state["domain"], VPN_PORT)  # Validate the local CA before installing the timer.
    file = ROOT / "follow.json"
    last = file.read_bytes() if file.exists() else None
    known = json.loads(last) if last else {}
    email = (args.email or known.get("email") or input("Let's Encrypt e-postası: ")).strip()
    require(re.fullmatch(r"[^\s@-][^\s@]*@[^\s@]+\.[^\s@]+", email), "E-posta geçersiz.")
    ip = public_ip(args.node_ip or known.get("node_ip") or input("Node genel IPv4 adresi: ").strip())
    ref = args.ref or ("router-mtls" if multiple else known.get("ref", "router-mtls"))
    require(re.fullmatch(r"[a-f0-9]{40}|router-mtls", ref), "GitHub sürümü hatalı.")
    settings = dict(email=email, node_ip=ip, ref=ref, agree_tos=bool(args.agree_tos))
    units = dns_units()
    for path, data in units.items():
        require(not os.path.lexists(path) or (last and not path.is_symlink() and path.read_bytes() == data),
                f"{path} zaten var. Başka servise dokunulmadı.")
    created = []
    try:
        for path, data in units.items():
            if not path.exists():
                atomic_write(path, data, 0o644)
                created.append(path)
        atomic_write(file, json.dumps(settings).encode(), 0o600)
        atomic_write(MANAGER, Path(__file__).read_bytes(), 0o755)
        cmd("systemctl", "daemon-reload")
        cmd("systemctl", "enable", "--now", DNS_TIMER)
        cmd("systemctl", "is-active", "--quiet", DNS_TIMER)
    except BaseException:
        if not last:
            subprocess.run(["systemctl", "disable", "--now", DNS_TIMER], check=False)
        atomic_write(MANAGER, old, 0o755)
        if last:
            atomic_write(file, last, 0o600)
        else:
            file.unlink(missing_ok=True)
        for path in created:
            path.unlink(missing_ok=True)
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        raise
    report(f"DNS takibi açık  {state['domain']}  •  Yaklaşık her 30 saniyede kontrol edilir.")
    if not multiple:
        show_install_command()
    return settings


def disable_follow():
    settings = ROOT / "follow.json"
    if not settings.exists():
        return
    units = dns_units()
    for path, data in units.items():
        require(not path.exists() or path.read_bytes() == data, f"Özel dosya korunuyor  {path}")
    if (UNIT.parent / DNS_TIMER).exists():
        cmd("systemctl", "disable", "--now", DNS_TIMER)
    for path in units:
        path.unlink(missing_ok=True)
    settings.unlink()
    cmd("systemctl", "daemon-reload")
    report("DNS takibi kaldırıldı. Node tüneli mevcut IP'de bırakıldı.")



# The original tunnel stays on ug-tls443.service. New links have isolated
# systemd credentials, client CAs, private runtime directories and DNS timers.
LOCK_DIR = Path("/run")
BASE_LINK = "original"


def link_id(domain):
    return hashlib.sha256(domain_name(domain).encode("ascii")).hexdigest()[:20]


def link_service(key):
    return f"ug443@{key}.service"


def link_credentials(key):
    return Path("/run/credentials") / link_service(key)


def link_timer(key):
    return f"ug443-watch@{key}.timer"


def multi_units():
    watcher = f"""[Unit]
Description=UserrTM entry %i authentication and DNS
After=network-online.target
ConditionPathExists={ROOT}/links/%i/state.json

[Service]
Type=oneshot
ExecStart={MANAGER} worker %i
TimeoutStartSec=210
UMask=0077
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
ProtectSystem=full
ReadWritePaths={ROOT}/links/%i
"""
    timer = """[Unit]
Description=UserrTM entry %i DNS timer

[Timer]
OnActiveSec=5s
OnUnitInactiveSec=30s
RandomizedDelaySec=4s
AccuracySec=2s

[Install]
WantedBy=timers.target
"""
    return {UNIT.parent / link_service(""): unit_text("node", "", VPN_PORT, worker=True).encode(),
            UNIT.parent / "ug443-watch@.service": watcher.encode(),
            UNIT.parent / link_timer(""): timer.encode()}


@contextlib.contextmanager
def multi_lock(key, wait=True):
    require(key in (BASE_LINK, "registry") or re.fullmatch("[0-9a-f]{20}", key), "Geçersiz giriş kimliği.")
    with (LOCK_DIR / ("ug443-" + key + ".lock")).open("a") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError:
            raise RuntimeError("Bu girişte işlem devam ediyor. Biraz sonra tekrar deneyin.")
        yield


def multi_settings():
    file = ROOT / "multi.json"
    require(file.is_file(), "Önce Node'da 'multi' ile çoklu giriş yönetimini açın.")
    return json.loads(file.read_bytes())


def link_folder(key):
    if key == BASE_LINK:
        return ROOT
    require(re.fullmatch("[0-9a-f]{20}", key), "Geçersiz giriş kimliği.")
    return ROOT / "links" / key


def read_link(key):
    folder = link_folder(key)
    require(not folder.is_symlink() and (folder / "state.json").is_file(), "Giriş kaydı bulunamadı.")
    state = json.loads((folder / "state.json").read_bytes())
    require(state.get("role") == "node" and state.get("port") == VPN_PORT
            and domain_name(state["domain"]) == state["domain"]
            and (key == BASE_LINK or link_id(state["domain"]) == key), "Giriş kaydı tutarsız.")
    ipaddress.IPv4Address(state["ip"])
    return state


def records():
    if (ROOT / "state.json").is_file():
        yield BASE_LINK, read_link(BASE_LINK)
    for folder in sorted((ROOT / "links").glob("*")):
        if re.fullmatch("[0-9a-f]{20}", folder.name):
            yield folder.name, read_link(folder.name)


def lookup(domain):
    name = domain_name(domain)
    for key, state in records():
        if state["domain"] == name:
            return key
    raise ValueError(f"{name} kayıtlı değil. 'list' ile kontrol edin.")


def available(ip, skip=None):
    require(ip != multi_settings()["node_ip"], "Node ve giriş IP adresleri farklı olmalı.")
    for key, state in records():
        if key == skip:
            continue
        addresses = {state["ip"]}
        directory = link_folder(key)
        for marker in ("pending-ip.json", "claim.json"):
            try:
                pending = json.loads((directory / marker).read_bytes())
                addresses.add(pending["new"])
            except FileNotFoundError:
                pass
        require(ip not in addresses, f"{ip} zaten {state['domain']} için ayrılmış. Her giriş farklı IP kullanmalı.")


@contextlib.contextmanager
def claim_address(key, ip):
    marker = link_folder(key) / "claim.json"
    with multi_lock("registry"):
        available(ip, skip=key)
        atomic_write(marker, json.dumps({"new": ip}).encode(), 0o600)
    try:
        yield
    finally:
        marker.unlink(missing_ok=True)


@contextlib.contextmanager
def worker_scope(key):
    # One CLI process handles only one worker. Reuse the same authenticated
    # switch and crash recovery code as the original tunnel.
    global ROOT, SERVICE, CRED
    previous = ROOT, SERVICE, CRED
    if key != BASE_LINK:
        ROOT, SERVICE, CRED = link_folder(key), link_service(key), link_credentials(key)
    try:
        yield
    finally:
        ROOT, SERVICE, CRED = previous


def enable_multi(args):
    saved = ROOT / "multi.json"
    if saved.is_file():
        report("Çoklu giriş yönetimi zaten açık. Mevcut tüneller korunuyor.")
        return
    state = node_state()
    check_manager()
    check_target()
    require(state["ip"] != args.node_ip, "Node için giriş VPS adresi girilemez.")
    require(UNIT.read_text() == unit_text("node", state["domain"], VPN_PORT),
            "Mevcut Node servisi standart kurulumla uyuşmuyor.")
    require(not (ROOT / "links").is_symlink(), "Giriş klasörü geçersiz.")
    templates = multi_units()
    for path in templates:
        require(not os.path.lexists(path), f"{path} zaten var. Üzerine yazılmadı.")
    created = []
    try:
        for path, data in templates.items():
            atomic_write(path, data, 0o644)
            created.append(path)
        (ROOT / "links").mkdir(mode=0o700, exist_ok=True)
        settings = enable_follow(args, multiple=True)
        atomic_write(saved, json.dumps(settings).encode(), 0o600)
    except BaseException:
        for path in created:
            path.unlink(missing_ok=True)
        if created:
            subprocess.run(["systemctl", "daemon-reload"], check=False)
        raise
    report(f"ÇOKLU GİRİŞ HAZIR  {state['domain']} korundu. Tek Node hedefi {LOCAL}:{TARGET} TCP/UDP.")
    report("Yönetim  sudo ug-tls443   |   Yeni VPS  sudo ug-tls443 add")


def add_link(domain):
    settings = multi_settings()
    domain = domain_name(domain)
    key, ip = link_id(domain), resolve_entry(domain)
    check_target()
    folder = link_folder(key)
    with multi_lock("registry"):
        require(not any(s["domain"] == domain for _, s in records()),
                "Alan adı zaten kayıtlı. Kurulum satırını tekrar almak için 'command' kullanın.")
        available(ip)
        require(not os.path.lexists(folder), "Kayıt klasörü dolu.")
    for name in (link_service(key), link_timer(key)):
        require(not os.path.lexists(UNIT.parent / name), "Aynı adda özel servis mevcut.")
    state = dict(role="node", domain=domain, ip=ip, port=VPN_PORT)
    cfg = node_config(link_credentials(key), domain, ip, TLS_PORT, LOCAL, BRIDGE, TARGET)
    with tempfile.TemporaryDirectory(prefix=".new-", dir=folder.parent) as tmp:
        staged = Path(tmp)
        client_identity(staged)
        for name, value in (("config.json", cfg), ("state.json", state), ("waiting", {})):
            atomic_write(staged / name, json.dumps(value, indent=2).encode(), 0o600)
        with multi_lock("registry"):
            available(ip)
            require(not os.path.lexists(folder), "Giriş zaten var.")
            staged.rename(folder)
    try:
        cmd("systemctl", "enable", "--now", link_timer(key))
        cmd("systemctl", "is-active", "--quiet", link_timer(key))
    except BaseException:
        subprocess.run(["systemctl", "disable", "--now", link_timer(key)], check=False)
        with multi_lock("registry"):
            shutil.rmtree(folder)
        raise
    report(f"EKLENDİ  {domain}  •  {ip}  →  {LOCAL}:{TARGET} TCP/UDP. Giriş kurulumu bekleniyor.")
    print_setup_command(folder, state, settings)


def activate_waiting(state, ip):
    # Called only for a newly created link. Never reactivate an explicitly stopped link.
    check_target()
    verified_tunnel(state["domain"], ip)
    if ip != state["ip"]:
        journal = ROOT / "pending-ip.json"
        change = {"old": state["ip"], "new": ip, "domain": state["domain"]}
        atomic_write(journal, json.dumps(change).encode(), 0o600)
        atomic_write(ROOT / "config.json", json.dumps(node_settings(state["domain"], ip), indent=2).encode(), 0o600)
        atomic_write(ROOT / "state.json", json.dumps({**state, "ip": ip}, indent=2).encode(), 0o600)
        journal.unlink()
    try:
        cmd("systemctl", "enable", "--now", SERVICE, timeout=50)
        deadline = time.monotonic() + 30
        while not node_ready(ip):
            require(time.monotonic() < deadline, "Yeni giriş bağlantıları doğrulanamadı.")
            time.sleep(0.5)
        time.sleep(0.6)
        require(node_ready(ip), "Yeni bağlantı doğrulanamadı.")
        (ROOT / "waiting").unlink()
    except BaseException:
        cmd("systemctl", "disable", "--now", SERVICE, timeout=50)
        raise
    report(f"BAĞLANDI  {state['domain']} → {LOCAL}:{TARGET} TCP/UDP")


def sync_link(key):
    multi_settings()
    with multi_lock(key):
        state = read_link(key)
        folder = link_folder(key)
        waiting = (folder / "waiting").exists()
        with worker_scope(key):
            if not waiting and not service_active():
                return
            recover_target(state)
            require(json.loads((ROOT / "config.json").read_bytes()) == node_settings(state["domain"], state["ip"]),
                    "Sabit Node yapılandırması değişmiş. Otomatik işlem durdu.")
        with contextlib.redirect_stdout(None):
            ip = resolve_entry(state["domain"])
        if not waiting and ip == state["ip"]:
            (folder / "claim.json").unlink(missing_ok=True)
            return
        with claim_address(key, ip), worker_scope(key):
            if waiting:
                activate_waiting(state, ip)
            else:
                retarget_node(state, ip)


def list_links():
    multi_settings()
    report(f"Tüm girişler  →  {LOCAL}:{TARGET} TCP/UDP")
    with multi_lock("registry"):
        items = list(records())
    if not items:
        report("Kayıtlı giriş yok. Yeni VPS için 'sudo ug-tls443 add' çalıştırın.")
    for key, state in items:
        waiting = (link_folder(key) / "waiting").exists()
        with worker_scope(key):
            status = "KURULUM BEKLİYOR" if waiting else (
                "BAĞLI" if node_ready(state["ip"]) else "BAĞLI DEĞİL")
        report(f"{status:18} {state['domain']}:443   {state['ip']}")


def delete_link(domain):
    domain = domain_name(domain)
    key = lookup(domain)
    state = read_link(key)
    report(f"Seçilen giriş  {domain}   {state['ip']}")
    say_yes("Yalnız bu bağlantı kapatılsın ve ona ait Node eşleştirme anahtarı silinsin mi?")
    with multi_lock(key):
        require(read_link(key) == state, "Giriş değişmiş. Yeniden kontrol edin.")
        folder = link_folder(key)
        if key == BASE_LINK:
            require(UNIT.read_text() == unit_text("node", domain, VPN_PORT), "Özel Node birimi korunuyor.")
            disable_follow()
            cmd("systemctl", "disable", "--now", SERVICE)
            UNIT.unlink()
            cmd("systemctl", "daemon-reload")
        else:
            cmd("systemctl", "disable", "--now", link_timer(key))
            cmd("systemctl", "disable", "--now", link_service(key))
        with multi_lock("registry"):
            for name in ("config.json", "client.pem", "client.key", "ca.pem", "pending-ip.json",
                         "waiting", "claim.json", "state.json"):
                (folder / name).unlink(missing_ok=True)
            if key != BASE_LINK and not any(folder.iterdir()):
                folder.rmdir()
    report(f"SİLİNDİ  {domain}. Diğer bağlantılar ve Marzban korundu.")
    report("Bu VPS'deki servisi de kaldırmak için yalnız ilgili giriş VPS'sinde 'sudo ug-tls443 remove-entry' kullanın.")


def operate_link(action, name):
    key = lookup(name)
    with multi_lock(key):
        state = read_link(key)
        if action == "logs":
            with worker_scope(key):
                cmd("journalctl", "--no-pager", "-u", SERVICE, "-n", "40")
            return
        require(not (link_folder(key) / "waiting").exists(),
                "İlk bağlantı bekleniyor. Kurulum komutunu alın veya 'sync' ile tekrar deneyin.")
        if action == "stop":
            with worker_scope(key):
                cmd("systemctl", "disable", "--now", SERVICE)
            report(f"{name} durduruldu. Diğer girişler korunuyor.")
            return
        ip = resolve_entry(name)
        with claim_address(key, ip), worker_scope(key):
            recover_target(state)
            require(json.loads((ROOT / "config.json").read_bytes()) == node_settings(name, state["ip"]),
                    "Node ayarları değiştirilmiş. Başlatılmadı.")
            if ip != state["ip"]:
                retarget_node(state, ip, allow_start=True)
                cmd("systemctl", "enable", SERVICE)
            else:
                check_target()
                verified_tunnel(name, ip)
                cmd("systemctl", "enable", SERVICE)
                cmd("systemctl", "restart" if action == "restart" else "start", SERVICE)
            require(show_status(node_state(), wait=15), "Bağlantı doğrulanamadı.")


def multi_action(action, target):
    multi_settings()
    if action == "list":
        list_links()
    elif action == "worker":
        require(target and re.fullmatch("[0-9a-f]{20}", target), "Giriş kimliği eksik.")
        sync_link(target)
    elif action == "sync":
        sync_link(lookup(target) if target else BASE_LINK)
    else:
        if not target and action != "add":
            list_links()
        name = domain_name(target or input("Giriş VPS alan adı: "))
        if action == "add":
            add_link(name)
        elif action == "delete":
            delete_link(name)
        elif action == "command":
            key = lookup(name)
            print_setup_command(link_folder(key), read_link(key), multi_settings())
        elif action in ("start", "stop", "restart", "logs", "connect"):
            operate_link(action, name)
        else:
            raise ValueError("Çoklu giriş menüsünü kullanın. Tüm Node'u silmek yerine 'delete' ile bir alan adı seçin.")


def confirm_address(ip):
    # Avoid an ACME request against a stale address. Allow genuine 1:1 NAT.
    local = set()
    if shutil.which("ip"):
        links = json.loads(output("ip", "-j", "-4", "address", "show"))
        local = {item["local"] for link in links for item in link.get("addr_info", [])}
    if ip not in local:
        say_yes(f"{ip} yerel arayüzlerde görünmüyor. Sağlayıcıda bu VPS'nin NAT adresi olduğunu doğruladınız mı?")


def wait_for_entry(state):
    report("Giriş 443 TCP/UDP ve 8443/mTLS hazır. Node bağlantısı bekleniyor…")
    if show_status(state, wait=65):
        report(f"BAĞLANDI  {state['domain']}:443  •  Standart Shadowsocks TCP/UDP")
        return True
    report("Giriş kurulu. Node bağlantısı henüz doğrulanmadı. DNS önbelleği ve 8443/TCP iznini kontrol edin.")
    report(f"Node kontrolü  sudo ug-tls443 sync {state['domain']}   |   Giriş kontrolü  sudo ug-tls443 status")
    return False


def refresh_entry(args, domain, ip):
    """Refresh a matching native installation without touching its private keys."""
    statefile = ROOT / "state.json"
    state = json.loads(statefile.read_bytes())
    require(state.get("role") == "entry" and state.get("native") is True and state["port"] == VPN_PORT,
            "Yalnız standart 443 girişini güncelleyebilirsiniz. Node dosyaları değiştirilmedi.")
    require(state["domain"] == domain, "Bu makinede başka bir alan adı kurulu. Dosyalar korundu.")
    old = check_manager()
    if args.pair:
        require(args.pair == pairing_code(ROOT, domain, VPN_PORT), "Giriş farklı bir Node ile eşleşmiş.")
    cfg = json.loads((ROOT / "config.json").read_bytes())
    allowed = str(ipaddress.IPv4Interface(cfg["admissions"][0]["matchers"][0]).ip)
    require(not args.node_ip or public_ip(args.node_ip) == allowed, "Kayıtlı Node IP farklı.")
    require(cfg == native_config(entry_config(CRED, allowed, ANY, TLS_PORT, VPN_PORT, BRIDGE))
            and UNIT.read_text() == unit_text("entry", domain, VPN_PORT, native=True)
            and HOOK.read_text() == hook_text(domain), "Özel giriş ayarları korunuyor. Güncelleme durdu.")
    confirm_address(ip)
    prerequisites("entry")
    changed = automatic_certificate(domain, args.email, args.agree_tos)
    manager = Path(__file__).read_bytes()
    if old != manager:
        atomic_write(MANAGER, manager, 0o755)
    if ip != state["ip"]:
        state = {**state, "ip": ip}
        atomic_write(statefile, json.dumps(state).encode(), 0o600)
    if not service_active():
        cmd("systemctl", "enable", "--now", SERVICE)
    else:
        # Also repair a previous renewal whose deploy hook failed to reload GOST.
        served = CRED / "server.pem"
        current = LE / ("ug-tls443-" + domain) / "fullchain.pem"
        if (served.is_file() and served.read_bytes() != current.read_bytes()) or (changed and not served.is_file()):
            cmd("systemctl", "restart", SERVICE, timeout=50)
    return wait_for_entry(state)


def setup_entry(args):
    # Ask for the domain first, before package installation or any service changes.
    domain = domain_name(input("Giriş VPS alan adı: "))
    if args.pair:
        require(args.pair.startswith(f"UG443:{domain}:443:"), "Bu alan adı Node eşleştirmesiyle uyuşmuyor.")
    ip = resolve_entry(domain)
    if (ROOT / "state.json").exists():
        return refresh_entry(args, domain, ip)
    if args.node_ip:
        require(public_ip(args.node_ip) != ip, "Node ile giriş VPS farklı olmalı.")
    install("entry", VPN_PORT, native=True, setup=(args, domain, ip))
    return wait_for_entry(json.loads((ROOT / "state.json").read_bytes()))


def manage(action):
    require((ROOT / "state.json").is_file(), "Önce 'node' veya 'entry' kurulumu yapın.")
    state = json.loads((ROOT / "state.json").read_text())
    if action == "remove-entry":
        require(state.get("role") == "entry", "Bu işlem yalnız giriş VPS içindir. Node korunuyor.")
        remove(state)
    elif action == "code":
        print_code(state)
    elif action == "status":
        if state["role"] == "node" and (ROOT / "follow.json").is_file():
            report(f"Node hedefi  {state['ip']}  |  DNS takibi  " +
                   output("systemctl", "show", "-p", "ActiveState", "--value", DNS_TIMER))
        return show_status(state)
    elif action == "logs":
        cmd("journalctl", "--no-pager", "-u", SERVICE, "-n", "40")
    elif action == "remove":
        remove(state)
    elif action == "stop":
        cmd("systemctl", "disable", "--now", SERVICE)
        print("Tünel durduruldu, otomatik başlangıç kapatıldı.")
    elif action in ("connect", "start", "restart"):
        if state["role"] == "node":
            recover_target(state)
            check_target()
            target = resolve_entry(state["domain"])
            if target != state["ip"]:
                require((ROOT / "follow.json").is_file(), "DNS değişmiş. Node üzerinde 'follow' ile takibi açın.")
                retarget_node(state, target, allow_start=True)
                cmd("systemctl", "enable", SERVICE)
                return show_status(node_state(), wait=12)
            verified_tunnel(state["domain"], state["ip"])
        cmd("systemctl", "enable", SERVICE)
        cmd("systemctl", "restart" if action == "restart" else "start", SERVICE)
        return show_status(state, wait=12)
    return True


def client_file():
    """Create just the customer-side config. Never copy a server or Node key."""
    statefile = ROOT / "state.json"
    if os.geteuid() == 0 and statefile.is_file():
        state = json.loads(statefile.read_text())
        require(not state.get("native"), "Bu girişte doğrudan Marzban ss:// profilini kullanın. GOST istemcisi gerekmez.")
        domain = domain_name(state["domain"])
    else:
        domain = domain_name(input("Giriş VPS alan adı: "))
    host = resolve_entry(domain)
    say_yes(f"GOST istemcisi {domain}:443 için bu IP'yi kullansın mı?")
    config = gateway_config(domain, host, VPN_PORT, LOCAL, 10443, LOCAL)
    target = Path("ug-client.json")
    require(not os.path.lexists(target), "ug-client.json zaten var. Başka boş dizinde çalıştırın.")
    with target.open("x") as f:
        json.dump(config, f, indent=2)
        f.write("\n")
    print(f"Yalnız istemci ayarları yazıldı  {target.absolute()}")
    print("Bu dosyayı müşteri cihazına aktarın. Orada GOST v3 ile 'gost -C ug-client.json' çalıştırın.")
    print("Aynı cihazdaki Shadowsocks sunucusu 127.0.0.1, port 10443. Dış bağlantı 443/TCP TLS 1.3.")
    print("Giriş IP'sini VPN yönlendirmesinden hariç tutun. Yöntem ve şifre Marzban ile aynı kalır.")


def remove_manager():
    require(not list(records()), "Önce 'delete' ile her girişi ayrı ayrı kaldırın.")
    units = multi_units()
    require(all(p.is_file() and p.read_bytes() == data for p, data in units.items()),
            "Özel birim dosyaları bulundu. Kaldırma durduruldu.")
    say_yes("Kayıtlı giriş kalmadı. Node tünel yöneticisi ve ona ait GOST kaldırılsın mı?")
    for path in units:
        path.unlink()
    cmd("systemctl", "daemon-reload")
    (ROOT / "multi.json").unlink()
    (BIN / "gost").unlink(missing_ok=True)
    MANAGER.unlink()
    for folder in (ROOT / "links", ROOT, BIN):
        if folder.is_dir() and not any(folder.iterdir()):
            folder.rmdir()
    report("Çoklu giriş yöneticisi kaldırıldı. Marzban korundu.")


def main():
    os.umask(0o077)
    os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    options = ["node", "entry-native", "connect", "code", "status", "logs", "start", "restart",
               "stop", "test", "remove", "client", "native", "rollback", "entry",
               "follow", "command", "sync", "unfollow", "remove-entry", "setup",
               "multi", "list", "add", "delete", "worker", "remove-manager"]
    parser = argparse.ArgumentParser(description="UserrTM Router • GOST mTLS • TCP/UDP")
    parser.add_argument("action", choices=options, nargs="?")
    parser.add_argument("target", nargs="?", help="İlgili giriş alan adı")
    parser.add_argument("--email", help="Let's Encrypt iletişim adresi")
    parser.add_argument("--node-ip", help="Node genel çıkış IPv4 adresi")
    parser.add_argument("--pair", help="Sadece Node tarafından oluşturulan UG443 satırı")
    parser.add_argument("--ref", help="Kurulum komutunda kullanılacak GitHub commit kimliği")
    parser.add_argument("--agree-tos", action="store_true", help="Let's Encrypt koşullarını kabul et")
    args = parser.parse_args()
    action = args.action
    multiple = os.geteuid() == 0 and (ROOT / "multi.json").is_file()
    if multiple and action is None:
        print("Node • Tüm girişlerin tek hedefi 127.0.0.1:1194 TCP/UDP\n"
              "1  VPS ekle       2  Girişleri listele    3  Kurulum komutu\n"
              "4  DNS kontrolü   5  Tek girişi sil       6  Son kayıtlar\n"
              "7  Başlat         8  Yeniden başlat       9  Durdur    0  Çıkış")
        choice = input("Seçim: ").strip()
        if choice == "0":
            return 0
        require(choice in tuple("123456789"), "Geçersiz seçim.")
        action = ("add", "list", "command", "sync", "delete", "logs", "start", "restart", "stop")[int(choice)-1]
        if action == "sync":
            args.target = domain_name(input("Kontrol edilecek alan adı: "))
    if action is None:
        print("Müşteri 443 • Node 8443/mTLS • Güncelleme için 13, yeni standart giriş için 2\n"
              "1  Node hazırla      2  SS giriş kur    3  Node bağla\n"
              "4  Eşleştirme kodu   5  Durum           6  Son kayıtlar\n"
              "7  Başlat            8  Yeniden başlat  9  Durdur\n"
              "10 Yerel test        11 Kaldır          12 Eski GOST istemci JSON\n"
              "13 SS 443'e geçir    14 Geri dön        15 Eski GOST TLS giriş kur\n"
              "16 DNS takip et      17 Giriş komutu    18 IP kontrolü\n"
              "19 Takibi kaldır     20 Girişi kaldır   21 Girişi kur/güncelle\n0  Çıkış")
        choice = input("Seçim: ").strip()
        if choice == "0":
            return 0
        require(choice in {str(n+1) for n in range(len(options))}, "Geçersiz seçim.")
        action = options[int(choice)-1]
    if action == "client":
        client_file()
        return 0
    require(platform.machine() in DIGESTS and sys.platform == "linux", "Linux amd64 veya arm64 gerekli.")
    if action == "test":
        with tempfile.TemporaryDirectory(dir="/var/tmp") as tmp:
            binary = Path(tmp) / "gost"
            if os.geteuid() == 0 and (BIN / "gost").is_file():
                binary = BIN / "gost"
            else:
                download_gost(binary)
            test = Path(tmp) / "test"
            test.mkdir()
            statefile = ROOT / "state.json"
            native = os.geteuid() == 0 and statefile.is_file() and json.loads(statefile.read_bytes()).get("native")
            loopback(binary, test, bool(native))
        return 0
    require(os.geteuid() == 0, "sudo ile çalıştırın.")
    require(Path("/run/systemd/system").is_dir() and Path("/etc/debian_version").exists(),
            "systemd çalışan Ubuntu 22.04/24.04 veya Debian 12+ VPS kullanın.")
    if action in ("worker", "sync") and multiple:
        for sig in (signal.SIGHUP, signal.SIGTERM):
            signal.signal(sig, interrupted)
        multi_action(action, args.target)
        return 0
    with open("/run/ug-tls443-install.lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if action == "sync":
                return 0
            raise RuntimeError("Başka bir ug-tls443 işlemi sürüyor. Bitince tekrar deneyin.")
        if action in ("native", "rollback", "follow", "sync", "connect", "start", "restart", "multi", "add"):
            for sig in (signal.SIGHUP, signal.SIGTERM):
                signal.signal(sig, interrupted)
        if action == "multi":
            enable_multi(args)
            list_links()
            return 0
        if multiple:
            if action == "remove-manager":
                remove_manager()
            elif action in ("list", "status", "command", "add", "delete", "start", "connect", "stop", "restart", "logs"):
                multi_action("list" if action == "status" else action, args.target)
            else:
                raise ValueError("Çoklu Node'da bu işlem kapalı. 'sudo ug-tls443' menüsünü kullanın.")
            return 0
        require(action not in ("list", "add", "delete", "worker", "remove-manager"),
                "Önce Node'da 'multi' ile çoklu girişi etkinleştirin.")
        if action in ("native", "rollback"):
            return 0 if switch_entry(rollback=(action == "rollback")) else 1
        if action in ("entry-native", "setup"):
            return 0 if setup_entry(args) else 1
        elif action == "follow":
            enable_follow(args)
        elif action == "command":
            show_install_command()
        elif action == "sync":
            require((ROOT / "follow.json").is_file(), "DNS takibi etkin değil.")
            sync_node()
        elif action == "unfollow":
            node_state()
            disable_follow()
        elif action in ("node", "entry"):
            install(action, VPN_PORT)
        elif not manage(action):
            return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit("İptal edildi.")
    except subprocess.CalledProcessError as e:
        sys.exit(f"HATA  {e.cmd[0]} başarısız (kod {e.returncode}). Yukarıdaki açıklamayı kontrol edin.")
    except (ValueError, RuntimeError, OSError, EOFError, tarfile.TarError, KeyError, IndexError, subprocess.TimeoutExpired) as e:
        sys.exit(f"HATA  {e}")
