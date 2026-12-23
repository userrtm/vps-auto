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


def unit_text(role, domain, port, native=False):
    files = {"config.json": ROOT / "config.json"}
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
        files.update({"client.pem": ROOT / "client.pem", "client.key": ROOT / "client.key"})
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
ExecStart={BIN}/gost -C {CRED}/config.json
Restart=always
RestartSec=5
TimeoutStopSec=15
UMask=0077
{limits}
Environment=HOME=/run/ug-tls443
RuntimeDirectory=ug-tls443
RuntimeDirectoryMode=0700
WorkingDirectory=/run/ug-tls443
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
    print(f"DNS  {domain} → {ip}  (yeni giriş VPS)")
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


def ensure_certificate(domain):
    name = "ug-tls443-" + domain
    path = LE / name
    if not path.exists():
        check_free(80)
        email = input("Let's Encrypt için e-posta adresiniz: ").strip()
        require(re.fullmatch(r"[^\s@-][^\s@]*@[^\s@]+\.[^\s@]+", email), "E-posta geçersiz.")
        print("Alan adı sertifika şeffaflık kayıtlarına girer. Koşullar https://letsencrypt.org/repository/")
        say_yes("Let's Encrypt koşullarını kabul edip sertifika almak istiyor musunuz?")
        cmd("/usr/bin/certbot", "certonly", "--standalone", "--preferred-challenges", "http",
            "--non-interactive", "--agree-tos", "--email", email, "--cert-name", name, "-d", domain)
    cmd("openssl", "verify", "-purpose", "sslserver", "-verify_hostname", domain,
        "-untrusted", path / "chain.pem", path / "cert.pem")
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(path / "fullchain.pem", path / "privkey.pem")
    cmd("systemctl", "enable", "--now", "certbot.timer")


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


def install(role, port, native=False):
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
            prerequisites(role)
            domain, port = unpack_code(input("Node'dan aldığınız UG443 satırı: "), work)
            entry_ip = resolve_entry(domain)
            allowed = ipaddress.IPv4Address(input("Node VPS'nin genel çıkış IPv4 adresi: ").strip())
            require(allowed.is_global and not allowed.is_multicast and str(allowed) != entry_ip,
                    "Node ve giriş farklı genel IPv4 adresleri kullanmalı.")
            print(output("openssl", "x509", "-in", work / "ca.pem", "-noout", "-fingerprint", "-sha256"))
            front = "standart Shadowsocks TCP/UDP" if native else "GOST Relay + TLS"
            print(f"Node {allowed} → {domain}:{TLS_PORT}/TCP (mTLS). Müşteri {front} → {domain}:{port}.")
            say_yes("DNS bu VPS'ye mi ait ve SHA-256 parmak izi Node ile aynı mı?")
            config = entry_config(CRED, str(allowed), ANY, TLS_PORT, VPN_PORT, BRIDGE)
            if native:
                config = native_config(config)
        binary = work / "gost"
        download_gost(binary)
        with tempfile.TemporaryDirectory(dir=tmp) as test:
            loopback(binary, Path(test), native)
        if role == "entry":
            ensure_certificate(domain)
        state = dict(role=role, domain=domain, port=port, ip=entry_ip)
        if native:
            state["native"] = True
        publish_files(work, state, config)
        print("Yönetim komutu  sudo ug-tls443")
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
    say_yes("Bu tünel duracak ve yerel tünel anahtarları silinecek. Kaldırılsın mı?")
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
    require(hashlib.sha256(old["manager"]).hexdigest() == LEGACY_SHA256 or old["manager"] == manager,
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


def manage(action):
    require((ROOT / "state.json").is_file(), "Önce 'node' veya 'entry' kurulumu yapın.")
    state = json.loads((ROOT / "state.json").read_text())
    if action == "code":
        print_code(state)
    elif action == "status":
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
            check_target()
            require(resolve_entry(state["domain"]) == state["ip"], "DNS değişmiş. Eşleştirmeyi kontrol edin.")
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


def main():
    os.umask(0o077)
    os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    options = ["node", "entry-native", "connect", "code", "status", "logs", "start", "restart",
               "stop", "test", "remove", "client", "native", "rollback", "entry"]
    parser = argparse.ArgumentParser(description="UserrTM Router • GOST mTLS • TCP/UDP")
    parser.add_argument("action", choices=options, nargs="?")
    args = parser.parse_args()
    action = args.action
    if action is None:
        print("Müşteri 443 • Node 8443/mTLS • Güncelleme için 13, yeni standart giriş için 2\n"
              "1  Node hazırla      2  SS giriş kur    3  Node bağla\n"
              "4  Eşleştirme kodu   5  Durum           6  Son kayıtlar\n"
              "7  Başlat            8  Yeniden başlat  9  Durdur\n"
              "10 Yerel test        11 Kaldır          12 Eski GOST istemci JSON\n"
              "13 SS 443'e geçir    14 Geri dön        15 Eski GOST TLS giriş kur\n0  Çıkış")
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
    with open("/run/ug-tls443-install.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if action in ("native", "rollback"):
            for sig in (signal.SIGHUP, signal.SIGTERM):
                signal.signal(sig, interrupted)
            return 0 if switch_entry(rollback=(action == "rollback")) else 1
        if action == "entry-native":
            install("entry", VPN_PORT, native=True)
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
