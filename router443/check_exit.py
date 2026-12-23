#!/usr/bin/python3 -I
"""One-shot check for the TLS443 installation. Run on the entry VPS only."""
import base64
import contextlib
import getpass
import http.client
import ipaddress
import json
import os
from pathlib import Path
import resource
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit, unquote

LO = '127.0.0.1'
API = 'https://api.ipify.org/'
CIPHERS = ('aes-128-gcm', 'aes-256-gcm', 'chacha20-ietf-poly1305', 'chacha20-poly1305')


def tls_connection(host, port, name, strict=True):
    context = ssl.create_default_context()
    if strict:
        context.minimum_version = ssl.TLSVersion.TLSv1_3
    with socket.create_connection((host, port), timeout=12) as raw:
        return context.wrap_socket(raw, server_hostname=name)


def read_ip(host, port, url):
    dest = urlsplit(url)
    if dest.scheme != 'https' or not dest.hostname:
        raise ValueError('HTTPS gerekli.')
    with tls_connection(host, port, dest.hostname, False) as stream:
        request = (f'GET {dest.path or "/"} HTTP/1.1\r\nHost: {dest.netloc}\r\n'
                   'User-Agent: UG-Exit-Check/1\r\nConnection: close\r\n\r\n')
        stream.sendall(request.encode('ascii'))
        with http.client.HTTPResponse(stream) as result:
            result.begin()
            if result.status != 200:
                raise RuntimeError(f'IP servisi HTTP {result.status} döndürdü.')
            return str(ipaddress.IPv4Address(result.read(65).strip().decode('ascii')))


def chain(name, address, connector, dialer):
    node = dict(name='peer', addr=address, connector=connector, dialer=dialer)
    return dict(name=name, hops=[dict(name='hop', nodes=[node])])


def forward(name, port, destination):
    return dict(name=name, addr=f'{LO}:{port}', listener={'type': 'tcp'},
                handler={'type': 'tcp', 'chain': name},
                forwarder={'nodes': [dict(name='only', addr=destination)]})


def probe(binary, domain, host, port, cipher, password, url, expected_ip, native=False):
    """Fixed HTTPS destination through SS, optional client TLS and the reverse tunnel."""
    binary = Path(binary).resolve(strict=True)
    target = urlsplit(url)
    with socket.socket() as a, socket.socket() as b:
        a.bind((LO, 0))
        b.bind((LO, 0))
        gateway, check = a.getsockname()[1], b.getsockname()[1]
    address = f'{host}:{port}'
    config = dict(log={'level': 'error', 'output': 'stderr'}, chains=[], services=[])
    if not native:
        tls = dict(secure=True, serverName=domain, options={'minVersion': 'VersionTLS13'})
        config['chains'].append(chain('gateway', address, {'type': 'relay'}, {'type': 'tls', 'tls': tls}))
        config['services'].append(forward('gateway', gateway, '127.0.0.1:12910'))
        address = f'{LO}:{gateway}'
    connector = {'type': 'ss', 'auth': {'username': cipher, 'password': password}}
    config['chains'].append(chain('check', address, connector, {'type': 'tcp'}))
    config['services'].append(forward('check', check, f'{target.hostname}:{target.port or 443}'))
    with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
        # Keep the SS key out of files on disk, command arguments, output and the environment.
        fd = os.memfd_create('ug-probe')
        stack.callback(os.close, fd)
        os.write(fd, json.dumps(config).encode('utf-8'))
        os.lseek(fd, 0, os.SEEK_SET)
        (Path(work) / 'probe.json').symlink_to(f'/proc/self/fd/{fd}')
        with subprocess.Popen([binary, '-C', 'probe.json'], cwd=work, pass_fds=(fd,),
                              env=dict(os.environ, HOME=work), stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
            try:
                until = time.monotonic() + 6
                while proc.poll() is None:
                    try:
                        result = read_ip(LO, check, url)
                        if expected_ip and result != expected_ip:
                            raise RuntimeError(f'VPN çıkışı {result}, beklenen {expected_ip}.')
                        return result
                    except ConnectionRefusedError:
                        if time.monotonic() > until:
                            break
                        time.sleep(.1)
                raise RuntimeError('Geçici GOST istemcisi açılamadı.')
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=3)


def decode64(value):
    return base64.b64decode(value + '=' * (-len(value) % 4), altchars=b'-_', validate=True).decode('utf-8')


def credential(value):
    # Only use the method and password. Never use a share link's host as a destination.
    if value.startswith('ss://'):
        body = value[5:].split('#', 1)[0].split('?', 1)[0]
        if '@' in body:
            user = unquote(body.rsplit('@', 1)[0])
            value = user if ':' in user else decode64(user)
        else:
            value = decode64(unquote(body)).rsplit('@', 1)[0]
    method, password = value.split(':', 1)
    if method == 'chacha20-poly1305':
        method = 'chacha20-ietf-poly1305'
    if method not in CIPHERS or not password or any(c in password for c in '\r\n\x00'):
        raise ValueError()
    return method, password


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if len(sys.argv) != 2:
        sys.exit('Kullanım: sudo /usr/bin/python3 -I check_exit.py BEKLENEN_NODE_IPV4')
    expected = str(ipaddress.IPv4Address(sys.argv[1]))
    state = json.loads(Path('/etc/ug-tls443/state.json').read_text())
    if state['role'] != 'entry' or state['port'] != 443:
        sys.exit('Bu kontrolü giriş VPS üzerinde çalıştırın.')
    domain = state['domain']
    native = state.get('native') is True
    if native:
        print('Standart Shadowsocks 443/TCP |', domain, '| Node tüneli 8443/mTLS')
    else:
        print('Giriş sertifikası doğrulanıyor:', domain, flush=True)
        with tls_connection(LO, 443, domain) as s:
            print('443/TCP OK |', s.version(), '| Sertifika bitişi', s.getpeercert().get('notAfter'))
    if not sys.stdin.isatty():
        sys.exit('Parola için doğrudan bir SSH terminali kullanın.')
    print('Test, IP karşılaştırması için api.ipify.org adresine iki HTTPS isteği yapar.')
    direct = read_ip('api.ipify.org', 443, API)
    print('Giriş VPS doğrudan çıkış IP:', direct)
    print('1194 için aktif bir test hesabı kullanın. Panel parolası girmeyin.')
    try:
        method, key = credential(getpass.getpass('ss:// linki veya yöntem:şifre (gizli): '))
    except (ValueError, UnicodeError):
        sys.exit('Geçerli bir standart SS anahtarı gerekli. Desteklenen yöntemler: ' + ', '.join(CIPHERS))
    print(('Standart SS' if native else 'GOST TLS') + ' → mTLS → Node Shadowsocks → HTTPS deneniyor…', flush=True)
    try:
        actual = probe('/usr/local/lib/ug-tls443/gost', domain, LO, 443, method, key, API, None, native=native)
    except (OSError, http.client.HTTPException, ValueError):
        sys.exit('Tünelden geçerli HTTPS yanıtı alınamadı. Hesabı, yöntemi, Node çıkışını ve ug-tls443 status çıktısını kontrol edin.')
    print('VPN üzerinden çıkış IP:', actual)
    if actual != expected:
        sys.exit('Beklenen Node IP ile eşleşmedi. Node NAT veya çıkış yönlendirmesini kontrol edin.')
    if actual == direct:
        sys.exit('İki çıkış IP aynı. IP karşılaştırmasıyla Node üzerinden çıkış kanıtlanamadı.')
    print('BAŞARILI: HTTPS yanıtı beklenen Node çıkış IP’siyle geldi.')
    print('Bu kontrol, giriş VPS içinden yapılır. Dış ağ erişimi, UDP ve hız ayrıca sınanmalıdır.')


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        sys.exit('Durduruldu.')
    except ssl.SSLCertVerificationError:
        sys.exit('TLS sertifikası doğrulanamadı. Alan adını, sertifika zincirini ve sistem saatini kontrol edin.')
    except (OSError, http.client.HTTPException, ValueError, RuntimeError, KeyError, EOFError) as err:
        sys.exit('Test tamamlanamadı (' + type(err).__name__ + '). Servis, DNS ve HTTPS erişimini kontrol edin.')
