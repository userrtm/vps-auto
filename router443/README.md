# Router 443 · Sertifikalı müşteri bağlantısı

**Uyumluluk kontrolü** — Bu sürüm müşterinin cihazında GOST v3 gerektirir. Router üzerinde yalnızca sunucu, port, şifre ve yöntem girilebiliyorsa ve ek yazılım çalıştırılamıyorsa kuruluma başlamayın. Standart Shadowsocks tek başına TLS sertifikası doğrulamaz. Router'ın tam tünel yönlendirmesi varsa giriş VPS IP'si doğrudan WAN üzerinden erişilebilir kalmalıdır.

```text
Müşteri cihazında Shadowsocks → aynı cihazda 127.0.0.1:10443 GOST
       ↓  GOST Relay, TLS 1.3, domain sertifikası kontrolü
Giriş VPS, domain:443/TCP → sabit hedef 127.0.0.1:12910 TCP+UDP
       ↕  Node'un başlattığı ters mTLS tüneli, giriş:8443/TCP
Marzban Node, 127.0.0.1:1194 TCP+UDP → internet
```

Dış VPN portu 443'tür. UDP yükü de TLS/TCP içinde taşınır. İnternet çıkışını Node belirler. Bu çözüm hız veya paket kaybı garantisi vermez. Girişteki sertifika, Node ve müşteri tarafından ayrı ayrı doğrulanır. Müşteri hesabını Marzban doğrular. Sunuculardaki anahtarları müşterilere vermeyin.

## Kontrol listesi

- Node ve giriş için systemd 249+, Python 3.10+, Debian 12+ veya Ubuntu 22.04+ (amd64/arm64). Canlı VPS kurulumu ve router uyumluluğu yerel testlerin kapsamı dışındadır.
- Domain için yalnız bir A kaydı kullanın. Kayıt yeni giriş VPS'sinin IPv4 adresine gitmeli. DNS proxy ve AAAA kapalı olmalı.
- Giriş güvenlik duvarı izinleri: 80/TCP internetten Let's Encrypt HTTP-01 ve yenileme, 443/TCP önce test müşterisinin IP'sinden, 8443/TCP yalnız Node'un çıkış IP'sinden. **12910'u dışarı açmayın.** SSH erişimini koruyun. Script firewall'a dokunmaz.
- Node'da Shadowsocks yerel 1194 TCP ve UDP üzerinde dinlemeli. Node'a yeni bir dış port açılmaz. Node'un giriş VPS'sine 8443/TCP erişimi gerekir.
- Bu sürüm önceki 291 testinden ayrı kurulur. İkisi aynı giriş IP'sinin 443 portunu aynı anda kullanamaz. Başka servis varsa kurulum durur. Eski scriptin sadece menüsünü açtıysanız 0 ile çıkın. Eski kurulumu kaldırmak gerekmez.

## İki VPS'ye indirme

İki VPS'de de kendi ev dizininizde çalıştırın. Dosya doğrulaması başarısız olursa devam etmeyin.

```bash
curl -fsSL https://raw.githubusercontent.com/userrtm/vps-auto/router-mtls/router443/ug_tls443.py -o ug_tls443.py &&
echo '04397ce3b053204424329c68ecf8171a952a2f51e3d64c03d105add6fa8808d8  ug_tls443.py' | sha256sum -c - &&
sudo /usr/bin/python3 -I ug_tls443.py
```

1. **Marzban Node** üzerinde 1 seçin. Girişin domainini girin, DNS hedefini doğrulayın, UG443 satırının tamamını kopyalayın.
2. **Yeni giriş VPS'sinde** 2 seçin. UG443 kodunu ve Node'un gerçek çıkış IPv4 adresini girin. İki makinedeki CA parmak izlerini karşılaştırın. Let's Encrypt koşullarını kabul ederseniz sertifika alınır. Alan adı sertifika şeffaflık kayıtlarına girer.
3. **Node'da** `sudo ug-tls443 connect` çalıştırın. **Girişte** `sudo ug-tls443 status` ile bağlantıları kontrol edin.
4. **Girişte** boş bir dizinde `sudo ug-tls443 client` çalıştırın. Üretilen `ug-client.json` dosyasını müşterinin GOST çalıştırabilen cihazına aktarın. Dosya özel anahtar veya Marzban parolası içermez.
5. **Müşteri cihazında** işlemci mimarisine uygun [GOST v3.3.3](https://github.com/go-gost/gost/releases/tag/v3.3.3) ile `gost -C ug-client.json` çalıştırın. Bu işlem açık kalmalıdır. Cihazın güncel güvenilir kök sertifikaları ve doğru sistem saati olmalıdır. Giriş VPS'sine giden bağlantıyı VPN yönlendirmesinin dışında tutun.
6. **Aynı cihazdaki Shadowsocks** ayarına sunucu olarak `127.0.0.1`, port olarak `10443` girin. Mevcut yöntem ve parola korunur. Bu port yalnız cihazın içinde kullanılır. GOST internete `443/TCP` üzerinden bağlanır. Router yerel adresi reddediyorsa veya GOST çalıştıramıyorsa bu yapılandırma desteklenmez.

## İşletim

`sudo ug-tls443` menüsünde durum, son kayıtlar, yerel test, yeniden başlatma ve durdurma bulunur. Durum kontrolü portları denetler. Önce tek test müşterisiyle gerçek bağlantıyı kontrol edin. Node üzerinde gelen oturumlar yerel adresten görünebilir. IP sınırlarını ve müşteri sayacını kontrol edin.

GOST her iki VPS'de SHA-256 doğrulamasıyla indirilir. Script eksik APT bağımlılıklarını ve girişte Certbot'u kurar. Certbot yenileme işlemi giriş servisini yeniden başlatabilir. Node sertifikası 730 gün geçerlidir. Bitişten önce yeniden eşleştirin. IP veya domain değişirse sunucuları tekrar eşleştirip istemci dosyasını yenileyin.

Geri dönüş için önce müşterinin eski profilini seçin. İki VPS'de de `sudo ug-tls443 stop` ile servisi ve otomatik başlangıcı kapatın. `sudo ug-tls443 remove` bu kuruluma ait yerel dosyaları ve Node anahtarını kaldırır. APT paketleri ve Let's Encrypt kaydı korunur.

## Testler

```bash
python3 test_install443.py
python3 test_tls443.py /path/to/verified/gost
python3 test_shadowsocks.py /path/to/verified/gost
```

Veri testleri yalnız loopback ve geçici portlar kullanır. Sertifika zinciri, yanlış alan adı, anonim mTLS denemesi, düz bağlantı reddi, sabit hedef, UDP istemci ayrımı, yeniden bağlantı ve AES-256-GCM Shadowsocks uygulama trafiği sınanır.

[GOST Relay](https://gost.run/en/tutorials/protocols/relay/) · [TLS ayarları](https://gost.run/en/tutorials/tls/) · [Let's Encrypt](https://letsencrypt.org/docs/challenge-types/)
