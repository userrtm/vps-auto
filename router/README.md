# UserrTM Router • GOST mTLS test kurulumu

Mevcut Marzban Node üzerindeki Shadowsocks servisini ayrı bir giriş VPS'sinden kullanın. Node, yeni VPS'ye doğru iki TLS bağlantısı kurar. Yeni VPS'de router portu ancak Node bağlanınca açılır. X-UI, Marzban, müşteri profilleri ve güvenlik duvarı kuralları otomatik değiştirilmez.

```text
Router ── Shadowsocks TCP + UDP ──► giriş.example.com:291
                                      ▲
                            TLS 1.3 + karşılıklı sertifika
                                giriş.example.com:443/TCP
                                      │
                  Node'daki GOST ─────┘
                        └──► 127.0.0.1:1194 TCP + UDP (Shadowsocks)
```

Router'ın Shadowsocks şifreleme yöntemi ve parolası aynı kalır. Yeni domain için verilen Let's Encrypt sertifikasını Node doğrular. Router 291'de klasik Shadowsocks konuşur. Router ile giriş arasına TLS eklenmez. UDP paketleri iki VPS arasında TCP üzerinde taşınır. Paket kayıplı hatlarda gecikme artabilir. IP tabanlı hız sınırının kalkması beklenmemelidir.

## Hazırlık

- Her iki VPS için systemd 249+ ve Python 3.10+ olan Ubuntu 22.04/24.04 veya Debian 12+ hedeflenir. Linux amd64 ve arm64 paketleri tanımlıdır. Yerel test mimarisi amd64'tür.
- Yalnız bu test için bir alt alan adı seçin. Tek bir A kaydıyla yeni giriş VPS'sinin genel IPv4 adresine yönlendirin. DNS proxy kapalı, AAAA kaydı boş olmalı. Yeni VPS'de 80/TCP ve 443/TCP boş olmalı.
- Yeni VPS'nin sağlayıcı güvenlik duvarı ve varsa UFW üzerinde aşağıdaki izinleri kontrol edin. SSH erişiminizi koruyun. Script firewall kuralı eklemez.
- Node üzerinde 1194 TCP ve UDP yerelden erişilebilir olmalı. Bu kurulum için Node'da ek bir giriş portu gerekmez. Eski X-UI tünelinin ihtiyaç duyduğu erişimi koruyun.
- Kurulum için HTTPS ile GitHub Releases ve APT erişimi gerekir. Gerekli APT paketleri eksikse kurulur. GOST 3.3.3 arşivinin SHA-256 değeri doğrulanır. Geçici test sırasında /var/tmp altında dosya çalıştırma izni gereklidir.

| Yeni VPS portu | İzin verilecek kaynak | İşlev |
|---|---|---|
| 80/TCP | İnternet | Let's Encrypt HTTP-01 ve yenileme, boş tutun |
| 443/TCP | Yalnız Node'un genel çıkış IPv4 adresi | mTLS tüneli |
| 291/TCP ve 291/UDP | İlk denemede yalnız router'ın genel IP'si | Shadowsocks |

## Kurulum

Önce iki makinede de aşağıdaki komutlarla aynı dosyayı güvenilir bir dizine indirin. Root oturumunda sudo sözcüğünü atlayabilirsiniz. Dosya doğrulaması başarısız olursa çalıştırmayın.

```bash
curl -fsSL https://raw.githubusercontent.com/userrtm/vps-auto/router-mtls/router/ug_router.py -o ug_router.py &&
echo '099e5b317da10ec2caf46e6afc0eaaa722ab6b08982f20951ed87ef106b2fa8b  ug_router.py' | sha256sum -c -
```

### 1. Mevcut Marzban Node'da hazırlık

```bash
sudo /usr/bin/python3 -I ug_router.py node
```

Yeni girişin alan adını girin. İsterseniz sadece bu adımda komuta `--port 787` gibi bir seçenek ekleyerek router portunu değiştirin. Yeni VPS güvenlik duvarında da aynı portu kullanın. 443 tünel için ayrılmıştır. Hazırlık henüz tüneli başlatmaz.

Ekrandaki `UG1:` ile başlayan uzun satırı kopyalayın. Kod yalnız alan adı, port ve istemci CA sertifikasını içerir. Kaybolursa `sudo ug-router code` ile tekrar alın. Özel anahtar Node'da kalır. Kodu güvenilir SSH oturumları arasında aktarın.

### 2. Yeni giriş VPS'sinde kurulum

```bash
sudo /usr/bin/python3 -I ug_router.py entry
```

Kodu yapıştırın ve Node'un gerçek genel çıkış IPv4 adresini girin. Her iki ekranda DNS hedefi ve CA parmak izi aynı olmalı. E-posta adresinizi yazın, Let's Encrypt koşullarını inceleyip kabul ediyorsanız onaylayın. Alan adı sertifika şeffaflık kayıtlarına girer. Kurulum APT Certbot kullanır. Certbot'un farklı bir kurulumu varsa otomatik değiştirilmez.

### 3. Node'dan bağlantı ve kontrol

```bash
sudo ug-router connect
```

Ardından **yeni VPS'de** çalıştırın.

```bash
sudo ug-router status
```

Girişte hem TCP hem UDP portunun GOST üzerinde açık olduğu mesajını bekleyin. Durum kontrolü soketleri denetler. Gerçek trafik için tek bir test router'ında mevcut Shadowsocks profilini kopyalayın. Sunucu alanına yeni domaini, porta 291'i veya seçtiğiniz portu yazın. Yöntem ve parola aynı kalsın. TLS eklentisi veya https ön eki seçmeyin. Müşterileri taşımadan önce aynı ağda eski ve yeni bağlantının hızını, gecikmesini, UDP uygulamalarını ve kopma durumunu karşılaştırın.

## İşletim ve geri dönüş

- `sudo ug-router` menüyü gösterir. `status`, `logs`, `code`, `test`, `restart`, `stop`, `start` ve `remove` komutları ilgili makinede çalışır.
- `stop` otomatik başlangıcı da kapatır. Geri dönüş için önce test router'ını eski sunucuya alın. Ardından Node ve girişte ayrı ayrı `sudo ug-router stop` çalıştırın. Tamamen kaldırmak için iki tarafta da `sudo ug-router remove` çalıştırın. Bu işlem yerel tünel anahtarlarını siler. Kurulan APT paketleri, Certbot sertifikası, yenileme kaydı ve timer korunur.
- Giriş IP'si ve Node'un kaynak IP'si kurulumda sabitlenir. IP veya alan adı değişiminde tekrar eşleştirin. Node'un özel istemci sertifikası 730 gün geçerlidir. Bitiş tarihini `status` gösterir. Süre dolmadan iki tarafta yeniden eşleştirme yapın. Giriş sertifikasını Certbot yeniler. Yenileme kancası yalnız ilgili aktif GOST servisini yeniden başlatır, bu sırada açık oturumlar kesilebilir.
- Yetkili Node, GOST relay üzerinden bağlantı ve uzak port açma yetkisine sahiptir. 443'ü sadece Node adresine açın. Özel anahtarları paylaşmayın. Marzban trafiği yerel GOST sürecinden görür. Kaynak IP'ye göre cihaz veya oturum sınırları kullanıyorsanız tek router ile kontrol edin.
- 443 bağlantısı kurulmazsa gerçek Node çıkış IP'sini, DNS'i, saat senkronizasyonunu, firewall ve iki tarafta `sudo ug-router logs` çıktısını kontrol edin. Sertifika doğrulamasını kapatmayın. İlk kurulum hatasında `sudo journalctl -u ug-router.service -n 40 --no-pager` kullanılabilir.
- İlk kurulum sırasında GOST iki geçici süreç halinde loopback üzerinde denenir. Mevcut kurulumun üzerine yazılmaz. Dosya kurma aşamasında hata alınırsa yeni servis ve kendi yüklediği dosyalar geri alınır. Paket kurulumu ve varsa alınmış Let's Encrypt sertifikası korunur.

## Geliştirici testleri

```bash
python3 test_install.py
python3 ug_router.py test
python3 test_transport.py /path/to/verified/gost
```

İlk test kurulum, izinler, SHA-256 kontrolü, eşleştirme ve geri alma senaryolarını kapsar. İkinci test GOST indirerek yerel ve geçici bir sertifika zinciriyle TCP/UDP veri dönüşünü ve sertifikasız bağlantının reddini sınar. Son test yanlış CA, TLS 1.2, yanlış alan adı, izin verilmeyen IP, dört UDP istemcisi ve yeniden bağlantıyı da sınar. Bunlar gerçek router, üretim sertifikası veya operatör hattını ölçmez.

[GOST sürümü](https://github.com/go-gost/gost/releases/tag/v3.3.3) · [Relay](https://gost.run/en/tutorials/protocols/relay/) · [TLS](https://gost.run/en/tutorials/tls/) · [Let's Encrypt](https://letsencrypt.org/docs/challenge-types/)
