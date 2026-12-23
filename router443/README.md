# Standart Shadowsocks 443 ve Node için karşılıklı TLS

Bu sürümde müşteri mevcut Marzban `ss://` profiliyle giriş VPS'sinin alan adına 443 üzerinden bağlanır. Müşteri cihazında GOST gerekmez. Müşteri trafiğini Shadowsocks şifreler. 443'te HTTPS veya ayrıca TLS yoktur. Sertifikalar iki VPS arasında, 8443/TCP üzerinde kullanılır.

| Bağlantı | İşlev |
| --- | --- |
| Müşteri → giriş VPS | Standart Shadowsocks, 443/TCP ve 443/UDP |
| Giriş VPS içi | Tek hedef 127.0.0.1:12910, TCP ve UDP |
| Node → giriş VPS | Node'un başlattığı ters tünel, 8443/TCP, karşılıklı TLS 1.3 ve Node IP kısıtlaması |
| Node içi | Marzban Shadowsocks, 127.0.0.1:1194, kullanıcı doğrulaması ve internet çıkışı |

## Mevcut GOST TLS girişini güncelleme

[Önceki sürüm](https://github.com/userrtm/vps-auto/tree/fc4155eddeb94641075126a8ec80ddd0d5fa3e04/router443) ile kurulan ve Node'a bağlı olan **giriş VPS'sinde** çalıştırın. Node'a komut vermeniz veya yeni bir eşleştirme yapmanız gerekmez. Giriş servisi yeniden başlatılırken açık bağlantılar kesilir. Eski GOST istemci profilleri geçişten sonra çalışmaz.

```bash
cd ~ &&
curl -fsSL https://raw.githubusercontent.com/userrtm/vps-auto/router-mtls/router443/ug_tls443.py -o ug_native443.py &&
echo '9b8d064a169ef37e6ab8f9513c328786f595ff1bd5c65f6d9803173fb03db7b4  ug_native443.py' | sha256sum -c - &&
sudo /usr/bin/python3 -I ug_native443.py native
```

- Script önce kurulu sürümü, 443/UDP uygunluğunu ve mevcut tüneli kontrol eder. Özel GOST ayarları veya değiştirilmiş servis dosyası bulursa durur. Geçici yerel testte sertifikasız Node bağlantısının reddini ve TCP/UDP aktarımını sınar.
- Yöneticiyi, servis birimini, durumu ve yapılandırmayı yalnız root erişimli `/etc/ug-tls443/before-native.json` dosyasına yedekler. GOST ikilisini, sertifikaları, Certbot yenileme kancasını, Marzban'ı ve güvenlik duvarını değiştirmez.
- Yeni girişte 443/TCP, 443/UDP, 8443/TCP ve iki yerel tünel soketini denetler. Tünel 60 saniye içinde dönmezse ya da yazma veya başlatma hatası olursa önceki ayarları geri yüklemeyi dener. Başarılı geçişi tekrar çalıştırmak servisi yeniden başlatmaz.
- `HAZIR` sonrasında girişte `sudo ug-tls443 status` çalıştırın. Node'un eski durum ekranı 443 için eski TLS açıklamasını gösterebilir. Müşterinin gördüğü protokolü giriş VPS belirler.
- Önceki sürüme dönmek için **girişte** `sudo ug-tls443 rollback` kullanın. Geçiş kesintiye uğradıysa aynı indirdiğiniz dosyayla `sudo /usr/bin/python3 -I ~/ug_native443.py rollback` çalıştırabilirsiniz. Sonradan yapılan yerel düzenlemelerin üzerine yazılmaz. Geri dönüş başarıyla doğrulanınca geçiş yedeği kaldırılır.

## Müşteri ve ağ ayarları

- Marzban'da ilgili Shadowsocks inbound'unun Host adresini giriş alan adı, portunu `443` yapın. Inbound portu Node üzerinde `1194` olarak kalır. Normal Shadowsocks için TLS, SNI veya eklenti eklemeyin. Marzban yöntemini ve kullanıcı parolasını kullanın. Adres ve port zaten doğruysa aynı profili seçin.
- Giriş DNS kaydı tek bir A kaydıyla VPS'nin IPv4 adresine gitmelidir. DNS proxy ve AAAA kapalı olmalıdır. Girişte sağlayıcı ve işletim sistemi güvenlik duvarları müşteri kaynaklarından 443/TCP ve UDP'ye izin vermelidir. 8443/TCP yalnız Node IP'sine, 80/TCP Let's Encrypt HTTP-01 doğrulamasına açık kalmalıdır. **12910'u dışarı açmayın.** SSH erişiminizi koruyun.
- Telefonu mobil ağda ve Wi-Fi'da ayrı ayrı deneyin. Bir HTTPS sayfası açıp çıkış IP'sini kontrol edin. Erişim ve hızı müşteri ağından ölçün. UDP tünel içinde TCP üzerinden taşınır. Yerel GOST 3.3.3 testinde 4096 baytı aşan UDP datagramları kesildi. Shadowsocks başlıkları da yer kaplar. Büyük datagram gereken uygulamaları ayrıca sınayın. Bu yöntem hız veya kesintisiz çalışma garantisi vermez.
- Müşteri hesabını ve kullanımını Node doğrular. Kaynak adres Node'a yerel olarak görünebilir. IP sınırlarını ve kullanıcı sayaçlarını kontrol edin. Müşteri parolalarını veya bağlantı anahtarlarını paylaşmayın.

## İsteğe bağlı çıkış testi

Giriş VPS'sinde aşağıdaki güncel testi kullanın. Önceki test dosyası 443'te her zaman TLS bekler. Bu sürüm modu kurulumdan okur. Son komutta örnek adresi gerçek Node çıkış IPv4 adresiyle değiştirin.

```bash
cd ~ &&
curl -fsSL https://raw.githubusercontent.com/userrtm/vps-auto/router-mtls/router443/check_exit.py -o check_exit.py &&
echo '07877bf3ef25673617496938f9aefa72ef86ab9b316d0bc3bf1b9a1fbdb7df61  check_exit.py' | sha256sum -c - &&
sudo /usr/bin/python3 -I check_exit.py 192.0.2.19
```

İstendiğinde 1194'e bağlı aktif bir test hesabının `ss://` bağlantısını yalnızca terminalde girin. Test sadece yöntemi ve parolayı kullanır. API olarak api.ipify.org üzerinden doğrudan ve tünelli iki HTTPS isteği yapar. Girişin yerel 443/TCP portundan başlayan bu kontrol, harici güvenlik duvarının veya UDP'nin çalıştığını kanıtlamaz.

## Sıfırdan kurulum

Çalışan giriş için üstteki geçiş komutunu kullanın. Yeni kurulumlarda Ubuntu 22.04+ veya Debian 12+, systemd 249+, Python 3.10+ ve amd64/arm64 gerekir. Yukarıdaki ilk komut bloğunun indirme ve SHA-256 doğrulama adımlarını iki VPS'de de uygulayın. Son satırdaki `native` yerine aşağıdaki ilgili işlemi kullanın.

1. Node üzerinde `sudo /usr/bin/python3 -I ug_native443.py node` çalıştırın. Giriş alan adını doğrulayın. UG443 kodunu ve parmak izini alın. Node'da Shadowsocks 1194 TCP ve UDP üzerinden yerel olarak dinlemelidir.
2. Girişte `sudo /usr/bin/python3 -I ug_native443.py entry-native` çalıştırın. UG443 kodunu ve Node'un çıkış IPv4 adresini girin. Parmak izlerini karşılaştırın. Let's Encrypt koşullarını kabul ettiğinizde alan adı sertifikası alınır.
3. Node üzerinde `sudo ug-tls443 connect`, ardından girişte `sudo ug-tls443 status` çalıştırın. Yeni standart kurulumda geçiş yedeği oluşturulmaz. Eski GOST TLS modeliyle yeni kurulum isteyenler için ayrı `entry` işlemi korunmuştur.

GOST v3.3.3 SHA-256 doğrulamasıyla indirilir. Script eksik APT bağımlılıklarını ve girişte Certbot'u kurar. Certbot yenilemesi giriş servisini yeniden başlatabilir. Node sertifikası 730 gün geçerlidir. Bitişten önce yeniden eşleştirin. Durum için `sudo ug-tls443 status`, son kayıtlar için `sudo ug-tls443 logs` kullanın.

## Yerel testler

```bash
cd router443
GOST_BIN=/path/to/verified/gost python3 -B -m unittest discover -v
```

Veri testleri yalnız loopback kullanır. GOST ikilisi, OpenSSL ve iproute2 gerekir. Servis ve dosya geçiş testleri geçici dizinlerde systemd çağrılarını taklit eder. Gerçek VPS ayarları değişmez.

[GOST port yönlendirmesi](https://gost.run/en/tutorials/port-forwarding/) · [TLS ayarları](https://gost.run/en/tutorials/tls/) · [systemd port izinleri](https://man7.org/linux/man-pages/man5/systemd.resource-control.5.html)
