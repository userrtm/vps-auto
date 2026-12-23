# Standart Shadowsocks 443 ve Node için karşılıklı TLS

Bu sürümde müşteri mevcut Marzban `ss://` profiliyle giriş VPS'sinin alan adına 443 üzerinden bağlanır. Müşteri cihazında GOST gerekmez. Müşteri trafiğini Shadowsocks şifreler. 443'te HTTPS veya ayrıca TLS yoktur. Sertifikalar iki VPS arasında, 8443/TCP üzerinde kullanılır.

| Bağlantı | İşlev |
| --- | --- |
| Müşteri → giriş VPS | Standart Shadowsocks, 443/TCP ve 443/UDP |
| Giriş VPS içi | Tek hedef 127.0.0.1:12910, TCP ve UDP |
| Node → giriş VPS | Node'un başlattığı ters tünel, 8443/TCP, karşılıklı TLS 1.3 ve Node IP kısıtlaması |
| Node içi | Marzban Shadowsocks, 127.0.0.1:1194, kullanıcı doğrulaması ve internet çıkışı |

## Aynı alan adını yeni bir giriş IP'sine taşıma

Çalışan bir Node ile başlayın. Yeni sürümü **bir kez Node üzerinde** kurun. Aşağıdaki ilk komut bloğuyla yöneticiyi indirin. Takibi etkinleştirirken örnek e-posta adresini kendi adresinizle, örnek IP'yi Node'un genel çıkış IPv4 adresiyle değiştirin. `--agree-tos` seçeneği yeni sertifika alınırken [Let's Encrypt koşullarını](https://letsencrypt.org/repository/) kabul eder. Bu seçeneği çıkarırsanız yeni girişte onay sorulur.

```bash
cd ~ &&
curl -fsSL https://raw.githubusercontent.com/userrtm/vps-auto/router-mtls/router443/ug_tls443.py -o ug443.py &&
echo 'e679f02ffb4f2e322f6af63efdd1cadb094218ddf187637ecf31493371d649e2  ug443.py' | sha256sum -c -
```

```bash
sudo /usr/bin/python3 -I ~/ug443.py follow --node-ip NODE_GENEL_IPV4 --email admin@example.org --agree-tos
```

Node, `cd ~ && curl` ile başlayan bir **giriş kurulum komutu** üretir. Tekrar görmek için `sudo ug-tls443 command` çalıştırın. Bu komut yalnızca size aittir. E-posta, Node IP'si ve genel eşleştirme sertifikası içerir. Node özel anahtarı ve müşteri parolaları taşınmaz. Node'daki `follow.json` yalnız root tarafından okunabilir. Komutu paylaşmayın. Sabit bir sürüm kullanmak için indirme adresindeki dal yerine tam commit kimliğini koyun ve `follow` komutuna aynı kimlikle `--ref COMMIT_KIMLIGI` ekleyin. Dal güncellenirse eski komutun SHA-256 denetimi değişen dosyayı reddeder.

1. DNS yönetiminizde **mevcut alan adının** tek A kaydını giriş VPS'sinin yeni IP'sine yönlendirin. DNS otomatik değiştirilmez. DNS önbelleklerinin güncellenmesini bekleyin.
2. **Yeni VPS'ye taşındıysanız** Node'un ürettiği komutu yeni giriş VPS'sine yapıştırın. Script ilk olarak alan adını sorar. Yalnız ana bilgisayar adını girin. NAT arkasında IP teyidi gerekebilir. Eşleştirmeyle uyuşmayan alan adı reddedilir. Kurulum portları, sertifikayı, Node IP iznini ve GOST servisini denetler. Yeni makinede HTTP-01 ile sertifika alır ve Certbot yenileme zamanlayıcısını açar.
3. **Yalnız aynı VPS'nin IP'si değiştiyse** servisin tüm arayüzleri dinlemesi sayesinde geçerli sertifika kullanılmaya devam eder. Üretilen komutu o VPS'de yeniden çalıştırmak kayıtlı IP'yi ve yönetici dosyasını günceller. Geçerli sertifika gereksiz yere yeniden alınmaz. Süresi yaklaştığında Certbot yenileme kararını verir.
4. Node yaklaşık 30 saniyede bir DNS'i kontrol eder. Yeni hedefte alan adı ve karşılıklı TLS doğrulanmadan çalışan tüneli kesmez. Geçişte kısa bağlantı kesintisi olabilir. İki bağlantı yeni IP'de doğrulanamazsa önceki ayarları yüklemeyi dener. Kapatılmış Node servisi kendiliğinden açılmaz. DNS önbelleği nedeniyle işlem daha uzun sürebilir.
5. Girişte `sudo ug-tls443 status` çalıştırın, ardından gerçek bir müşteri profiliyle IP ve internet erişimini deneyin. Doğrulama bitene dek eski VPS'yi tutun. Eski VPS'ye dönmek için DNS'i geri alın ve o VPS'deki girişin çalıştığını doğrulayın. Aynı anda tek giriş IP'si kullanılır.

| İşlem | Komut |
| --- | --- |
| Node'da giriş komutunu göster | `sudo ug-tls443 command` |
| Node'da hemen DNS ve gerekirse bağlantı kontrolü | `sudo ug-tls443 sync` |
| Node'da son DNS kayıtları | `sudo journalctl -u ug-tls443-dns.service -n 25 --no-pager` |
| Node'da yalnız DNS takibini kaldır | `sudo ug-tls443 unfollow` |
| Güncel giriş VPS'sinde yalnız giriş servisini kaldır | `sudo ug-tls443 remove-entry` |

`remove-entry` onay ister. Giriş servisini, yerel GOST ikilisini, ayarları, geçiş yedeğini, ug-tls443 yöneticisini ve ilgili yenileme kancasını kaldırır. Certbot kayıtları, sertifikalar, paylaşılan paketler ve indirilen kurulum dosyası korunur. İndirdiğiniz kopyayı ayrıca `rm -i -- ~/ug443.py` ile silebilirsiniz. Eski sürüm yüklü bir girişte yeni komutu önce kurun veya yalnız giriş VPS'sinde olduğunuzu doğrulayıp `sudo ug-tls443 remove` kullanın. **Node'daki remove işlemi özel anahtarı da siler.** IP taşıma sırasında bunu kullanmayın.

## Eski GOST TLS girişini standart Shadowsocks moduna geçirme

[Önceki sürüm](https://github.com/userrtm/vps-auto/tree/fc4155eddeb94641075126a8ec80ddd0d5fa3e04/router443) ile kurulan ve Node'a bağlı olan **giriş VPS'sinde** çalıştırın. Node'a komut vermeniz veya yeni bir eşleştirme yapmanız gerekmez. Giriş servisi yeniden başlatılırken açık bağlantılar kesilir. Eski GOST istemci profilleri geçişten sonra çalışmaz.

```bash
cd ~ &&
curl -fsSL https://raw.githubusercontent.com/userrtm/vps-auto/router-mtls/router443/ug_tls443.py -o ug_native443.py &&
echo 'e679f02ffb4f2e322f6af63efdd1cadb094218ddf187637ecf31493371d649e2  ug_native443.py' | sha256sum -c - &&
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

Bu bölüm henüz Node ve giriş kurulmamış bir sistem içindir. Yeni kurulumlarda Ubuntu 22.04+ veya Debian 12+, systemd 249+, Python 3.10+ ve amd64/arm64 gerekir. Yukarıdaki ilk komut bloğunun indirme ve SHA-256 doğrulama adımlarını iki VPS'de de uygulayın.

1. Node üzerinde `sudo /usr/bin/python3 -I ~/ug443.py node` çalıştırın. Giriş alan adını doğrulayın. UG443 kodunu ve parmak izini alın. Node'da Shadowsocks 1194 TCP ve UDP üzerinden yerel olarak dinlemelidir.
2. Girişte `sudo /usr/bin/python3 -I ~/ug443.py entry-native` çalıştırın. Önce alan adını, ardından UG443 kodunu ve Node'un çıkış IPv4 adresini girin. Parmak izlerini karşılaştırın. Let's Encrypt koşullarını kabul ettiğinizde alan adı sertifikası alınır.
3. Giriş servisi hazır olduğunda ayrı bir terminalde Node üzerinde `sudo ug-tls443 connect`, ardından girişte `sudo ug-tls443 status` çalıştırın. İlk bağlantıdan sonra Node üzerinde yukarıdaki `follow` komutuyla DNS takibini açabilirsiniz. Yeni standart kurulumda geçiş yedeği oluşturulmaz. Eski GOST TLS modeliyle yeni kurulum isteyenler için ayrı `entry` işlemi korunmuştur.

GOST v3.3.3 SHA-256 doğrulamasıyla indirilir. Script eksik APT bağımlılıklarını ve girişte Certbot'u kurar. Certbot yenilemesi giriş servisini yeniden başlatabilir. Node sertifikası 730 gün geçerlidir. Bitişten önce yeniden eşleştirin. Durum için `sudo ug-tls443 status`, son kayıtlar için `sudo ug-tls443 logs` kullanın.

## Yerel testler

```bash
cd router443
GOST_BIN=/path/to/verified/gost python3 -B -m unittest discover -v
```

Veri testleri yalnız loopback kullanır. GOST ikilisi, OpenSSL ve iproute2 gerekir. Servis ve dosya geçiş testleri geçici dizinlerde systemd çağrılarını taklit eder. Taşıma testi eski giriş çalışırken ikinci bir IP ve yeni bir sunucu sertifikasıyla TCP/UDP trafiğini doğrular. Certbot ve systemd çağrıları testte taklit edilir. Gerçek VPS ayarları değişmez.

[GOST port yönlendirmesi](https://gost.run/en/tutorials/port-forwarding/) · [TLS ayarları](https://gost.run/en/tutorials/tls/) · [systemd port izinleri](https://man7.org/linux/man-pages/man5/systemd.resource-control.5.html)
