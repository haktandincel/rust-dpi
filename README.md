# RustDPI

Windows için Rust ile yazılmış, DPI (Derin Paket İnceleme) engellerini aşmaya çalışan küçük bir araç. [GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI)'nin çalışma mantığından esinlenir.

Bu araç, bazı internet sağlayıcılarının SNI (sunucu adı) ya da HTTP `Host` değerine bakarak yaptığı engellemeleri aşmak için giden paketleri bölüp sahte paketler gönderir. Sistem geneline etki eder, tarayıcıdan bağımsız çalışır.

> **Uyarı:** Yalnızca kendi bilgisayarında, yasalara uygun şekilde ve eğitim/kişisel kullanım amacıyla kullan.

---

## Gereksinimler

- Windows 10 veya Windows 11, 64-bit
- **Yönetici yetkisi** (WinDivert sürücüsü için gerekli)
- DNS ayarı: Bilgisayarın DNS sunucusu `1.1.1.1` (Cloudflare) ya da benzeri bir genel DNS olmalı. Sağlayıcının DNS'i engelli adresler döndürüyorsa bu adım zorunlu.

### DNS ayarını değiştirme

Yönetici PowerShell'de (Wi-Fi için; Ethernet kullanıyorsan `Wi-Fi` yerine `Ethernet` yaz):

```powershell
Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ServerAddresses ("1.1.1.1","8.8.8.8")
ipconfig /flushdns
```

Eski ayara dönmek için:

```powershell
Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ResetServerAddresses
```

---

## Kurulum

1. [Releases](../../releases) sayfasından `rustdpi-<sürüm>-win64.zip` dosyasını indir.
2. Zip'i bir klasöre çıkar. Klasörün içinde şunlar olmalı:

```
rustdpi.exe
driver/
  WinDivert.dll
  WinDivert64.sys
```

`driver` klasörünü `rustdpi.exe` ile aynı yerde tut. Dosyaları farklı yerlere taşırsan program WinDivert'i bulamaz.

---

## Kullanım

Klasördeki `rustdpi.exe` dosyasına **sağ tıkla → Yönetici olarak çalıştır**. Ya da yönetici PowerShell'de:

```powershell
.\rustdpi.exe start
```

Program çalışırken şu satırı görmelisin:

```
DPI bypass aktif: TLS SNI / HTTP Host bölünüyor.
DNS yönlendirme aktif ...
```

Bu pencere açık kaldığı sürece bypass aktiftir. Durdurmak için pencerede **Ctrl+C**.

Tarayıcıda engelli bir siteyi (ör. `discord.com`) aç. Program bölme yaptığında konsolda şu tip satırlar çıkar:

```
[#14] TLS SNI bölündü: 42 + 254 bayt
[#34] HTTP Host bölündü: 42 + 364 bayt
```

### Seçenekler

| Seçenek | Varsayılan | Açıklama |
|---|---|---|
| `--fake-ttl <sayı>` | `5` | Sahte paketin IP TTL değeri. DPI'ya ulaşacak kadar, sunucuya ulaşmayacak kadar düşük olmalı. |

Örnek:

```powershell
.\rustdpi.exe start --fake-ttl 4
```

Bağlantı hiç açılmıyorsa (sayfa yüklenmeden hata veriyorsa) TTL'i 3, 4, 6, 8 gibi değerlerle deneyebilirsin. Çok yüksek TTL sahte paketin sunucuya ulaşmasına ve bağlantının bozulmasına neden olabilir.

---

## Sorun giderme

**"WinDivert açılamadı" hatası**
Programı yönetici olarak çalıştırdığından emin ol.

**"WinDivert DLL yüklenemedi" hatası**
`driver` klasörünün `rustdpi.exe` ile aynı klasörde olduğunu ve içinde `WinDivert.dll` ile `WinDivert64.sys` bulunduğunu kontrol et.

**Site hâlâ açılmıyor, "bağlantı sıfırlandı" (`PR_CONNECT_RESET_ERROR` vb.) hatası**
1. DNS ayarını kontrol et (yukarıdaki bölüm). `nslookup discord.com` komutu gerçek adresleri (ör. `162.159.x.x`) döndürmeli.
2. Tarayıcıyı tamamen kapatıp tekrar aç. Tarayıcı kendi DNS önbelleğini tutabilir. Firefox'ta `about:networking#dns` sayfasından önbelleği temizleyebilirsin.
3. Tarayıcıda DNS over HTTPS (DoH) açıksa kapat.
4. `--fake-ttl` değerini değiştirerek dene.

**Antivirüs uyarısı**
WinDivert, paket yakalayan bir sürücü olduğu için bazı antivirüsler dosyaları yanlış pozitif olarak işaretleyebilir. Klasörü antivirüs istisnalarına ekleyebilirsin. Kaspersky kuruluysa çakışma yaşayabilirsin.

**Başka bir WinDivert kullanan program açıkken çalışmıyor**
Aynı anda çalışan başka bir paket yakalayıcı (örn. başka bir GoodbyeDPI kopyası, bazı VPN ya da güvenlik yazılımları) trafiği önce alabilir. Bu programları kapat.

**Bilgisayarı yeniden başlattıktan sonra**
Bu sürüm Windows hizmeti olarak kurulmaz. Her kullanımda programı elle başlatman gerekir.

---

## Kaynaktan derleme

Gereksinimler: [Rust](https://rustup.rs/) (edition 2024 destekli bir sürüm).

```powershell
git clone https://github.com/haktandincel/rust-dpi.git
cd rust-dpi
cargo build --release
```

Derlenen dosya `target\release\rustdpi.exe` olur. Çalıştırmak için `driver` klasörünü (WinDivert dosyalarıyla birlikte) bu exe'nin yanına kopyala:

```powershell
Copy-Item -Recurse driver target\release\
```

Testleri çalıştırmak için:

```powershell
cargo test
```

---

## Nasıl çalışır (kısaca)

- [WinDivert](https://reqrypt.org/windivert.html) ile giden TCP paketleri yakalanır. Yalnızca 80 ve 443 portlarına giden veri içeren paketler ilgilendirir.
- **TLS (HTTPS):** Paketin başında TLS kayıt başlığı (`16 03 01` / `16 03 03`) varsa paket ilk 2 bayttan sonra bölünür. DPI, hostname'in tamamını tek pakette göremez.
- **HTTP:** `GET`/`POST` gibi bir istek ve `Host:` başlığı varsa aynı şekilde bölünür.
- Bölmeden önce, düşük TTL'li **sahte paket** gönderilir. Bu paket DPI'da zararsız bir site adı (`www.w3.org`) görünür, sunucuya varmadan düşer.
- Kuyruk parçası baş parçadan önce gönderilir (ters sıra).

Sahte paket ve bölme mantığı, GoodbyeDPI'ın varsayılan modunun (`-5 --set-ttl 5`) davranışına dayanır.

---

## Bilinen sınırlamalar

- Yalnızca IPv4 TCP paketleri işlenir. IPv6 ve QUIC (UDP 443) değiştirilmez.
- `stop` komutu henüz bir şey yapmıyor; durdurmak için Ctrl+C kullan.
- `config` komutu şu an örnek bir ayar yazdırıyor, ayar dosyası okumuyor.
- Sağlayıcı paketleri birleştiren (stateful) bir DPI kullanıyorsa bu yöntem yetmeyebilir.

---

## Lisans ve teşekkür

- Bu projenin lisansı henüz belirtilmedi.
- [WinDivert](https://reqrypt.org/windivert.html) (basil00): paket yakalama sürücüsü ve DLL'i. Kendi lisansı geçerlidir.
- [GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI) (ValdikSS): çalışma mantığı için ilham kaynağı.
