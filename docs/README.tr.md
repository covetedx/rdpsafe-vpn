# RDPSafe VPN

[![CI](https://github.com/covetedx/rdpsafe-vpn/actions/workflows/ci.yml/badge.svg)](https://github.com/covetedx/rdpsafe-vpn/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](../LICENSE)

[English Documentation](../README.md)

RDPSafe VPN, sistemde TUN/TAP sanal ağ bağdaştırıcısı oluşturmadan ve işletim sistemi yönlendirme (routing) tablosuna dokunmadan çalışan, tek dosyalı, user-space bir WireGuard proxy aracıdır. Özellikle Windows RDP sunucularında ve Linux bulut VM'lerinde klasik VPN istemcilerinin RDP veya SSH bağlantısını koparmasını tamamen önlemek için tasarlanmıştır.

WireGuard (`wireguard-go`) ve TCP/IP yığını (`gVisor netstack`) tamamen kullanıcı alanında çalışır; yerel **HTTP/HTTPS (`127.0.0.1:10809`)** ve **SOCKS5 (`127.0.0.1:10808`)** proxy uç noktaları ile birlikte tarayıcı tabanlı bir **Web Kontrol Paneli (`http://127.0.0.1:10810`)** sunar.

## Özellikler

- **RDP / SSH kopma riski yok:** Yönetici/root yetkisi, sanal ağ sürücüsü veya routing tablosu değişikliği gerektirmez.
- **Sağlayıcı bağımsız WireGuard:** Mullvad, Proton VPN, IVPN, Cloudflare WARP (`Reserved` baytları dahil) veya kendi kurduğunuz WireGuard sunucusundan alınan standart `.conf` veya `.zip` paketleriyle çalışır.
- **Fail-closed koruma:** Aktif bir VPN tüneli yokken yerel HTTP (`503`) ve SOCKS5 proxy'leri trafiği reddeder; sunucunun gerçek IP'sinden sızıntı yapmaz.
- **Dahili Web Kontrol Paneli:** Sürükle-bırak `.conf`/`.zip` yükleme, metin yapıştırma, arama destekli profil listesi, canlı Mbps grafiği, handshake süresi göstergesi ve doğrudan VM IP'si ile VPN çıkış IP'sini karşılaştıran **Test IP** aracı.
- **Akıllı LAN Bypass (SSRF korumalı):** Yerel/RFC1918/bulut metadata (`169.254.169.254`) literal IP'lerini ve `.local`/`.internal`/`.oraclevcn.com` yerel adlarını (çözümlenen IP'leri yerel loopback korumasına karşı doğrulayarak) doğrudan yönlendirir; tünel DNS sunucuları ve açık `AllowedIPs` aralıkları her zaman WireGuard içinde kalır.
- **IPv6 ve split-tunnel sızıntı koruması:** Sadece IPv4 içeren profillerde IPv6 hedefleri engellenir ve DNS çözümlemesi yalnızca IPv4 ile yapılır.
- **Çökme korumalı Windows Sistem Proxy'si:** Windows'ta tek tıkla WinINET sistem proxy ayarı açılabilir. Bağlantı kesildiğinde, uygulama kapandığında veya ani çökme sonrası yeniden açıldığında eski proxy ayarlarını otomatik geri yükler.
- **İsteğe bağlı Otomatik Yedekleme (Auto-Failover):** 60 saniyede bir tünel içi sağlık kontrolü yapar; art arda 2 başarısızlıkta kayıtlı sonraki profile geçer.

## Hızlı Başlangıç

[Releases](https://github.com/covetedx/rdpsafe-vpn/releases) sayfasından işletim sisteminize uygun dosyayı indirin veya kaynaktan derleyin:

```bash
go build -trimpath -ldflags="-s -w" -o rdpsafe-vpn ./cmd/rdpsafe-vpn
```

### Windows / Masaüstü

`rdpsafe-vpn.exe` dosyasına çift tıklayın (veya terminalden çalıştırın):

```powershell
.\rdpsafe-vpn.exe
```

Tarayıcınızda `http://127.0.0.1:10810` açılır. WireGuard `.conf` dosyanızı veya `.zip` paketinizi sürükleyip bırakın, **Connect** butonuna basın ve uygulamalarınızda şu adresleri kullanın:

- HTTP / HTTPS proxy: `127.0.0.1:10809`
- SOCKS5 proxy: `127.0.0.1:10808`

Varsayılan portlardan (`10808`/`10809`/`10810`) biri başka bir proxy aracı tarafından kullanılıyorsa RDPSafe VPN otomatik olarak bir sonraki boş porta geçer ve Web arayüzünde bunu bildirir.

Windows'ta bağlantı kurulduktan sonra panel üzerinden **Windows System Proxy** anahtarını da açabilirsiniz.

### Arayüzsüz Linux Sunucu (SSH Tüneli ile)

Web arayüzü güvenlik nedeniyle yalnızca `127.0.0.1:10810` üzerinde dinler. Uzak sunucuda `-no-open` ile başlatıp kendi bilgisayarınızdan SSH port yönlendirme yapabilirsiniz:

```bash
# Uzak sunucuda
./rdpsafe-vpn -no-open

# Kendi bilgisayarınızda
ssh -L 10810:127.0.0.1:10810 kullanici@sunucu-ip
```

Veya anahtarları diske kaydetmeden tek seferlik komut satırından bağlanabilirsiniz:

```bash
./rdpsafe-vpn -conf ./profilim.conf -no-open
curl --proxy http://127.0.0.1:10809 https://api.ipify.org
```

### macOS Notu

Tarayıcı ile indirilen imzasız binary'lerde Gatekeeper uyarısını kaldırmak için:

```bash
xattr -d com.apple.quarantine ./rdpsafe-vpn
```

## Komut Satırı Parametreleri

| Parametre | Varsayılan | Açıklama |
| --- | --- | --- |
| `-conf` | `""` | `.conf` dosyasını `profiles/` klasörüne kaydetmeden geçici olarak çalıştırır |
| `-profile` | `""` | Açılışta kayıtlı bir profile otomatik bağlanır |
| `-data-dir` | `./data` | Profiller ve `settings.json` dizini (yazılamazsa kullanıcı yapılandırma dizinine geçer) |
| `-http` | `127.0.0.1:10809` | Yerel HTTP/HTTPS proxy adresi |
| `-socks5` | `127.0.0.1:10808` | Yerel SOCKS5 proxy adresi |
| `-ui` | `127.0.0.1:10810` | Yerel Web arayüz adresi (yalnızca loopback) |
| `-allow-lan` | `false` | `-http` ve `-socks5` için loopback dışı arayüzlere izin verir |
| `-bypass-lan` | `true` | Yerel, RFC1918 ve bulut metadata literal IP'lerini doğrudan yönlendirir |
| `-failover` | `false` | Art arda 2 başarısız 60sn sağlık kontrolünde sonraki profile geçer |
| `-system-proxy` | `false` | `-conf` veya `-profile` ile açıldığında Windows Sistem Proxy'sini etkinleştirir |
| `-no-open` | `false` | Açılışta tarayıcıyı otomatik açmaz |
| `-version` | `false` | Sürüm bilgisini yazdırır |

## Lisans

GNU General Public License v3.0. Detaylar için [LICENSE](../LICENSE) dosyasına bakın.
