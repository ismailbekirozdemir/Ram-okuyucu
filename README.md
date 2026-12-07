# RamOkuyucu

Windows üzerinde **aktif RAM'i doğrudan okuyan**, çalışan tüm süreçlerin bellek kullanımını gerçek zamanlı listeleyen, RAM'de gerçekleşen olayları (başlayan/kapanan süreçler, ani RAM artış/azalışları, page fault patlamaları) canlı yakalayan ve seçilen sürecin canlı belleğini (`VirtualQueryEx` + `ReadProcessMemory`) inceleyebilen, **sıfır harici bağımlılıklı** Rust uygulaması.

## Özellikler

- **Sistem Aktif RAM & Çekirdek Özeti**: Fiziksel RAM kullanımı, Commit yükü, Sayfa Dosyası, Çekirdek (Paged/NonPaged) havuzları ve sistem önbelleği (`GlobalMemoryStatusEx`, `GetPerformanceInfo`).
- **Tüm Süreçlerin Gerçek Zamanlı Listesi**: Working Set (Aktif RAM), Private Bytes (Özel RAM), Zirve WS, PageFault, Thread, Handle, I/O Okuma/Yazma sayaçları ve erişim seviyesi (`Tam (RAM)`, `Kısıtlı`, `Korumalı`).
- **Canlı RAM Olay Akışı**: Süreç başlama (`BAŞLADI`), sonlanma (`KAPANDI`), RAM büyümesi (`RAM+`), RAM küçülmesi (`RAM-`) ve page fault patlamalarını (`FAULT!`) yakalar.
- **Canlı Bellek İnceleyici (`VirtualQueryEx` + `ReadProcessMemory`)**:
  - Sanal bellek bölgesi haritası (`MEM_COMMIT`/`MEM_RESERVE`, `RW`/`RX`/`RWX`, `PRIVATE`/`IMAGE`/`MAPPED`, eşlenen dosyalar)
  - Canlı RAM **Hex Dökümü** (istenilen adresten veya okunabilir bölgelerden gerçek zamanlı okuma)
  - Canlı RAM **String Tarayıcı** (ASCII ve UTF-16LE metin çıkarma)
  - Canlı RAM **Metin Arama** (UTF-8 ve UTF-16LE)
  - Yüklü DLL/EXE modülleri ve aktif thread listesi
- **SeDebugPrivilege Desteği**: Yönetici olarak çalıştırıldığında korumalı olmayan sistem süreçlerinin de belleğini okumayı dener.

## Derleme

```powershell
cargo build --release
cargo test
```

Üretilen çalıştırılabilir dosya: `target\release\ram_okuyucu.exe`

## Kullanım

### 1. Etkileşimli TUI Modu (Varsayılan)

```powershell
.\target\release\ram_okuyucu.exe
```

**TUI Kısayolları:**
- `↑` / `↓` / `j` / `k` / `PgUp` / `PgDn` / `Home` / `End`: Listede gezinme
- `Enter`: Seçili sürecin **Aktif RAM İnceleyicisini** açar
- `1`–`5` veya `Tab` (inceleyicide): Bellek Haritası / Canlı Hex / Canlı Stringler / Yüklü DLL / Thread sekmeleri
- `[` / `]` (Hex sekmesinde): Okunabilir bellek bölgeleri arasında geçiş
- `e` / `Tab` (ana ekranda): Tam ekran **Canlı RAM Olay Akışı** (`a`, `1`, `2`, `3`, `c`)
- `s` / `o`: Sıralama alanını ve yönünü değiştir
- `/`: Canlı süreç filtresi yaz
- `p` / `Space`: Duraklat / Devam et
- `r`: Anlık yenile
- `q` veya `Ctrl+C`: Çıkış

### 2. CLI Modları

```powershell
# Anlık RAM raporu (ilk 20 süreç, Aktif RAM'e göre sıralı)
.\target\release\ram_okuyucu.exe --once --top 20 --sort ws

# JSON çıktısı (PowerShell / otomasyon uyumlu)
.\target\release\ram_okuyucu.exe --once --json

# Canlı RAM olay akışı (500 ms aralık, 512 KiB eşik)
.\target\release\ram_okuyucu.exe --watch 500 --threshold-kb 512

# Kendi sürecinin veya hedef PID'in canlı RAM'ini doğrudan okuma
.\target\release\ram_okuyucu.exe --self --regions
.\target\release\ram_okuyucu.exe --self --hex 128
.\target\release\ram_okuyucu.exe --self --strings 30
.\target\release\ram_okuyucu.exe --pid 1234 --search "http"
.\target\release\ram_okuyucu.exe --pid 1234 --modules
.\target\release\ram_okuyucu.exe --pid 1234 --threads
```
