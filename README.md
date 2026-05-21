# NetLayer C++ Sniffer

Bu proje, gelen ağ paketlerini yakalayan ve katmanlarına ayırarak `log.json` dosyasına JSON formatında yazan bir C++ uygulamasıdır. `libpcap` kütüphanesi ile sistemdeki ağ arayüzünden gelen veriler analiz edilir.

---

## 🚀 Özellikler
- Layer 2: Ethernet (MAC adresleri)
- Layer 3: IP (IPv4 adresleri, TTL, protokol)
- Layer 4: TCP/UDP portları
- JSON çıktısı (her paket detaylı olarak `log.json` dosyasına yazılır)
- Modüler ve genişletilebilir C++ sınıf yapısı

---

## 📁 Proje Yapısı
```bash
netlayer_cpp_sniffer/
├── main.cpp             # Uygulamanın giriş noktası
├── PacketAnalyzer.hpp  # Analiz sınıfının tanımı
├── PacketAnalyzer.cpp  # Paket analiz ve JSON loglama
├── json.hpp            # nlohmann::json (tek header'lık kütüphane)
├── log.json            # Çıktı dosyası (otomatik oluşur)
├── Doxyfile            # Doxygen yapılandırma dosyası
```

---

## 🛠 Kurulum
### Gerekli Paketler
```bash
sudo apt update
sudo apt install g++ libpcap-dev doxygen graphviz wget
```

### JSON Kütüphanesini İndir
```bash
wget https://raw.githubusercontent.com/nlohmann/json/develop/single_include/nlohmann/json.hpp -O json.hpp
```

---

## 🧪 Derleme ve Çalıştırma
```bash
g++ -std=c++17 main.cpp PacketAnalyzer.cpp -lpcap -o netlayer
sudo ./netlayer
```

- Bu komutla 10 paket dinlenir ve `log.json` dosyasına yazılır.

---

## 📄 Çıktı Örneği
```json
{
  "packet_number": 1,
  "layer2": {
    "src_mac": "74:23:44:aa:bb:cc",
    "dst_mac": "00:11:22:33:44:55"
  },
  "layer3": {
    "src_ip": "192.168.1.5",
    "dst_ip": "8.8.8.8",
    "ttl": 64,
    "protocol": 6
  },
  "layer4": {
    "protocol": "TCP",
    "src_port": 51000,
    "dst_port": 443
  }
}
```

---

## ✨ Gelecek Geliştirmeler
- Layer 7 protokol ayrıştırma (örneğin HTTP, DNS)
- TUI arayüzü (`ncurses` ile canlı izleme)
- Paket filtreleme desteği (örneğin sadece TCP 80)
- JSON çıktısını `logrotate` gibi sistemlerle entegre etmek

---

## 👨‍💻 Lisans
MIT

> Hazırlayan: Emirhan Çam
