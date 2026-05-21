//============================================================================
// Name        : network_sniffer.cpp
// Author      : Emirhan Cam
// Version     : 1.0
// Copyright   : Your copyright notice
// Description : Hello World in C++, Ansi-style
//============================================================================

#include <iostream>
#include <pcap.h>
#include "PacketAnalyzer.hpp"

/**
 * @brief Programın giriş noktası.
 *
 * Bu fonksiyon sistemdeki ilk ağ arayüzünü belirleyerek paket dinlemeyi başlatır.
 * Her yakalanan paket PacketAnalyzer sınıfı aracılığıyla analiz edilip log.json dosyasına kaydedilir.
 *
 * @return 0 başarılı çalışmada, 1 arayüz bulunamazsa, 2 pcap başlatılamazsa
 */

int main() {
	char errbuf[PCAP_ERRBUF_SIZE]; // libpcap fonksiyonlarinin hata verebilmesi icin bir buffer.
	pcap_if_t *alldevs;
	if (pcap_findalldevs(&alldevs, errbuf) == -1)
	{
	    std::cerr << "Arayüzler alınamadı: " << errbuf << std::endl;
	    return 1;
	}
	char *dev = alldevs->name; //link listin basindaki ilk elemani verir. O da ilk interface oluyor zaten.

	if (!dev)
	{
	    std::cerr << "Arayüz bulunamadı" << std::endl;
	    pcap_freealldevs(alldevs);
	    return 1;
	}
	std::cout << "[*] Dinlenecek arayüz: " << dev << std::endl;


	//=================================
	//Paket yakalamanin baslatilmasi
	//=================================
	// dev : Hangi arayuz dinlenecek ?
	// BUFSIZ : Buffer boyutu (standart)
	// 1: Tum paketleri dinle.
	// 1000 : ms cinsinden timeout 1sn
	pcap_t *handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
	if (!handle)
	{
	    std::cerr << "Ağ arayüzü açma hatası: " << errbuf << std::endl;
	    return 2;
	}
	pcap_freealldevs(alldevs); //Arayuzu actik artik birakabiliriz.
	PacketAnalyzer analyzer("log.json");

	/* handle : Hangi arayuz dinleyecek ?
	 * 10 : kac paket dinlenecek
	 * PacketAnalyzer::pcapCallback : Her paket geldiginde cagrilacak fonksiyon.
	 * (u_char*)&analyzer : callback fonksiyonuna gonderilecek sınıf nesnesi. */
	pcap_loop(handle, 10, PacketAnalyzer::pcapCallback, (u_char*)&analyzer);

	pcap_close(handle);
	analyzer.finish();

	std::cout << "[*] Paket analizi tamamlandı. log.json dosyası oluşturuldu." << std::endl;
	return 0;
}
