/*
 * PacketAnalyzer.hpp
 *
 *  Created on: Apr 24, 2025
 *      Author: ecam
 */

#pragma once //Header guard

#include <string>
#include <pcap.h> //Libpcap kutuphanesini kullanacagiz.

/**
 * @class PacketAnalyzer
 * @brief Paket analizi ve JSON loglama işlemlerini yöneten sınıf.
 *
 * Bu sınıf, libpcap kütüphanesinden gelen ağ paketlerini Ethernet, IP ve TCP/UDP seviyelerinde
 * ayrıştırır ve analiz edilen veriyi JSON formatında belirtilen dosyaya yazar.
 */
class PacketAnalyzer{
public:
    /**
     * @brief Constructor - JSON log dosyasını başlatır.
     * @param filename Yazılacak dosyanın adı
     */
	PacketAnalyzer(const std::string &filename);

	/**
	* @brief Destructor - Açık dosyayı kapatır.
	*/
	~PacketAnalyzer();

	/**
	 * @brief pcap_loop için callback fonksiyonu. Statik olmasının sebebi, cagiracak olan fonksiyon bir sinif nesnesi degil. Fonksiyon pointeri bekler.
	 * @param args PacketAnalyzer nesnesi (void* şeklinde geçirilir)
	 * @param header Paket üst bilgisi
	 * @param packet Ham paket verisi
	*/
	static void pcapCallback(u_char *args, const struct pcap_pkthdr *header, const u_char *packet);

	/**
	 * @brief Gelen paketi analiz eder ve JSON olarak loglar.
	 *
	 * Ethernet başlığı, ardından IP ve TCP/UDP başlıkları ayrıştırılarak JSON çıktısı üretilir.
	 * @param header pcap tarafından sağlanan paket meta verisi (timestamp, uzunluk vb.)
	 * @param packet Yakalanan paketin ham verisi (byte dizisi)
	*/
	void analyzePacket(const struct pcap_pkthdr *header, const u_char *packet);

	/**
	 * @brief JSON dosyasını düzgün şekilde kapatır.
	 *
	 * Yazım sonrasında son virgülü siler ve JSON dizisini kapatır. Bellek sızıntısını önler.
	*/
	void finish();

private:
    std::string filename; ///< @brief JSON dosya adı
    FILE *fp;             ///< @brief JSON çıktısının yazıldığı dosya işaretçisi
    int packetCount;      ///< @brief Kaç paket işlendiği sayaç
};



