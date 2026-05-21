/*
 * PacketAnalyzer.cpp
 *
 *  Created on: Apr 24, 2025
 *      Author: ecam
 */

#include "PacketAnalyzer.hpp"
#include "json.hpp"
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/if_ether.h>
#include <arpa/inet.h>
#include <cstring>

using json = nlohmann::json;

/**
 * @brief Constructor - JSON dosyasını açar ve yazım için hazırlar.
 */
PacketAnalyzer::PacketAnalyzer(const std::string &filename) : filename(filename), packetCount(0)
{
	fp = fopen(filename.c_str(), "w");
	if(!fp)
	{
		perror("Log open fail!");
		exit(EXIT_FAILURE);
	}
	fprintf(fp, "[\n");
}

/**
 * @brief Destructor - Açık dosya varsa kapatır.
 */
PacketAnalyzer::~PacketAnalyzer()
{
	if(fp)
		fclose(fp);
}

/**
 * @brief pcap_loop() fonksiyonuna verecegimiz statik callback fonksiyonudur.
 */
void PacketAnalyzer::pcapCallback(u_char *args, const struct pcap_pkthdr *header, const u_char *packet)
{
	PacketAnalyzer *analyzer = reinterpret_cast<PacketAnalyzer*>(args); //byte pointeri nesne pointerina donustururuz.
	analyzer->analyzePacket(header, packet);
}

/**
 * @brief Gelen ham paketi Layer2, Layer3 ve Layer4 seviyelerinde ayrıştırarak JSON olarak loglar.
 *
 * Ethernet, IP ve TCP/UDP başlıklarını çözümler ve yapılandırılmış bir JSON çıktısı üretir.
 *
 * @param header Paket üst bilgisi (timestamp, uzunluk gibi)
 * @param packet Ham paket verisi (byte dizisi)
 */
void PacketAnalyzer::analyzePacket(const struct pcap_pkthdr *header, const u_char *packet)
{

	/***********
	 * LAYER2
	 ***********/

	//Paket dizisinin en basi ethernet basligidir.
	const struct ethhdr *eth = (struct ethhdr *)packet;
	char src_mac[18], dst_mac[18];

	//Kaynak ve hedef mac adreslerini okunabilir formata ceviriyoruz.
	snprintf(src_mac, sizeof(src_mac), "%02X:%02X:%02X:%02X:%02X:%02X",
										eth->h_source[0],
											eth->h_source[1],
												eth->h_source[2],
													eth->h_source[3],
														eth->h_source[4],
															eth->h_source[5]);

	snprintf(dst_mac, sizeof(dst_mac), "%02X:%02X:%02X:%02X:%02X:%02X",
										eth->h_dest[0],
											eth->h_dest[1],
												eth->h_dest[2],
													eth->h_dest[3],
														eth->h_dest[4],
															eth->h_dest[5]);

	//JSON nesnesinin baslatilir ve once Layer2 bilgileri eklenir.
	//packetCount, her paket yakalandigindan artar.
	json j;
	j["packet_number"] = ++packetCount;
	j["layer2"] = {
			{"src_mac", src_mac},
			{"dst_mac", dst_mac}
	};

	/***********
	* LAYER3
	***********/

	//IP(Layer3) Paket Kontrolü
	//ntohs : big endiandan host endiana donusum yapar. Aglar big endiandir.
	if (ntohs(eth->h_proto) == ETH_P_IP) //IPv4 paketi mi ?
	{
		//Ethernet basligini gecip, IP basligina ulasalim
		//IP basligi su bilgileri icerir
		//	Source IP 	: ip->saddr
		//	Dest IP		: ip->daddr
		//	TTL, Protokol (TCP, UDP)
		const struct iphdr *ip = (struct iphdr *)(packet + sizeof(struct ethhdr));
		struct in_addr src_ip = { .s_addr = ip->saddr };
		struct in_addr dst_ip = { .s_addr = ip->daddr };

		j["layer3"] = {
				{"src_ip", inet_ntoa(src_ip)},
				{"dst_ip", inet_ntoa(dst_ip)},
				{"ttl", ip->ttl},
				{"protocol", ip->protocol}
		};

		/***********
		 * LAYER4
		 ***********/

		//TCP basligi, IP basligindan hemen sonra gelir.
		if(ip->protocol == IPPROTO_TCP)
		{
			//IP header uzunlugu degisebilir. ip->ihl * 4 byte olarak hesaplanir.
			const struct tcphdr *tcp = (struct tcphdr *)(packet + sizeof(struct ethhdr) + ip->ihl * 4);
			j["layer4"] = {
					{"protocol", "TCP"},
					{"src_port", ntohs(tcp->source)},
					{"dst_port", ntohs(tcp->dest)}
			};
		}
		else if(ip->protocol == IPPROTO_UDP)
		{
			//IP header uzunlugu degisebilir. ip->ihl * 4 byte olarak hesaplanir.
			const struct udphdr *udp = (struct udphdr *)(packet + sizeof(struct ethhdr) + ip->ihl * 4);
			j["layer4"] = {
					{"protocol", "UDP"},
					{"src_port", ntohs(udp->source)},
					{"dst_port", ntohs(udp->dest)}
			};
		}
	}
	//JSON'a yaz ve dosyaya aktar!
	std::string entry = j.dump(4); //JSON'ı 4 bosluklu girintili formatta stringe cevirir.
	fprintf(fp, "%s, \n", entry.c_str()); //Dosyaya yazariz.
	fflush(fp); //Verileri hemen diske yazar. Cache de bekletmez.
}

/**
 * @brief JSON log dosyasını düzgün şekilde kapatır.
 *
 * Son JSON nesnesinden sonraki virgülü siler ve dosyayı kapatmak için
 * JSON dizisinin sonunu (`]`) yazar. Bellek sızıntılarını önlemek için önemlidir.
 */
void PacketAnalyzer::finish()
{
	fseek(fp, -2, SEEK_END); //Dosya sonundan iki karakter geri git.
	fprintf(fp, "\n]\n");
}



