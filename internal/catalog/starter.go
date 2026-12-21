package catalog

import "github.com/huaritex/blackarch-cli/internal/store"

// Starter is a small curated offline catalogue for first use.
func Starter() []store.Tool {
	return []store.Tool{
		{Name: "packetq", Version: "311.9ebf537", Category: "blackarch-networking", Description: "Consulta archivos PCAP con SQL.", Homepage: "https://github.com/DNS-OARC/PacketQ"},
		{Name: "pcapfix", Version: "1.1.7", Category: "blackarch-networking", Description: "Repara archivos de captura PCAP y PCAPNG.", Homepage: "https://f00l.de/pcapfix/"},
		{Name: "tcpdstat", Version: "4.be5bd28", Category: "blackarch-networking", Description: "Resume los protocolos de una captura PCAP.", Homepage: "https://github.com/netik/tcpdstat"},
		{Name: "dfir-ntfs", Version: "1.1.20", Category: "blackarch-forensic", Description: "Analiza estructuras NTFS para informática forense.", Homepage: "https://github.com/msuhanov/dfir_ntfs"},
		{Name: "evtkit", Version: "8.af06db3", Category: "blackarch-forensic", Description: "Repara archivos EVT para análisis forense.", Homepage: "https://github.com/yarox24/evtkit"},
		{Name: "rifiuti2", Version: "0.8.2", Category: "blackarch-forensic", Description: "Analiza metadatos INFO2 de la papelera de Windows.", Homepage: "https://github.com/abelcheung/rifiuti2"},
	}
}
