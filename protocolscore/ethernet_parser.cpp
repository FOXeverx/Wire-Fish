#include "ethernet_parser.h"
#include "protocol_registry.h"
#include <sstream>
#include <iomanip>

static std::string mac_to_str(const uint8_t* mac) {
    std::ostringstream oss;
    for (int i = 0; i < 6; i++) {
        if (i) oss << ":";
        oss << std::hex << std::setw(2) << std::setfill('0') << (int)mac[i];
    }
    return oss.str();
}

bool EthernetParser::can_parse(uint16_t ethertype, uint16_t next_proto) const {
    // Ethernet 仅在最外层解析，避免递归层次再次匹配自己
    return (ethertype == 0 && next_proto == 0);
}

ParseResult EthernetParser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const {
    ParseResult r;
    if (len < sizeof(EthernetHeader)) {
        r.text = "<Ethernet too short>";
        return r;
    }

    const EthernetHeader* eth = reinterpret_cast<const EthernetHeader*>(data);
    uint16_t ethertype = ntohs_u16(eth->ethertype);

    std::ostringstream oss;
    oss << "Ethernet " << mac_to_str(eth->src) << " -> " << mac_to_str(eth->dst)
        << " type=0x" << std::hex << ethertype << std::dec;
    r.text = oss.str();

    // 下一层 payload
    r.next_ethertype = ethertype;
    r.next_proto = 0;
    r.payload = data + sizeof(EthernetHeader);
    r.payload_len = (len > sizeof(EthernetHeader)) ? len - sizeof(EthernetHeader) : 0;
    return r;
}

void register_ethernet_parser() {
    ProtocolRegistry::instance().register_parser(std::make_shared<EthernetParser>());
}
//static bool ethernet_registered = [] { register_ethernet_parser(); return true; }();
