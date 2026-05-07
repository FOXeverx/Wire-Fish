#include "vlan8021q_parser.h"
#include "protocol_registry.h"
#include <sstream>

static inline uint16_t ntohs16(uint16_t x) { return (x << 8) | (x >> 8); }

bool VLAN8021QParser::can_parse(uint16_t ethertype, uint16_t next_proto) const {
    (void)next_proto;
    return ethertype == 0x8100; // 802.1Q VLAN
}

ParseResult VLAN8021QParser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const
{
    ParseResult r;

    if (len < 4) {
        r.text = "<802.1Q too short>";
        return r;
    }

    uint16_t tci = ntohs16(*(uint16_t*)data);
    uint16_t inner_ethertype = ntohs16(*(uint16_t*)(data + 2));

    uint16_t vlan_id = tci & 0x0FFF;
    uint16_t pcp = (tci >> 13) & 0x07;

    std::ostringstream oss;
    oss << "802.1Q VLAN  VLAN ID=" << vlan_id
        << "  PCP=" << pcp
        << "  Ethertype=0x" << std::hex << inner_ethertype;

    r.text = oss.str();

    // 下一层的以太类型（继续递归解析）
    r.next_ethertype = inner_ethertype;
    r.next_proto = 0;

    r.payload = data + 4;
    r.payload_len = len - 4;

    pkt->protocol = "802.1Q";
    return r;
}

std::string VLAN8021QParser::name() const { return "802.1Q"; }

void register_vlan8021q_parser() {
    ProtocolRegistry::instance().register_parser(
        std::make_shared<VLAN8021QParser>()
        );
}
