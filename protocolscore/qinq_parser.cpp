#include "qinq_parser.h"
#include "protocol_registry.h"
#include <sstream>

static inline uint16_t ntohs16(uint16_t x) { return (x << 8) | (x >> 8); }

bool QinQParser::can_parse(uint16_t ethertype, uint16_t next_proto) const {
    (void)next_proto;
    return ethertype == 0x9001;  // QinQ
}

ParseResult QinQParser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const
{
    ParseResult r;

    if (len < 8) {
        r.text = "<QinQ too short>";
        return r;
    }

    // QinQ: 两层 VLAN tag
    uint16_t outer_tci = ntohs16(*(uint16_t*)data);
    uint16_t inner_ethertype = ntohs16(*(uint16_t*)(data + 2));

    uint16_t inner_tci = ntohs16(*(uint16_t*)(data + 4));
    uint16_t final_ethertype = ntohs16(*(uint16_t*)(data + 6));

    std::ostringstream oss;
    oss << "QinQ  Outer VLAN=" << (outer_tci & 0x0FFF)
        << "  Inner VLAN=" << (inner_tci & 0x0FFF)
        << "  Final Ethertype=0x" << std::hex << final_ethertype;

    r.text = oss.str();

    // 下一层递归解析
    r.next_ethertype = final_ethertype;
    r.next_proto = 0;

    r.payload = data + 8;
    r.payload_len = len - 8;

    pkt->protocol = "QinQ";
    return r;
}

std::string QinQParser::name() const { return "QinQ"; }

void register_qinq_parser() {
    ProtocolRegistry::instance().register_parser(
        std::make_shared<QinQParser>()
        );
}
