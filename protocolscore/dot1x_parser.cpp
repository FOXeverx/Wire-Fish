#include "dot1x_parser.h"
#include "protocol_registry.h"
#include <sstream>

bool Dot1XParser::can_parse(uint16_t ethertype, uint16_t next_proto) const {
    (void)next_proto;
    return ethertype == 0x888E;      // 802.1X
}

ParseResult Dot1XParser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const
{
    ParseResult r;

    std::ostringstream oss;
    oss << "IEEE 802.1X  (len=" << len << ")";
    r.text = oss.str();

    // 802.1X 不携带 L3 协议，因此无下一层
    r.next_ethertype = 0;
    r.next_proto = 0;
    r.payload = nullptr;
    r.payload_len = 0;

    pkt->protocol = "802.1X";
    return r;
}

std::string Dot1XParser::name() const { return "802.1X"; }

void register_dot1x_parser() {
    ProtocolRegistry::instance().register_parser(
        std::make_shared<Dot1XParser>()
        );
}
