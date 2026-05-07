#include "dccp_parser.h"
#include "protocol_registry.h"
#include <sstream>

static inline uint16_t ntohs16(uint16_t x) { return (x << 8) | (x >> 8); }
static inline uint32_t ntohl32(uint32_t x) {
    return ((x & 0x000000FFu) << 24) |
        ((x & 0x0000FF00u) << 8) |
        ((x & 0x00FF0000u) >> 8) |
        ((x & 0xFF000000u) >> 24);
}

bool DccpParser::can_parse(uint16_t ethertype, uint16_t next_proto) const {
    return next_proto == 33;  // DCCP 的协议号是 33
}

ParseResult DccpParser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const {
    ParseResult r;
    if (len < sizeof(DccpHeader)) {
        r.text = "<DCCP too short>";
        return r;
    }

    const DccpHeader* dccp = reinterpret_cast<const DccpHeader*>(data);
    uint16_t source_port = ntohs16(dccp->source_port);
    uint16_t dest_port = ntohs16(dccp->dest_port);
    uint8_t flags = dccp->flags;

    std::ostringstream oss;
    oss << "DCCP SrcPort=" << source_port << " DstPort=" << dest_port
        << " Flags=" << (int)flags;

    pkt->protocol = "DCCP";

    r.text = oss.str();
    return r;
}

void register_dccp_parser() {
    ProtocolRegistry::instance().register_parser(std::make_shared<DccpParser>());
}

//static bool dccp_registered = [] { register_dccp_parser(); return true; }();
