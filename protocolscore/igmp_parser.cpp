#include "igmp_parser.h"
#include "protocol_registry.h"
#include <sstream>
#include <iomanip>

static inline uint16_t ntohs16(uint16_t x) { return (x << 8) | (x >> 8); }

static std::string ip_str(uint32_t ip) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF);
    return buf;
}

bool IgmpParser::can_parse(uint16_t ethertype, uint16_t next_proto) const {
    return next_proto == 2; // IGMP 是协议号 2，在 IPv4 中
}

ParseResult IgmpParser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const {
    ParseResult r;
    if (len < sizeof(IgmpHeader)) {
        r.text = "<IGMP too short>";
        return r;
    }

    const IgmpHeader* igmp = reinterpret_cast<const IgmpHeader*>(data);
    uint8_t type = igmp->type;
    uint32_t group_addr = ntohl_u32(igmp->group_addr);

    std::ostringstream oss;
    oss << "IGMP Type=" << (int)type << " Group=" << ip_str(group_addr);

    if (type == 0x11) {
        oss << " (IGMP Query)";
    }
    else if (type == 0x16) {
        oss << " (IGMP Join)";
    }
    else if (type == 0x17) {
        oss << " (IGMP Leave)";
    }
    else {
        oss << " (Unknown Type)";
    }

    r.text = oss.str();

    pkt->protocol = "IGMP";

    return r;
}


void register_igmp_parser() {
    ProtocolRegistry::instance().register_parser(std::make_shared<IgmpParser>());
}

//static bool igmp_registered = [] { register_igmp_parser(); return true; }();
