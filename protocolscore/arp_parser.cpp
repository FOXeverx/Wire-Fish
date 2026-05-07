#include "arp_parser.h"
#include "protocol_registry.h"
#include <sstream>
#include <iomanip>

static inline uint16_t ntohs16(uint16_t x) { return (x << 8) | (x >> 8); }

static std::string mac_str(const uint8_t* mac) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (int i = 0; i < 6; ++i) {
        if (i) oss << ":";
        oss << std::setw(2) << (int)mac[i];
    }
    return oss.str();
}

static std::string ip_str(const uint8_t* ip) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    return buf;
}

bool ArpParser::can_parse(uint16_t ethertype, uint16_t next_proto) const {
    return ethertype == 0x0806; // ETHERTYPE_ARP
}

ParseResult ArpParser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const {

    auto& stats = get_global_stats();
    stats.arp_count.fetch_add(1, std::memory_order_relaxed);

    ParseResult r;
    if (len < sizeof(ArpHeader)) {
        r.text = "<ARP too short>";
        return r;
    }
    const ArpHeader* a = reinterpret_cast<const ArpHeader*>(data);
    uint16_t op = ntohs16(a->oper);

    std::ostringstream oss;

    // 判断是 ARP 请求、ARP 回复还是其他类型
    if (op == 1) {
        oss << "ARP Request";
    }
    else if (op == 2) {
        oss << "ARP Reply";
    }
    else if (op == 3) {
        oss << "RARP Request";  
    }
    else {
        oss << "Op=" << std::to_string(op);
    }

    oss << " " << ip_str(a->spa) << " (" << mac_str(a->sha)
        << ") -> " << ip_str(a->tpa) << " (" << mac_str(a->tha) << ")";

    pkt->protocol = "ARP";
    pkt->src_ip = ip_str(a->spa);
    pkt->dst_ip = ip_str(a->tpa);

    r.text = oss.str();
    return r;
}

std::string ArpParser::name() const { return "ARP/RARP"; }

void register_arp_parser() {
    ProtocolRegistry::instance().register_parser(std::make_shared<ArpParser>());
}

//static bool arp_registered = [] { register_arp_parser(); return true; }();
