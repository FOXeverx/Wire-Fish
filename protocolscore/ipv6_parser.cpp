#include "ipv6_parser.h"
#include "protocol_registry.h"
#include <sstream>
#include <iomanip>

static inline uint16_t ntohs16(uint16_t x) { return (x << 8) | (x >> 8); }

static std::string ipv6_to_str(const uint8_t* a) {
    std::ostringstream oss;
    oss << std::hex;
    for (int i = 0; i < 16; i += 2) {
        uint16_t part = (a[i] << 8) | a[i + 1];
        oss << std::setw(4) << std::setfill('0') << part;
        if (i < 14) oss << ":";
    }
    return oss.str();
}

bool IPv6Parser::can_parse(uint16_t ethertype, uint16_t) const {
    return ethertype == 0x86DD; // ETHERTYPE_IPV6
}

ParseResult IPv6Parser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const {

    auto& stats = get_global_stats();
    stats.ipv6_count.fetch_add(1, std::memory_order_relaxed);

    ParseResult r;
    if (len < sizeof(IPv6Header)) {
        r.text = "<IPv6 too short>";
        return r;
    }
    const IPv6Header* h = reinterpret_cast<const IPv6Header*>(data);
    std::ostringstream oss;

    std::string src = ipv6_to_str(h->src);
    std::string dst = ipv6_to_str(h->dst);

    oss << "IPv6 " << src << " -> " << dst
        << " next=" << (int)h->next_header << " hop=" << (int)h->hop_limit;
    r.text = oss.str();

    r.payload = data + sizeof(IPv6Header);
    r.payload_len = len - sizeof(IPv6Header);
    r.next_proto = h->next_header;

    pkt->src_ip = src;
    pkt->dst_ip = dst;

    return r;
}

std::string IPv6Parser::name() const { return "IPv6"; }

void register_ipv6_parser() {
    ProtocolRegistry::instance().register_parser(std::make_shared<IPv6Parser>());
}
//static bool ipv6_registered = [] { register_ipv6_parser(); return true; }();
