#include "dns_parser.h"
#include "protocol_registry.h"
#include <sstream>

static inline uint16_t ntohs16(uint16_t x) { return (x << 8) | (x >> 8); }

bool DnsParser::can_parse(uint16_t, uint16_t next_proto) const {
    // DNS over UDP (port 53) or TCP(53)，此处由 UDP/TCP 设置 next_proto=0 并传递
    return next_proto == 0x35; // 简化写法：标识端口号53
}

ParseResult DnsParser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const {

    auto& stats = get_global_stats();
    stats.dns_count.fetch_add(1, std::memory_order_relaxed);

    ParseResult r;
    if (len < sizeof(DnsHeader)) {
        r.text = "<DNS too short>";
        return r;
    }
    const DnsHeader* dns = reinterpret_cast<const DnsHeader*>(data);
    uint16_t qd = ntohs16(dns->qdcount);
    uint16_t an = ntohs16(dns->ancount);
    std::ostringstream oss;
    oss << "DNS q=" << qd << " ans=" << an;
    r.text = oss.str();

    pkt->protocol = "DNS";

    return r;
}

std::string DnsParser::name() const { return "DNS"; }

void register_dns_parser() {
    ProtocolRegistry::instance().register_parser(std::make_shared<DnsParser>());
}
//static bool dns_registered = [] { register_dns_parser(); return true; }();
