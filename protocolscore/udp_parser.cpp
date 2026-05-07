#include "udp_parser.h"
#include "protocol_registry.h"
#include <sstream>

static inline uint16_t ntohs16(uint16_t x) { return (x << 8) | (x >> 8); }

bool UdpParser::can_parse(uint16_t, uint16_t next_proto) const {
    return next_proto == 17; // IPv4 协议号 17 表示 UDP
}

ParseResult UdpParser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const {

    auto& stats = get_global_stats();
    stats.udp_count.fetch_add(1, std::memory_order_relaxed);

    ParseResult r;
    if (len < sizeof(UdpHeader)) {
        r.text = "<UDP too short>";
        return r;
    }

    const UdpHeader* udp = reinterpret_cast<const UdpHeader*>(data);
    uint16_t src_port = ntohs16(udp->src_port);
    uint16_t dst_port = ntohs16(udp->dst_port);
    uint16_t total_len = ntohs16(udp->length);

    std::ostringstream oss;
    oss << "UDP " << src_port << " -> " << dst_port
        << " len=" << total_len;
    r.text = oss.str();

    // payload
    if (len > sizeof(UdpHeader)) {
        r.payload = data + sizeof(UdpHeader);
        r.payload_len = len - sizeof(UdpHeader);
    }
    else {
        r.payload = nullptr;
        r.payload_len = 0;
    }

    // 把目标端口直接传给解析器注册系统
    uint16_t app_port = dst_port ? dst_port : src_port;
    r.next_proto = app_port;

    r.next_ethertype = 0;


    pkt->protocol = "UDP";

    return r;
}

std::string UdpParser::name() const { return "UDP"; }

void register_udp_parser() {
    ProtocolRegistry::instance().register_parser(std::make_shared<UdpParser>());
}
//static bool udp_registered = [] { register_udp_parser(); return true; }();
