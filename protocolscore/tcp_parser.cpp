#include "tcp_parser.h"
#include "protocol_registry.h"
#include <sstream>
#include <iomanip>

static inline uint16_t ntohs16(uint16_t x) { return (x << 8) | (x >> 8); }
static inline uint32_t ntohl32(uint32_t x) {
    return ((x & 0x000000FFU) << 24) |
        ((x & 0x0000FF00U) << 8) |
        ((x & 0x00FF0000U) >> 8) |
        ((x & 0xFF000000U) >> 24);
}

bool TcpParser::can_parse(uint16_t, uint16_t next_proto) const {
    return next_proto == 6; // IPv4 协议号 6 表示 TCP
}

ParseResult TcpParser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const {

    auto& stats = get_global_stats();
    stats.tcp_count.fetch_add(1, std::memory_order_relaxed);

    ParseResult r;
    if (len < sizeof(TcpHeader)) {
        r.text = "<TCP too short>";
        return r;
    }

    const TcpHeader* tcp = reinterpret_cast<const TcpHeader*>(data);
    uint16_t src_port = ntohs16(tcp->src_port);
    uint16_t dst_port = ntohs16(tcp->dst_port);
    uint8_t data_offset = (tcp->data_offset >> 4) * 4;

    std::ostringstream oss;
    oss << "TCP " << src_port << " -> " << dst_port
        << " seq=" << ntohl32(tcp->seq)
        << " ack=" << ntohl32(tcp->ack)
        << " flags=0x" << std::hex << std::setw(2)
        << (int)tcp->flags << std::dec;

    r.text = oss.str();

    if (len > data_offset) {
        r.payload = data + data_offset;
        r.payload_len = len - data_offset;
    }
    else {
        r.payload = nullptr;
        r.payload_len = 0;
    }

    uint16_t app_port = dst_port ? dst_port : src_port;
    r.next_proto = app_port;

    r.next_ethertype = 0;

    pkt->protocol = "TCP";

    return r;
}

std::string TcpParser::name() const { return "TCP"; }

void register_tcp_parser() {
    ProtocolRegistry::instance().register_parser(std::make_shared<TcpParser>());
}
//static bool tcp_registered = [] { register_tcp_parser(); return true; }();
