#include "icmp_parser.h"
#include "protocol_registry.h"
#include <sstream>

/// 判断是否是 ICMP 协议（IPv4 协议号 1）
bool IcmpParser::can_parse(uint16_t, uint16_t next_proto) const {
    return next_proto == 1; // ICMP (IPv4)
}

/// 解析 ICMP 报文
ParseResult IcmpParser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const {

    auto& stats = get_global_stats();
    stats.icmp_count.fetch_add(1, std::memory_order_relaxed);

    ParseResult r;

    // 检查长度是否足够
    if (len < sizeof(IcmpHeader)) {
        r.text = "<ICMP 报文长度不足>";
        return r;
    }

    // 解析 ICMP 报头
    const IcmpHeader* icmp = reinterpret_cast<const IcmpHeader*>(data);

    std::ostringstream oss;
    oss << "ICMP type=" << static_cast<int>(icmp->type)
        << " code=" << static_cast<int>(icmp->code);
    r.text = oss.str();

    // 没有更下一层，显式清零
    r.next_ethertype = 0;
    r.next_proto = 0;
    r.payload = nullptr;
    r.payload_len = 0;

    pkt->protocol = "ICMP";

    return r;
}

/// 返回协议名称
std::string IcmpParser::name() const { return "ICMP"; }

/// 注册到协议解析器系统
void register_icmp_parser() {
    ProtocolRegistry::instance().register_parser(std::make_shared<IcmpParser>());
}

// 程序加载时自动注册
//static bool icmp_registered = [] {register_icmp_parser(); return true; }();
