#include "icmpv6_parser.h"
#include "protocol_registry.h"
#include <sstream>
#include <iomanip>

// 字节序辅助函数
static inline uint16_t ntohs16(uint16_t x) { return (x << 8) | (x >> 8); }

ParseResult Icmpv6Parser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const {
    ParseResult r;

    // 数据长度检查
    if (len < sizeof(Icmpv6Header)) {
        r.text = "<ICMPv6 too short>";
        return r;
    }

    const Icmpv6Header* icmp6 = reinterpret_cast<const Icmpv6Header*>(data);

    std::ostringstream oss;
    oss << "ICMPv6 type=" << static_cast<int>(icmp6->type)
        << " code=" << static_cast<int>(icmp6->code)
        << " checksum=0x" << std::hex << std::setw(4)
        << std::setfill('0') << ntohs16(icmp6->checksum);

    r.text = oss.str();

    // 更新全局统计
    auto& stats = get_global_stats();
    stats.icmp_count.fetch_add(1, std::memory_order_relaxed);

    // 填充输出包信息
    if (pkt) {
        pkt->protocol = "ICMPv6";
    }

    // 没有进一步的下一层协议
    r.next_ethertype = 0;
    r.next_proto = 0;
    r.payload = nullptr;
    r.payload_len = 0;

    return r;
}

void register_icmpv6_parser() {
    ProtocolRegistry::instance().register_parser(std::make_shared<Icmpv6Parser>());
}

// 手动注册时调用（不要自动注册 lambda）
