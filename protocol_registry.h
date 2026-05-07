#pragma once
#include "protocol_parser.h"
#include <vector>
#include <memory>
#include <string>
#include <atomic>

// ------------------------
// 小型跨平台字节序辅助函数
// ------------------------
static inline uint16_t ntohs_u16(uint16_t x) {
    return static_cast<uint16_t>((x << 8) | (x >> 8));
}
static inline uint16_t htons_u16(uint16_t x) {
    return ntohs_u16(x);
}
static inline uint32_t ntohl_u32(uint32_t x) {
    return ((x & 0x000000FFu) << 24) |
        ((x & 0x0000FF00u) << 8) |
        ((x & 0x00FF0000u) >> 8) |
        ((x & 0xFF000000u) >> 24);
}
static inline uint32_t htonl_u32(uint32_t x) {
    return ntohl_u32(x);
}

class ProtocolRegistry {
public:
    static ProtocolRegistry& instance();

    void register_parser(std::shared_ptr<ProtocolParser> parser);

    // 递归解析入口：从 ethertype/proto + 数据开始，depth 用于缩进
    std::string parse(uint16_t ethertype, uint16_t proto,
        const uint8_t* data, size_t len,
        int depth = 0, ParsedPacket* pkt = nullptr) const;

private:
    std::vector<std::shared_ptr<ProtocolParser>> parsers_;
};

struct ProtocolStats {
    std::atomic<size_t> ipv4_count{ 0 };
    std::atomic<size_t> ipv6_count{ 0 };
    std::atomic<size_t> udp_count{ 0 };
    std::atomic<size_t> tcp_count{ 0 };
    std::atomic<size_t> dns_count{ 0 };
    std::atomic<size_t> icmp_count{ 0 };
    std::atomic<size_t> arp_count{ 0 };
    // 可继续添加其他协议统计
};

// 单例访问接口
extern ProtocolStats& get_global_stats();
