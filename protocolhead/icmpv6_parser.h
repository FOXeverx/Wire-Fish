#pragma once
#include "protocol_parser.h"
#include <cstdint>
#include <string>

#pragma pack(push, 1)
// ICMPv6 报文头结构（RFC 4443）
struct Icmpv6Header {
    uint8_t type;       // 报文类型
    uint8_t code;       // 代码
    uint16_t checksum;  // 校验和
};
#pragma pack(pop)

class Icmpv6Parser : public ProtocolParser {
public:
    bool can_parse(uint16_t ethertype, uint16_t next_proto) const override {
        // IPv6 上层协议号 = 58 表示 ICMPv6
        return next_proto == 58;
    }

    ParseResult parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const override;
    std::string name() const override { return "ICMPv6"; }
};

void register_icmpv6_parser();
