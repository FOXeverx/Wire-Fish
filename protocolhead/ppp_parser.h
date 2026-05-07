#pragma once
#include "protocol_parser.h"
#include <cstdint>
#include <string>

#pragma pack(push, 1)
struct PppHeader {
    uint8_t flag;        // 帧开始标志
    uint8_t address;     // 地址字段（一般为0xFF）
    uint8_t control;     // 控制字段（一般为0x03）
    uint16_t protocol;   // 协议字段（IPv4、IPv6等）
};
#pragma pack(pop)

class PppParser : public ProtocolParser {
public:
    bool can_parse(uint16_t, uint16_t next_proto) const override;
    ParseResult parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const override;
    std::string name() const override { return "PPP"; }
};

void register_ppp_parser();
