#pragma once
#include "protocol_parser.h"
#include <cstdint>
#include <string>

#pragma pack(push,1)
struct IPv6Header {
    uint32_t ver_tc_fl;
    uint16_t payload_len;
    uint8_t next_header;
    uint8_t hop_limit;
    uint8_t src[16];
    uint8_t dst[16];
};
#pragma pack(pop)

class IPv6Parser : public ProtocolParser {
public:
    bool can_parse(uint16_t ethertype, uint16_t) const override;
    ParseResult parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const override;
    std::string name() const override;
};
void register_ipv6_parser();
