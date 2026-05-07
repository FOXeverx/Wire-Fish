#pragma once
#include "protocol_parser.h"
#include <cstdint>
#include <string>

#pragma pack(push,1)
struct TcpHeader {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t data_offset; // 高4位为头部长度
    uint8_t flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent_ptr;
};
#pragma pack(pop)

class TcpParser : public ProtocolParser {
public:
    bool can_parse(uint16_t, uint16_t next_proto) const override;
    ParseResult parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const override;
    std::string name() const override;
};

void register_tcp_parser();
