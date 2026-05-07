#pragma once
#include "protocol_parser.h"
#include <cstdint>
#include <string>

#pragma pack(push,1)
struct UdpHeader {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
};
#pragma pack(pop)

class UdpParser : public ProtocolParser {
public:
    bool can_parse(uint16_t, uint16_t next_proto) const override;
    ParseResult parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const override;
    std::string name() const override;
};

void register_udp_parser();
