#pragma once
#include "protocol_parser.h"
#include <cstdint>
#include <string>

#pragma pack(push, 1)
struct DccpHeader {
    uint16_t source_port;
    uint16_t dest_port;
    uint8_t data_offset;
    uint8_t flags;
    uint32_t checksum;
};
#pragma pack(pop)

class DccpParser : public ProtocolParser {
public:
    bool can_parse(uint16_t ethertype, uint16_t next_proto) const override;
    ParseResult parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const override;
    std::string name() const override { return "DCCP"; }
};

void register_dccp_parser();
