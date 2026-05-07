#pragma once
#include "protocol_parser.h"
#include <cstdint>
#include <string>

#pragma pack(push, 1)
struct EthernetHeader {
    uint8_t dst[6];
    uint8_t src[6];
    uint16_t ethertype;
};
#pragma pack(pop)

class EthernetParser : public ProtocolParser {
public:
    bool can_parse(uint16_t ethertype, uint16_t next_proto) const override;
    ParseResult parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const override;
    std::string name() const override { return "Ethernet"; }
};

void register_ethernet_parser();
