#pragma once
#include "protocol_parser.h"
#include <string>

class Dot1XParser : public ProtocolParser {
public:
    bool can_parse(uint16_t ethertype, uint16_t next_proto = 0) const override;
    ParseResult parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const override;
    std::string name() const override;
};

void register_dot1x_parser();
