#pragma once
#include "protocol_parser.h"
#include <cstdint>
#include <string>

class Pop3Parser : public ProtocolParser {
public:
    bool can_parse(uint16_t ethertype, uint16_t next_proto) const override;
    ParseResult parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const override;
    std::string name() const override { return "POP3"; }
};

void register_pop3_parser();
