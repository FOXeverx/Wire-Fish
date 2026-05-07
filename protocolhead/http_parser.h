#pragma once
#include "protocol_parser.h"
#include <cstdint>
#include <string>

class HttpParser : public ProtocolParser {
public:
    bool can_parse(uint16_t ethertype, uint16_t next_proto) const override;
    ParseResult parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const override;
    std::string name() const override { return "HTTP/HTTPS"; }
};

void register_http_parser();
