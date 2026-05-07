#pragma once
#include "protocol_parser.h"
#include <cstdint>
#include <string>

#pragma pack(push, 1)
struct SctpHeader {
    uint16_t source_port;
    uint16_t dest_port;
    uint32_t verification_tag;
    uint32_t checksum;
};
#pragma pack(pop)

class SctpParser : public ProtocolParser {
public:
    bool can_parse(uint16_t ethertype, uint16_t next_proto) const override;
    ParseResult parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const override;
    std::string name() const override { return "SCTP"; }
};

void register_sctp_parser();
