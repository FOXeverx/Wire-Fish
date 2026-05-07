#pragma once
#include "protocol_parser.h"
#include <string>
#include <cstdint>

#pragma pack(push,1)
struct DnsHeader {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
};
#pragma pack(pop)

class DnsParser : public ProtocolParser {
public:
    bool can_parse(uint16_t, uint16_t next_proto) const override;
    ParseResult parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const override;
    std::string name() const override;
};
void register_dns_parser();
