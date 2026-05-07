#pragma once
#include "protocol_parser.h"
#include <cstdint>
#include <string>

#pragma pack(push,1)
struct IPv4Header {
    uint8_t ihl_version;
    uint8_t tos;
    uint16_t total_length;
    uint16_t identification;
    uint16_t flags_offset;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t checksum;
    uint32_t src_addr;
    uint32_t dst_addr;
};
#pragma pack(pop)

std::string ipv4_to_str(uint32_t addr_net);

class IPv4Parser : public ProtocolParser {
public:
    bool can_parse(uint16_t ethertype, uint16_t next_proto = 0) const override;
    ParseResult parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const override;
    std::string name() const override;
};
void register_ipv4_parser();
