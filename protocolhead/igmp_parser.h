#pragma once
#include "protocol_parser.h"
#include <cstdint>
#include <string>

#pragma pack(push, 1)
struct IgmpHeader {
    uint8_t type;         // IGMP 类型
    uint8_t max_resp_time; // 最大响应时间
    uint16_t checksum;    // 校验和
    uint32_t group_addr;  // 多播组地址
};
#pragma pack(pop)

class IgmpParser : public ProtocolParser {
public:
    bool can_parse(uint16_t ethertype, uint16_t next_proto) const override;
    ParseResult parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const override;
    std::string name() const override { return "IGMP"; }
};

void register_igmp_parser();
