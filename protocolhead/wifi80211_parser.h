#pragma once
#include "protocol_parser.h"
#include <cstdint>
#include <string>

#pragma pack(push,1)
struct WifiHeader {
    uint16_t frame_ctrl;
    uint16_t duration;
    uint8_t addr1[6];
    uint8_t addr2[6];
    uint8_t addr3[6];
};
#pragma pack(pop)

class WifiParser : public ProtocolParser {
public:
    bool can_parse(uint16_t ethertype, uint16_t) const override;
    ParseResult parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const override;
    std::string name() const override;
};
void register_wifi_parser();
