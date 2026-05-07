#pragma once
#include "protocol_parser.h"
#include <cstdint>
#include <string>

#pragma pack(push,1)
struct SnmpHeader {
    // SNMP 是基于 ASN.1/BER 的协议，报文没有固定长度头，这里不强制定义完整结构
    // 解析时我们做简单的 ASN.1/BER 解析：读取第一个 TLV
    uint8_t dummy;
};
#pragma pack(pop)

class SnmpParser : public ProtocolParser {
public:
    bool can_parse(uint16_t ethertype, uint16_t next_proto) const override;
    ParseResult parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const override;
    std::string name() const override { return "SNMP"; }
};

void register_snmp_parser();
