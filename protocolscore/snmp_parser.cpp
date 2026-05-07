#include "snmp_parser.h"
#include "protocol_registry.h"
#include <sstream>
#include <iomanip>

// 简单 ASN.1/BER 读取：读取一个 TLV 长度（不完整实现，只做快速识别）
static size_t ber_length(const uint8_t* data, size_t len, size_t& header_len) {
    if (len < 2) { header_len = 0; return 0; }
    header_len = 2; // type + first length byte
    uint8_t l = data[1];
    if ((l & 0x80) == 0) {
        // 短形式
        return l;
    }
    else {
        uint8_t num = l & 0x7F;
        if (len < 2 + num) { header_len = 0; return 0; }
        size_t val = 0;
        for (uint8_t i = 0; i < num; ++i) {
            val = (val << 8) | data[2 + i];
        }
        header_len = 2 + num;
        return val;
    }
}

bool SnmpParser::can_parse(uint16_t, uint16_t next_proto) const {
    // SNMP 常用 UDP 端口 161（请求）和 162（traps）
    return next_proto == 161 || next_proto == 162;
}

ParseResult SnmpParser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const {
    ParseResult r;
    if (len < 2) { r.text = "<SNMP too short>"; return r; }

    // 读第一个 TLV（通常是 Sequence）
    size_t hdr = 0;
    size_t body_len = ber_length(data, len, hdr);
    if (hdr == 0) {
        r.text = "<SNMP invalid BER>";
        return r;
    }

    std::ostringstream oss;
    oss << "SNMP BER TLV type=0x" << std::hex << (int)data[0] << std::dec
        << " length=" << body_len;
    r.text = oss.str();

    r.next_proto = 0;
    r.payload = nullptr;
    r.payload_len = 0;
    return r;
}

void register_snmp_parser() {
    ProtocolRegistry::instance().register_parser(std::make_shared<SnmpParser>());
}
//static bool snmp_registered = [] { register_snmp_parser(); return true; }();
