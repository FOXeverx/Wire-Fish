#include "ppp_parser.h"
#include "protocol_registry.h"
#include <sstream>

bool PppParser::can_parse(uint16_t ethertype, uint16_t next_proto) const {
    // PPP 协议类型是 0xC0XX，常见的例如 IPv4 协议是 0x8021
    return (ethertype == 0 && next_proto == 0);  // 因为 PPP 一般处理整个帧，下一层协议由协议字段指定
}

ParseResult PppParser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const {
    ParseResult r;
    if (len < sizeof(PppHeader)) {
        r.text = "<PPP too short>";
        return r;
    }

    const PppHeader* ppp = reinterpret_cast<const PppHeader*>(data);
    uint16_t protocol = ntohs_u16(ppp->protocol);

    std::ostringstream oss;
    oss << "PPP protocol=0x" << std::hex << protocol << std::dec;
    r.text = oss.str();

    // 设置下一层的协议类型
    r.next_proto = protocol;
    r.next_ethertype = 0;  // PPP 不使用以太网类型
    r.payload = data + sizeof(PppHeader);
    r.payload_len = len - sizeof(PppHeader);

    return r;
}

void register_ppp_parser() {
    ProtocolRegistry::instance().register_parser(std::make_shared<PppParser>());
}

//static bool ppp_registered = [] { register_ppp_parser(); return true; }();
