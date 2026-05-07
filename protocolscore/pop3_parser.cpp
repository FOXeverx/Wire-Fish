#include "pop3_parser.h"
#include "protocol_registry.h"
#include <sstream>
#include <cstring>

bool Pop3Parser::can_parse(uint16_t, uint16_t next_proto) const {
    // POP3 常用端口：110 (plaintext), 995 (TLS)
    return next_proto == 110 || next_proto == 995;
}

ParseResult Pop3Parser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const {
    ParseResult r;
    if (len == 0) { r.text = "<POP3 empty>"; r.next_proto = 0; return r; }

    // 服务器欢迎通常以 +OK 开头
    size_t i = 0;
    while (i + 1 < len) {
        if (data[i] == '\r' && data[i + 1] == '\n') break;
        ++i;
    }
    std::string line;
    if (i + 1 < len) line.assign(reinterpret_cast<const char*>(data), i);
    else line.assign(reinterpret_cast<const char*>(data), std::min<size_t>(len, 128));

    std::ostringstream oss;
    oss << "POP3: " << line;
    r.text = oss.str();
    r.next_proto = 0;
    r.payload = nullptr;
    r.payload_len = 0;
    return r;
}

void register_pop3_parser() {
    ProtocolRegistry::instance().register_parser(std::make_shared<Pop3Parser>());
}
//static bool pop3_registered = [] { register_pop3_parser(); return true; }();
