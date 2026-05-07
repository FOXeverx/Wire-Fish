#include "imap_parser.h"
#include "protocol_registry.h"
#include <sstream>
#include <cstring>

bool ImapParser::can_parse(uint16_t, uint16_t next_proto) const {
    // IMAP 常用 143 (plaintext), 993 (TLS)
    return next_proto == 143 || next_proto == 993;
}

ParseResult ImapParser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const {
    ParseResult r;
    if (len == 0) { r.text = "<IMAP empty>"; r.next_proto = 0; return r; }

    // IMAP 响应/命令是文本协议，取首行
    size_t i = 0;
    while (i + 1 < len) {
        if (data[i] == '\r' && data[i + 1] == '\n') break;
        ++i;
    }
    std::string line;
    if (i + 1 < len) line.assign(reinterpret_cast<const char*>(data), i);
    else line.assign(reinterpret_cast<const char*>(data), std::min<size_t>(len, 128));

    std::ostringstream oss;
    oss << "IMAP: " << line;
    r.text = oss.str();
    r.next_proto = 0;
    r.payload = nullptr;
    r.payload_len = 0;
    return r;
}

void register_imap_parser() {
    ProtocolRegistry::instance().register_parser(std::make_shared<ImapParser>());
}
//static bool imap_registered = [] { register_imap_parser(); return true; }();
