#include "smtp_parser.h"
#include "protocol_registry.h"
#include <sstream>
#include <cstring>

bool SmtpParser::can_parse(uint16_t, uint16_t next_proto) const {
    // 常见 SMTP 端口：25, 465(SSL), 587
    return next_proto == 25 || next_proto == 465 || next_proto == 587;
}

ParseResult SmtpParser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const {
    ParseResult r;
    if (len == 0) { r.text = "<SMTP empty>"; r.next_proto = 0; return r; }

    // SMTP 文本协议，取首行
    size_t i = 0;
    while (i + 1 < len) {
        if (data[i] == '\r' && data[i + 1] == '\n') break;
        ++i;
    }
    std::string line;
    if (i + 1 < len) line.assign(reinterpret_cast<const char*>(data), i);
    else line.assign(reinterpret_cast<const char*>(data), std::min<size_t>(len, 128));

    std::ostringstream oss;
    // 邮件服务器欢迎信息通常以 "220 " 开头
    if (len >= 3 && data[0] == '2' && data[1] == '2' && data[2] == '0') {
        oss << "SMTP Banner: " << line;
    }
    else {
        oss << "SMTP: " << line;
    }
    r.text = oss.str();
    r.next_proto = 0;
    r.payload = nullptr;
    r.payload_len = 0;
    return r;
}

void register_smtp_parser() {
    ProtocolRegistry::instance().register_parser(std::make_shared<SmtpParser>());
}
//static bool smtp_registered = [] { register_smtp_parser(); return true; }();
