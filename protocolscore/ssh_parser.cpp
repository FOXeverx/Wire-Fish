#include "ssh_parser.h"
#include "protocol_registry.h"
#include <sstream>
#include <cstring>

bool SshParser::can_parse(uint16_t, uint16_t next_proto) const {
    // SSH 常用端口 22
    return next_proto == 22;
}

ParseResult SshParser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const {
    ParseResult r;
    // SSH 协议在明文握手阶段会传输 banner：以 "SSH-" 开头
    if (len >= 4 && std::memcmp(data, "SSH-", 4) == 0) {
        // 找首行
        size_t i = 0;
        while (i + 1 < len) {
            if (data[i] == '\r' && data[i + 1] == '\n') break;
            ++i;
        }
        std::string line;
        if (i + 1 < len) line.assign(reinterpret_cast<const char*>(data), i);
        else line.assign(reinterpret_cast<const char*>(data), std::min<size_t>(len, 128));
        std::ostringstream oss;
        oss << "SSH Banner: " << line;
        r.text = oss.str();
    }
    else {
        // 若是加密后的数据无法解析，只给出标识
        r.text = "<SSH encrypted or non-banner data>";
    }
    r.next_proto = 0;
    r.payload = nullptr;
    r.payload_len = 0;
    return r;
}

void register_ssh_parser() {
    ProtocolRegistry::instance().register_parser(std::make_shared<SshParser>());
}
//static bool ssh_registered = [] { register_ssh_parser(); return true; }();
