#include "ftp_parser.h"
#include "protocol_registry.h"
#include <sstream>
#include <cstring>

bool FtpParser::can_parse(uint16_t, uint16_t next_proto) const {
    // 控制端口 21，数据端口通常 20（主动模式）
    return next_proto == 21 || next_proto == 20;
}

ParseResult FtpParser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const {
    ParseResult r;
    // FTP 协议文本为 ASCII 命令/响应，以 CRLF 结尾
    if (len == 0) {
        r.text = "<FTP empty>";
    }
    else {
        // 取首行
        size_t i = 0;
        while (i + 1 < len) {
            if (data[i] == '\r' && data[i + 1] == '\n') break;
            ++i;
        }
        std::string line;
        if (i + 1 < len) line.assign(reinterpret_cast<const char*>(data), i);
        else line.assign(reinterpret_cast<const char*>(data), std::min<size_t>(len, 128));
        std::ostringstream oss;
        oss << "FTP: " << line;
        r.text = oss.str();
    }
    r.next_proto = 0;
    r.payload = nullptr;
    r.payload_len = 0;
    return r;
}

void register_ftp_parser() {
    ProtocolRegistry::instance().register_parser(std::make_shared<FtpParser>());
}
//static bool ftp_registered = [] { register_ftp_parser(); return true; }();
