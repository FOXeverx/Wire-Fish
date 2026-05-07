#include "http_parser.h"
#include "protocol_registry.h"
#include <sstream>
#include <cstring>

// 简单判断字符串前缀（安全）
static bool starts_with(const uint8_t* data, size_t len, const char* prefix) {
    size_t p = std::strlen(prefix);
    if (len < p) return false;
    return std::memcmp(data, prefix, p) == 0;
}

bool HttpParser::can_parse(uint16_t, uint16_t next_proto) const {
    // 常见 HTTP/HTTPS 端口：80、8080、8000、443（443 为 HTTPS）
    return next_proto == 80 || next_proto == 8080 || next_proto == 8000 || next_proto == 443;
}

ParseResult HttpParser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const {
    ParseResult r;
    // 若是 TLS 客户端 Hello (HTTPS)：第一个字节为 0x16 (Handshake) 且后续版本常见为 0x0301/0x0303
    if (len >= 1 && data[0] == 0x16) {
        std::ostringstream oss;
        oss << "TLS Handshake (likely HTTPS)";
        r.text = oss.str();
        // TLS 不会继续用端口决定应用层解析（可认为终点）
        r.next_proto = 0;
        r.payload = nullptr;
        r.payload_len = 0;
        return r;
    }

    // 解析 HTTP 请求/响应首行（尽量不越界）
    if (len > 0) {
        // 查找首行结束
        size_t i = 0;
        while (i + 1 < len) {
            if (data[i] == '\r' && data[i + 1] == '\n') break;
            ++i;
        }
        std::string line;
        if (i + 1 < len) line.assign(reinterpret_cast<const char*>(data), i);
        else line.assign(reinterpret_cast<const char*>(data), std::min<size_t>(len, 128));

        std::ostringstream oss;
        // 判断是否为请求行（以 GET/POST/PUT/DELETE/HEAD/OPTIONS/PATCH 开头）
        if (starts_with(data, len, "GET ") || starts_with(data, len, "POST ") ||
            starts_with(data, len, "PUT ") || starts_with(data, len, "DELETE ") ||
            starts_with(data, len, "HEAD ") || starts_with(data, len, "OPTIONS ") ||
            starts_with(data, len, "PATCH ")) {
            oss << "HTTP Request: " << line;
        }
        else if (starts_with(data, len, "HTTP/")) {
            oss << "HTTP Response: " << line;
        }
        else {
            // 不是典型首行时输出前 64 字节的可见文本（如果有）
            std::string snippet;
            size_t snip_len = std::min<size_t>(len, 64);
            for (size_t k = 0; k < snip_len; ++k) {
                char c = static_cast<char>(data[k]);
                if (c >= 32 && c <= 126) snippet.push_back(c);
                else snippet.push_back('.');
            }
            oss << "HTTP? (snippet): " << snippet;
        }
        r.text = oss.str();

        // HTTP 有可能继续解析（例如后续解析 Cookie/Host），但作为示例，我们在应用层停止递归
        r.next_proto = 0;
        r.payload = nullptr;
        r.payload_len = 0;
        return r;
    }

    r.text = "<HTTP empty>";
    r.next_proto = 0;
    r.payload = nullptr;
    r.payload_len = 0;
    return r;
}

void register_http_parser() {
    ProtocolRegistry::instance().register_parser(std::make_shared<HttpParser>());
}
//static bool http_registered = [] { register_http_parser(); return true; }();
