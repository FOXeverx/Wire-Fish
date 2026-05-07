#pragma once
#include <string>
#include <cstdint>
#include <cstddef>
#include <vector>

// 分层解析结果：每层返回自身文本和下一层上下文（若有）
struct ParseResult {
    std::string text;
    uint16_t next_ethertype;
    uint16_t next_proto;
    const uint8_t* payload;
    size_t payload_len;

    // 明确构造，避免未初始化的垃圾值
    ParseResult()
        : text(), next_ethertype(0), next_proto(0), payload(nullptr), payload_len(0) {
    }
};


struct ParsedPacket {
    std::string timestamp;          // 时间戳
    std::string src_ip;             // 源 IP
    std::string dst_ip;             // 目的 IP
    std::string protocol;           // 协议类型（IPv4/TCP/UDP/...）
    size_t length = 0;              // 包长度
    std::string detail_text;        // 各层解析的完整文本
    std::string raw_hex;            // 原始十六进制数据（可选）
    std::vector<uint8_t> raw_data;  // 原始数据
};

class ProtocolParser {
public:
    virtual ~ProtocolParser() = default;
    virtual bool can_parse(uint16_t ethertype, uint16_t next_proto = 0) const = 0;
    virtual ParseResult parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt = nullptr) const = 0;
    virtual std::string name() const = 0;
};
