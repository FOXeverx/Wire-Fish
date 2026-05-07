#include "protocol_registry.h"
#include <sstream>
#include <iomanip>
#include <mutex>
#include <iostream>

// 单例
ProtocolRegistry& ProtocolRegistry::instance() {
    static ProtocolRegistry inst;
    return inst;
}

void ProtocolRegistry::register_parser(std::shared_ptr<ProtocolParser> parser) {
    parsers_.push_back(std::move(parser));
}

static std::string indent(int depth) {
    return std::string(depth * 2, ' ');
}

// 核心递归解析：严格区分 L2 (ethertype) 和 L3/L4 (proto)
// 传入规则：
// - 当 ethertype != 0 时，表示当前要匹配 L3（例如 0x0800 表示 IPv4）或 L2 已解析完，
//   Registry 将查找能处理该 ethertype 的解析器（can_parse(ethertype,0)）
// - 当 ethertype == 0 且 proto != 0 时，表示是 L4 查找（例如 proto==6 -> TCP）
// - 当 ethertype == 0 且 proto == 0 时，表示从最外层开始（需要 L2 解析器如 Ethernet）
std::string ProtocolRegistry::parse(uint16_t ethertype, uint16_t proto,
    const uint8_t* data, size_t len,
    int depth, ParsedPacket* pkt) const {
    std::ostringstream out;

    // 1. ethertype != 0 -> L3 layer (Ethernet -> IPv4 -> TCP)
    if (ethertype != 0) {
        for (auto& p : parsers_) {
            if (!p->can_parse(ethertype, 0)) continue;  // 找到能解析 ethertype 的解析器
            ParseResult res = p->parse_layer(data, len, pkt);
            out << indent(depth) << res.text << "\n";

            if (res.payload && res.payload_len > 0) {
                // 如果解析器提供了下一层协议，递归解析下一层
                if (res.next_ethertype != 0) {
                    // L3 -> L3，继续递归
                    out << parse(res.next_ethertype, 0, res.payload, res.payload_len, depth + 1, pkt);
                }
                else if (res.next_proto != 0) {
                    // L3 -> L4，递归到下一个协议
                    out << parse(0, res.next_proto, res.payload, res.payload_len, depth + 1, pkt);
                }
            }
            return out.str();
        }
    }

    // 2. ethertype == 0 && proto != 0 -> L4 layer (TCP/UDP)
    else if (proto != 0) {
        for (auto& p : parsers_) {
            if (!p->can_parse(0, proto)) continue;  // 找到能解析 proto 的解析器
            ParseResult res = p->parse_layer(data, len, pkt);
            out << indent(depth) << res.text << "\n";

            if (res.payload && res.payload_len > 0) {
                // 如果解析器提供了下一层协议，递归解析下一层
                if (res.next_proto != 0) {
                    // L4 -> L5（如 HTTP、DNS 等）
                    out << parse(0, res.next_proto, res.payload, res.payload_len, depth + 1, pkt);
                }
                else if (res.next_ethertype != 0) {
                    // L4 -> L3（如 IPv4 -> TCP）
                    out << parse(res.next_ethertype, 0, res.payload, res.payload_len, depth + 1, pkt);
                }
            }
            return out.str();
        }
    }

    // 3. ethertype == 0 && proto == 0 -> L2 layer (Ethernet/WiFi)
    else {
        for (auto& p : parsers_) {
            if (!p->can_parse(0, 0)) continue;  // 找到能解析 L2 的解析器
            ParseResult res = p->parse_layer(data, len, pkt);
            out << indent(depth) << res.text << "\n";

            if (res.payload && res.payload_len > 0) {
                // 如果解析器提供了下一层协议，递归解析下一层
                if (res.next_ethertype != 0) {
                    // L2 -> L3，继续递归
                    out << parse(res.next_ethertype, 0, res.payload, res.payload_len, depth + 1, pkt);
                }
                else if (res.next_proto != 0) {
                    // L2 -> L4（例如 WiFi -> IP -> TCP）
                    out << parse(0, res.next_proto, res.payload, res.payload_len, depth + 1, pkt);
                }
            }
            return out.str();
        }
    }

    // 没有找到适合的解析器
    out << indent(depth) << "<Unrecognized protocol>\n";
    return out.str();
}

ProtocolStats& get_global_stats() {
    static ProtocolStats stats;
    return stats;
}

