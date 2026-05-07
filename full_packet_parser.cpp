#include "full_packet_parser.h"
#include "protocol_registry.h"
#include <iostream>
#include <sstream>
#include <iomanip>

bool full_parse_packet(const uint8_t* data,
                       size_t len,
                       ParsedPacket& out)
{
    out.raw_data.assign(data, data + len);

    ParsedPacket pkt;
    pkt.raw_data = out.raw_data;

    // 调用 ProtocolRegistry 完整解析器
    std::string detail = ProtocolRegistry::instance().parse(
        0, 0, data, len, 0, &pkt
        );

    out.detail_text = detail;
    out.raw_hex = "";

    // 生成 hex（最多 2048）
    {
        std::ostringstream oss;
        oss << std::hex << std::setfill('0');
        size_t limit = std::min<size_t>(len, 2048);

        for (size_t i = 0; i < limit; ++i) {
            oss << std::setw(2) << (int)data[i];
            if (i % 16 == 15) oss << "\n";
            else oss << " ";
        }

        out.raw_hex = oss.str();
    }

    // 完整解析器可更新 src/dst/protocol
    out.src_ip = pkt.src_ip;
    out.dst_ip = pkt.dst_ip;
    out.protocol = pkt.protocol;

    return true;
}
