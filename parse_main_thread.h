#pragma once
#include "protocol_parser.h"
#include "protocol_registry.h"
#include <sstream>
#include <iomanip>
#include <pcap.h>

inline void parse_raw_in_main_thread(ParsedPacket &pkt)
{
    if (pkt.raw_data.empty()) {
        pkt.detail_text = "<no raw data>";
        return;
    }

    const uint8_t* data = pkt.raw_data.data();
    size_t caplen = pkt.raw_data.size();

    // 调用你现有的解析器
    std::string txt = ProtocolRegistry::instance().parse(
        0, 0, data, caplen, 0, &pkt
        );
    pkt.detail_text = txt;

    // raw_hex（限制长度，避免 UI 卡顿）
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    size_t limit = (caplen > 4096) ? 4096 : caplen;
    for (size_t i = 0; i < limit; ++i) {
        oss << std::setw(2) << (int)data[i];
        if (i % 16 == 15) oss << "\n";
        else oss << " ";
    }
    if (limit < caplen)
        oss << "\n... (" << (caplen - limit) << " bytes omitted)";
    pkt.raw_hex = oss.str();
}
