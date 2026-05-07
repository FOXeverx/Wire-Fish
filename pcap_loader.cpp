#include "pcap_loader.h"
#include "parser.h"
#include <pcap.h>
#include <sstream>
#include <iomanip>
#include <ctime>
#include <iostream>

std::vector<ParsedPacket> load_pcap_file(const std::string &filename)
{
    std::vector<ParsedPacket> out;

    char errbuf[PCAP_ERRBUF_SIZE] = { 0 };
    pcap_t* handle = pcap_open_offline(filename.c_str(), errbuf);
    if (!handle) {
        std::cerr << "load_pcap_file: cannot open: " << errbuf << "\n";
        return out;
    }

    // 初始化解析器（可重复）
    init_all_parsers();

    struct pcap_pkthdr* header;
    const u_char* data;

    while (true) {
        int r = pcap_next_ex(handle, &header, &data);
        if (r != 1) break; // -1 错误, -2 EOF

        ParsedPacket pkt;
        pkt.length = header->len;

        // -------- 生成时间戳 --------
        {
            std::tm tm{};
            time_t sec = header->ts.tv_sec;
#ifdef _WIN32
            localtime_s(&tm, &sec);
#else
            localtime_r(&sec, &tm);
#endif
            int ms = header->ts.tv_usec / 1000;

            char buf[64];
            snprintf(buf, sizeof(buf),
                     "%04d-%02d-%02d %02d:%02d:%02d.%03d",
                     tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                     tm.tm_hour, tm.tm_min, tm.tm_sec, ms);

            pkt.timestamp = buf;
        }

        // -------- 调用全局解析器 --------
        std::string detail = ProtocolRegistry::instance().parse(
            0, 0, data, header->caplen, 0, &pkt
            );
        pkt.detail_text = detail;

        // -------- 生成 HEX --------
        {
            std::ostringstream oss;
            oss << std::hex << std::setfill('0');

            size_t limit = std::min<size_t>(header->caplen, 2048);
            for (size_t i = 0; i < limit; ++i) {
                oss << std::setw(2) << (int)data[i];
                if (i % 16 == 15) oss << "\n";
                else oss << " ";
            }
            pkt.raw_hex = oss.str();
        }

        out.push_back(std::move(pkt));
    }

    pcap_close(handle);
    return out;
}
