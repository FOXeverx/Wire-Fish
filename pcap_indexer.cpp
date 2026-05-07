#include "pcap_indexer.h"
#include "fast_summary_parser.h"
#include "protocol_registry.h"
#include "parser.h"

#include <pcap.h>
#include <cstdio>
#include <mutex>
#include <vector>
#include <sstream>
#include <iomanip>
#include <QDebug>

//索引
struct IndexEntry {
    std::string filename;
    uint64_t offset;             // ★ 关键：包头偏移（从文件开始）
    uint32_t caplen;             // caplen
    uint64_t pktno;              // 顺序编号
    ParsedPacket summary;        // summary（快速解析）
};

static std::vector<IndexEntry> g_idx;
static std::mutex g_mtx;

static std::string fmt_ts(const struct pcap_pkthdr *h)
{
    std::tm tm{};
    time_t sec = h->ts.tv_sec;
#ifdef _WIN32
    localtime_s(&tm, &sec);
#else
    localtime_r(&sec, &tm);
#endif

    char buf[64];
    snprintf(buf, sizeof(buf),
             "%04d-%02d-%02d %02d:%02d:%02d.%03d",
             tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
             tm.tm_hour, tm.tm_min, tm.tm_sec,
             h->ts.tv_usec / 1000);
    return buf;
}

std::vector<ParsedPacket> load_pcap_indexed(const std::string &filename)
{
    std::vector<ParsedPacket> result;

    if (!pcap_indexer_build(filename)) {
        return result;
    }

    size_t count = pcap_indexer_count();
    result.reserve(count);

    for (size_t i = 0; i < count; ++i) {
        ParsedPacket pkt;
        if (pcap_indexer_get_summary(i, pkt)) {
            result.push_back(pkt);
        }
    }

    return result;
}

size_t pcap_indexer_count()
{
    std::lock_guard<std::mutex> lk(g_mtx);
    return g_idx.size();
}


/******************************************************************************************
 * 1) 构建索引（真正正确的方式：使用 FILE* + offset）
 ******************************************************************************************/
bool pcap_indexer_build(const std::string &filename)
{
    qDebug() << "pcap_indexer_build start";

    std::lock_guard<std::mutex> lk(g_mtx);
    g_idx.clear();

    FILE *fp = fopen(filename.c_str(), "rb");
    if (!fp) {
        qDebug() << "Failed to open file:" << filename.c_str();
        return false;
    }

    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    pcap_t *pcap = pcap_open_offline(filename.c_str(), errbuf);
    if (!pcap) {
        qDebug() << "pcap_open_offline failed:" << errbuf;
        fclose(fp);
        return false;
    }

    // 先跳过全局头（24 bytes）
    fseek(fp, 24, SEEK_SET);

    struct pcap_pkthdr *hdr = nullptr;
    const u_char *data = nullptr;

    uint64_t pktno = 0;

    while (true) {
        uint64_t offset = ftell(fp);   // ★ 包头绝对偏移

        int r = pcap_next_ex(pcap, &hdr, &data);
        if (r != 1) break;

        // 读取 hdr + raw data（手动移动 FILE*）
        // hdr 已经被 pcap_next_ex 读过，但 FILE* 也必须前移
        fseek(fp, sizeof(struct pcap_pkthdr) + hdr->caplen, SEEK_CUR);

        // -------- 填写 summary --------
        IndexEntry e;
        e.filename = filename;
        e.offset   = offset;
        e.caplen   = hdr->caplen;
        e.pktno    = pktno;

        ParsedPacket pkt;
        pkt.timestamp = fmt_ts(hdr);
        pkt.length    = hdr->len;

        // 快速 summary（只到 L3/L4）
        fast_summary_parse(data, hdr->caplen,
                           pkt.src_ip, pkt.dst_ip, pkt.protocol);

        e.summary = pkt;

        g_idx.push_back(std::move(e));
        pktno++;
    }

    pcap_close(pcap);
    fclose(fp);

    qDebug() << "pcap_indexer_build ok, packets =" << g_idx.size();
    return true;
}

/******************************************************************************************
 * 2) 获取 summary
 ******************************************************************************************/
bool pcap_indexer_get_summary(size_t idx, ParsedPacket &out)
{
    std::lock_guard<std::mutex> lk(g_mtx);
    if (idx >= g_idx.size()) return false;
    out = g_idx[idx].summary;
    return true;
}

/******************************************************************************************
 * 3) 完整解析（正确方式：使用 offset + fread）
 ******************************************************************************************/
bool pcap_indexer_parse_full(size_t idx, ParsedPacket &out)
{
    qDebug()<<"parse full";
    init_all_parsers();

    std::lock_guard<std::mutex> lk(g_mtx);
    if (idx >= g_idx.size()) return false;

    auto &e = g_idx[idx];

    FILE *fp = fopen(e.filename.c_str(), "rb");
    if (!fp) return false;

    // 跳到 offset
    if (fseek(fp, (long)e.offset, SEEK_SET) != 0) {
        fclose(fp);
        return false;
    }

    // 读取 pcap header
    struct pcap_pkthdr hdr;
    if (fread(&hdr, sizeof(hdr), 1, fp) != 1) {
        fclose(fp);
        return false;
    }

    out.timestamp = fmt_ts(&hdr);
    out.length = hdr.len;

    // 读取原始数据
    std::vector<uint8_t> buf(hdr.caplen);
    if (fread(buf.data(), 1, hdr.caplen, fp) != hdr.caplen) {
        fclose(fp);
        return false;
    }
    fclose(fp);

    out.raw_data = buf;

    // ------------------------ 关键修改开始 ------------------------
    try {
        if (hdr.caplen >= 14) {
            const uint8_t* frame = buf.data();
            uint16_t ethertype = (frame[12] << 8) | frame[13];

            const uint8_t* payload = frame + 14;
            size_t payload_len = hdr.caplen - 14;

            out.detail_text =
                ProtocolRegistry::instance().parse(
                    ethertype,  // 从 L3 开始解析（行为与实时抓包一致）
                    0,
                    payload,
                    payload_len,
                    0, &out
                    );
        } else {
            out.detail_text = "<frame too short>";
        }
    }
    catch (...) {
        out.detail_text = "<parse failed>";
    }
    // ------------------------ 关键修改结束 ------------------------

    // 生成 raw_hex
    {
        std::ostringstream oss;
        oss << std::hex << std::setfill('0');
        size_t limit = std::min<size_t>(4096, hdr.caplen);

        for (size_t i = 0; i < limit; i++) {
            oss << std::setw(2) << (int)buf[i];
            if (i % 16 == 15) oss << "\n";
            else oss << " ";
        }
        if (limit < hdr.caplen) {
            oss << "\n...(" << (hdr.caplen - limit) << " bytes omitted)";
        }

        out.raw_hex = oss.str();
    }

    return true;
}


/******************************************************************************************
 * 4) 清空索引
 ******************************************************************************************/
void pcap_indexer_clear_index()
{
    std::lock_guard<std::mutex> lk(g_mtx);
    g_idx.clear();
}
