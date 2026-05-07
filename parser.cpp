#include "parser.h"
#include "protocol_registry.h"
#include <iostream>
#include <sstream>
#include <iomanip>
#include <ctime>
#include <fstream>
#include <pcap.h>
#include <chrono>
#include <map>
#include <memory>

#include "ethernet_parser.h"
#include "ipv4_parser.h"
#include "ipv6_parser.h"
#include "arp_parser.h"
#include "icmp_parser.h"
#include "icmpv6_parser.h"
#include "dns_parser.h"
#include "wifi80211_parser.h"
#include "dccp_parser.h"
#include "ftp_parser.h"
#include "http_parser.h"
#include "igmp_parser.h"
#include "imap_parser.h"
#include "pop3_parser.h"
#include "ppp_parser.h"
#include "sctp_parser.h"
#include "smtp_parser.h"
#include "snmp_parser.h"
#include "ssh_parser.h"
#include "tcp_parser.h"
#include "udp_parser.h"
#include "dot1x_parser.h"
#include "vlan8021q_parser.h"
#include "qinq_parser.h"

#include "interface.h" // 如果 ParsedPacket/ g_gui_queue 在这里声明/定义


void init_all_parsers() {
    register_ethernet_parser();
    register_ipv4_parser();
    register_ipv6_parser();
    register_arp_parser();
    register_icmp_parser();
    register_icmpv6_parser();
    register_udp_parser();
    register_tcp_parser();
    register_dns_parser();
    register_wifi_parser();
    register_ppp_parser();
    register_sctp_parser();
    register_dccp_parser();
    register_ftp_parser();
    register_http_parser();
    register_smtp_parser();
    register_imap_parser();
    register_pop3_parser();
    register_snmp_parser();
    register_ssh_parser();
    register_igmp_parser();
    register_dot1x_parser();
    register_vlan8021q_parser();
    register_qinq_parser();
}

// ===================== 辅助函数一：时间戳转换 =====================
static std::string format_ts(const timeval& tv) {
    std::time_t t = static_cast<time_t>(tv.tv_sec);
    std::tm tm;
#ifdef _WIN32
    localtime_s(&tm, &t);
#else
    localtime_r(&t, &tm);
#endif
    char buf[64];
    int ms = tv.tv_usec / 1000;
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d.%03d",
        tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
        tm.tm_hour, tm.tm_min, tm.tm_sec, ms);
    return std::string(buf);
}


// ===================== 辅助函数二：将二进制数据转换为十六进制字符串 =====================
static std::string bytes_to_hex_string(const std::vector<uint8_t>& data, size_t max_len = 0) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');

    size_t limit = (max_len > 0 && max_len < data.size()) ? max_len : data.size();
    for (size_t i = 0; i < limit; ++i) {
        oss << std::setw(2) << static_cast<int>(data[i]);
        if (i % 16 == 15) oss << "\n";  // 每16字节换行，方便阅读
        else oss << " ";
    }

    if (limit < data.size()) {
        oss << "\n... (" << (data.size() - limit) << " bytes omitted)";
    }

    return oss.str();
}

// ===================== 全局资源定义 =====================
static std::ofstream g_logFile;
static pcap_dumper_t* g_pcapDumper = nullptr;
static pcap_t* g_pcapHandle = nullptr;
static std::string g_current_pcap_filename;

static const size_t PARSE_BATCH_SIZE = 64;
static const size_t LOG_FLUSH_BATCH = 128;
static const long PCAP_FLUSH_INTERVAL_MS = 2000;
static const uint64_t PCAP_MAX_FILE_BYTES = 1024ull * 1024ull * 1024ull;
static const long PCAP_ROTATE_INTERVAL_SEC = 60 * 30;

// ===================== 辅助 I/O 函数 =====================
static std::string make_pcap_filename() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm;
#ifdef _WIN32
    localtime_s(&tm, &t);
#else
    localtime_r(&t, &tm);
#endif
    char buf[128];
    std::snprintf(buf, sizeof(buf), "capture_%04d%02d%02d_%02d%02d%02d.pcap",
        tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
        tm.tm_hour, tm.tm_min, tm.tm_sec);
    return std::string(buf);
}

static void open_new_pcap() {
    if (g_pcapDumper) {
        pcap_dump_close(g_pcapDumper);
        g_pcapDumper = nullptr;
    }
    if (g_pcapHandle) {
        pcap_close(g_pcapHandle);
        g_pcapHandle = nullptr;
    }

    g_pcapHandle = pcap_open_dead(DLT_EN10MB, 65535);
    std::string fname = make_pcap_filename();
    g_pcapDumper = pcap_dump_open(g_pcapHandle, fname.c_str());
    g_current_pcap_filename = fname;

    if (!g_pcapDumper)
        std::cerr << "无法创建 pcap 文件: " << fname << std::endl;
    else
        std::cerr << "开始写入 pcap 文件: " << fname << std::endl;
}

static uint64_t get_file_size_bytes(const std::string& filename) {
    std::ifstream in(filename, std::ios::binary | std::ios::ate);
    if (!in) return 0;
    return static_cast<uint64_t>(in.tellg());
}

// ===================== 主解析函数 =====================
static std::string parse_packet(const Packet& pkt) {
    const uint8_t* p = pkt.data.data();
    size_t n = pkt.data.size();
    std::ostringstream oss;

    oss << "\n[" << format_ts(pkt.ts) << "] "
        << "长度=" << pkt.len << "\n";

    if (n < 14) {
        oss << " <无效以太网帧>\n";
        return oss.str();
    }

    ParsedPacket parsed_pkt;
    parsed_pkt.timestamp = format_ts(pkt.ts);
    parsed_pkt.length = pkt.len;
    

    std::string result = ProtocolRegistry::instance().parse(
        0,   // ethertype = 0 表示从最外层开始，由 EthernetParser 识别
        0,   // next_proto = 0
        p,
        n,
        0,   // 初始缩进为 0
        &parsed_pkt
    );

    parsed_pkt.raw_hex = bytes_to_hex_string(pkt.data, 2048);    // 转换原始包数据为十六进制文本
    parsed_pkt.raw_data = pkt.data;
    parsed_pkt.detail_text = result;    // 至此传给python的包构造完成
    
    //验证性使用
    oss << "[" << parsed_pkt.timestamp << "] "
        << parsed_pkt.src_ip << " -> " << parsed_pkt.dst_ip
        << " 协议: " << parsed_pkt.protocol
        << " 长度: " << parsed_pkt.length << "\n";

    // 关键：立即推送到 GUI 队列，GUI 的 QTimer 会很快读到
    g_gui_queue.push(parsed_pkt);

    oss << result;
    oss << "---------------------------------------------\n";
    return oss.str();
}


// ===================== 解析线程实现 =====================
void parser_thread_func(ThreadSafeQueue<PacketPtr>& queue,
    std::atomic<bool>& running) {

    init_all_parsers();

    g_logFile.open("packets_log.txt");
    if (!g_logFile.is_open())
        std::cerr << "无法打开 packets_log.txt\n";
    else
        g_logFile << "====== 抓包开始 ======\n";

    open_new_pcap();

    std::vector<PacketPtr> batch;
    batch.reserve(PARSE_BATCH_SIZE);
    size_t log_count = 0;
    auto last_pcap_flush = std::chrono::steady_clock::now();
    auto last_rotate_time = std::chrono::system_clock::now();

    while (true) {
        PacketPtr pkt;
        bool ok = queue.pop(pkt, running);
        if (!ok) {
            if (!running.load()) break;
            continue;
        }
        if (pkt) batch.push_back(pkt);

        while (batch.size() < PARSE_BATCH_SIZE) {
            PacketPtr more;
            bool ok2 = queue.pop(more, running);
            if (!ok2) break;
            batch.push_back(more);
        }

        for (auto& p : batch) {
            std::string line = parse_packet(*p);
            //std::cout << line;
            /*if (g_logFile.is_open()) {
                g_logFile << line;
                ++log_count;
            }*/

            if (g_pcapDumper) {
                struct pcap_pkthdr hdr;
                hdr.ts = p->ts;
                hdr.caplen = p->len;
                hdr.len = p->len;
                pcap_dump((u_char*)g_pcapDumper, &hdr, p->data.data());
            }
        }
        batch.clear();

        auto now = std::chrono::steady_clock::now();
        /*if (log_count >= 128) {
            g_logFile.flush();
            log_count = 0;
        }*/

        if (std::chrono::duration_cast<std::chrono::milliseconds>(now - last_pcap_flush).count() >= 2000) {
            if (g_pcapDumper) pcap_dump_flush(g_pcapDumper);
            last_pcap_flush = now;
        }

        auto now_sys = std::chrono::system_clock::now();
        bool need_rotate = false;

        if (std::chrono::duration_cast<std::chrono::seconds>(now_sys - last_rotate_time).count() >= 3600)
            need_rotate = true;

        if (!g_current_pcap_filename.empty()) {
            uint64_t fsize = get_file_size_bytes(g_current_pcap_filename);
            if (fsize >= (1024ull * 1024ull * 1024ull)) {
                std::cerr << "当前 pcap 文件达到限制，轮换。" << std::endl;
                need_rotate = true;
            }
        }

        if (need_rotate) {
            open_new_pcap();
            last_rotate_time = now_sys;
        }
    }

    if (g_logFile.is_open()) {
        g_logFile << "====== 抓包结束 ======\n";
        g_logFile.flush();
        g_logFile.close();
    }
    if (g_pcapDumper) {
        pcap_dump_close(g_pcapDumper);
        g_pcapDumper = nullptr;
    }
    if (g_pcapHandle) {
        pcap_close(g_pcapHandle);
        g_pcapHandle = nullptr;
    }
}

void print_protocol_stats() {
    auto& s = get_global_stats();
    std::cout << "\n========== 抓包统计结果 ==========\n";
    std::cout << "IPv4 包: " << s.ipv4_count.load() << "\n";
    std::cout << "IPv6 包: " << s.ipv6_count.load() << "\n";
    std::cout << "UDP 包: " << s.udp_count.load() << "\n";
    std::cout << "TCP 包: " << s.tcp_count.load() << "\n";
    std::cout << "DNS 包: " << s.dns_count.load() << "\n";
    std::cout << "ICMP 包: " << s.icmp_count.load() << "\n";
    std::cout << "ARP 包: " << s.arp_count.load() << "\n";
    std::cout << "================================\n";
}
