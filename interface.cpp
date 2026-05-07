#include "interface.h"

// GUI 数据队列（解析结果）
ThreadSafeQueue<ParsedPacket> g_gui_queue(10000);

std::vector<NetworkInterface> get_interfaces()
{
    std::vector<NetworkInterface> ifs;

    char errbuf[PCAP_ERRBUF_SIZE] = { 0 };
    pcap_if_t* alldevs = nullptr;

    if (pcap_findalldevs(&alldevs, errbuf) == -1)
        return ifs;

    for (pcap_if_t* d = alldevs; d; d = d->next) {
        NetworkInterface item;
        item.name = d->name ? d->name : "";
        item.description = d->description ? d->description : "";
        ifs.push_back(item);
    }

    pcap_freealldevs(alldevs);
    return ifs;
}

bool start_capture(const std::string& iface_name)
{
    if (g_running.load()) return false; // already running

    char errbuf[PCAP_ERRBUF_SIZE] = { 0 };

    g_capture_handle = pcap_open_live(
        iface_name.c_str(),
        65536,
        1,
        1000,
        errbuf
        );

    if (!g_capture_handle) return false;

    g_running.store(true);

    g_cap_thread = std::thread(
        capture_thread_func,
        g_capture_handle,
        std::ref(g_cap_queue),
        std::ref(g_running),
        &g_pkt_pool
        );

    g_parse_thread = std::thread(
        parser_thread_func,
        std::ref(g_cap_queue),
        std::ref(g_running)
        );

    return true;
}

void stop_capture()
{
    if (!g_running.load()) return;

    g_running.store(false);

    if (g_capture_handle) {
        pcap_breakloop(g_capture_handle);
        pcap_close(g_capture_handle);
        g_capture_handle = nullptr;
    }

    g_cap_queue.notifyAll();

    if (g_cap_thread.joinable()) g_cap_thread.join();
    if (g_parse_thread.joinable()) g_parse_thread.join();
}

std::vector<ParsedPacket> get_parsed_packets()
{
    std::vector<ParsedPacket> out;
    ParsedPacket pkt;

    while (g_gui_queue.try_pop(pkt)) {
        out.push_back(pkt);
    }

    return out;
}

StatsSnapshot get_protocol_stats()
{
    auto& s = get_global_stats();
    StatsSnapshot ss;

    ss.ipv4 = s.ipv4_count.load();
    ss.ipv6 = s.ipv6_count.load();
    ss.tcp = s.tcp_count.load();
    ss.udp = s.udp_count.load();
    ss.dns = s.dns_count.load();
    ss.icmp = s.icmp_count.load();
    ss.arp = s.arp_count.load();

    return ss;
}
