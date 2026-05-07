#pragma once
#include <vector>
#include <string>
#include <atomic>
#include <thread>
#include <mutex>

#include <pcap.h>

#include "packet.h"
#include "packet_pool.h"
#include "threadsafe_queue.h"
#include "capture.h"
#include "parser.h"
#include "protocol_registry.h"

// ======================================================
// 全局资源
// ======================================================
static pcap_t* g_capture_handle = nullptr;
static std::thread g_cap_thread;
static std::thread g_parse_thread;
static std::atomic<bool> g_running(false);

static ThreadSafeQueue<PacketPtr> g_cap_queue(10000);
static PacketPool g_pkt_pool(4096);

// GUI 数据队列（解析结果）
extern ThreadSafeQueue<ParsedPacket> g_gui_queue;

// ======================================================
// 1. 获取网卡列表
// ======================================================
struct NetworkInterface {
    std::string name;
    std::string description;
};

std::vector<NetworkInterface> get_interfaces();


// ======================================================
// 2. 启动抓包
// ======================================================
bool start_capture(const std::string& iface_name);

// ======================================================
// 3. 停止抓包
// ======================================================
void stop_capture();

// ======================================================
// 4. 获取解析好的包（Python GUI 调用）
// ======================================================
std::vector<ParsedPacket> get_parsed_packets();

// ======================================================
// 5. 获取协议统计
// ======================================================
struct StatsSnapshot {
    size_t ipv4;
    size_t ipv6;
    size_t tcp;
    size_t udp;
    size_t dns;
    size_t icmp;
    size_t arp;
};

extern StatsSnapshot get_protocol_stats();
