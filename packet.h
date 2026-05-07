#pragma once
#ifndef PACKET_H
#define PACKET_H

#include <vector>
#include <memory>
#include <cstdint>
#ifdef _WIN32
#include <winsock2.h> // Windows 下 timeval 定义
#endif
extern "C" {
#include <pcap.h>
}

// 封装一个抓到的数据包
struct Packet {
    timeval ts;                  // 抓包时间戳
    std::vector<uint8_t> data;   // 原始数据
    bpf_u_int32 len;             // 数据包长度
};

// 智能指针类型，方便在线程之间传递
using PacketPtr = std::shared_ptr<Packet>;

#endif // PACKET_H
