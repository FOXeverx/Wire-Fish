#pragma once
#ifndef CAPTURE_H
#define CAPTURE_H

#include "packet.h"
#include "threadsafe_queue.h"
#include <atomic>
#include "packet_pool.h"

extern "C" {
#include <pcap.h>
}

// 抓包线程函数：不断从网卡读取数据包并放入队列
void capture_thread_func(pcap_t* adhandle,
    ThreadSafeQueue<PacketPtr>& queue,
    std::atomic<bool>& running,
    PacketPool* pool);

#endif // CAPTURE_H
