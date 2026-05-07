#pragma once
#ifndef PACKET_POOL_H
#define PACKET_POOL_H

#include "packet.h"
#include <vector>
#include <mutex>
#include <memory>

// 简单的对象池，用于重用 Packet 对象，线程安全
class PacketPool {
public:
    PacketPool(size_t prealloc = 1024) {
        for (size_t i = 0; i < prealloc; ++i) {
            pool_.push_back(std::make_unique<Packet>());
        }
    }

    // 获取一个可用的 PacketPtr（shared_ptr），释放时会把对象放回池中
    std::shared_ptr<Packet> acquire() {
        std::unique_ptr<Packet> p;
        {
            std::lock_guard<std::mutex> lk(m_);
            if (!pool_.empty()) {
                p = std::move(pool_.back());
                pool_.pop_back();
            }
        }
        if (!p) p = std::make_unique<Packet>(); // 如果池空则新建
        // 创建 shared_ptr，带自定义删除器把对象放回池
        return std::shared_ptr<Packet>(p.release(), [this](Packet* pkt) {
            // 清理内部数据（避免内存长期增长）
            pkt->data.clear();
            pkt->len = 0;
            pkt->ts = { 0,0 };
            std::lock_guard<std::mutex> lk(m_);
            pool_.push_back(std::unique_ptr<Packet>(pkt));
            });
    }

    // 禁止拷贝
    PacketPool(const PacketPool&) = delete;
    PacketPool& operator=(const PacketPool&) = delete;

private:
    std::vector<std::unique_ptr<Packet>> pool_;
    std::mutex m_;
};

#endif // PACKET_POOL_H
