#pragma once
#ifndef PARSER_H
#define PARSER_H

#include "packet.h"
#include "threadsafe_queue.h"
#include <atomic>

// 解析线程函数：从队列取包并解析输出
void parser_thread_func(ThreadSafeQueue<PacketPtr>& queue,
    std::atomic<bool>& running);

void init_all_parsers();

#include "protocol_registry.h"
#include <iostream>

void print_protocol_stats();

#endif // PARSER_H
