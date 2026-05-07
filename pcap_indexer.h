#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include "protocol_parser.h"   // 你原来的 ParsedPacket 结构体

// 构建索引并返回 summary 列表
std::vector<ParsedPacket> load_pcap_indexed(const std::string &filename);

// 读取原始数据（后台线程）
// out.raw_data 会被填充
// out.detail_text / out.raw_hex 不会填
bool pcap_indexer_parse_raw(size_t idx, ParsedPacket &out);

// 清空索引
void pcap_indexer_clear_index();

bool pcap_indexer_build(const std::string &filename);

size_t pcap_indexer_count();

bool pcap_indexer_get_summary(size_t idx, ParsedPacket &out);

bool pcap_indexer_parse_full(size_t idx, ParsedPacket &out);

bool pcap_indexer_parse_raw(size_t idx, ParsedPacket &out);
