#pragma once
#include <vector>
#include <string>
#include "interface.h"   // 包含 ParsedPacket, init_all_parsers

// 离线解析 PCAP 文件并返回 ParsedPacket 列表
std::vector<ParsedPacket> load_pcap_file(const std::string &filename);
