#pragma once
#include <string>
#include <vector>
#include "protocol_parser.h"

bool full_parse_packet(const uint8_t* data,
                       size_t len,
                       ParsedPacket& out);
