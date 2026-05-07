#pragma once
#include <string>

bool fast_summary_parse(
    const unsigned char *data, size_t len,
    std::string &src, std::string &dst, std::string &proto);
