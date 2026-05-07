#include "fast_summary_parser.h"
#include <winsock2.h>
#include <ws2tcpip.h>

bool fast_summary_parse(const unsigned char *d, size_t n,
                        std::string &src, std::string &dst, std::string &proto)
{
    if (n < 14) return false;

    uint16_t eth = (d[12] << 8) | d[13];

    if (eth == 0x0800 && n >= 34)  // IPv4
    {
        proto = "IPv4";
        char buf1[32], buf2[32];
        inet_ntop(AF_INET, d+26, buf1, sizeof(buf1));
        inet_ntop(AF_INET, d+30, buf2, sizeof(buf2));
        src = buf1; dst = buf2;

        uint8_t p = d[23];
        if (p == 6) proto = "TCP";
        else if (p == 17) proto = "UDP";
        else if (p == 1) proto = "ICMP";
        return true;
    }
    else if (eth == 0x86DD && n >= 54)  // IPv6
    {
        proto = "IPv6";
        char buf1[64], buf2[64];
        inet_ntop(AF_INET6, d+22, buf1, sizeof(buf1));
        inet_ntop(AF_INET6, d+38, buf2, sizeof(buf2));
        src = buf1; dst = buf2;

        uint8_t nh = d[20];
        if (nh == 6) proto = "TCP";
        else if (nh == 17) proto = "UDP";
        else if (nh == 58) proto = "ICMPv6";
        return true;
    }
    else if (eth == 0x0806) // ARP
    {
        proto = "ARP";
        // 简易 ARP summary
        return true;
    }

    proto = "Unknown";
    return false;
}
