#include "ipv4_parser.h"
#include "protocol_registry.h"
#include <sstream>
#include <cstdio>

// byte-order helpers (keep as you had)
static inline uint16_t ntohs16(uint16_t x) { return static_cast<uint16_t>((x << 8) | (x >> 8)); }
static inline uint32_t ntohl32(uint32_t x) {
    return ((x & 0x000000FFu) << 24) |
        ((x & 0x0000FF00u) << 8) |
        ((x & 0x00FF0000u) >> 8) |
        ((x & 0xFF000000u) >> 24);
}

std::string ipv4_to_str(uint32_t addr_net) {
    uint32_t a = ntohl32(addr_net);
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
        (unsigned)((a >> 24) & 0xFF),
        (unsigned)((a >> 16) & 0xFF),
        (unsigned)((a >> 8) & 0xFF),
        (unsigned)(a & 0xFF));
    return std::string(buf);
}

bool IPv4Parser::can_parse(uint16_t ethertype, uint16_t next_proto) const {
    // Match by ethertype (L2 -> L3). Keep param name for clarity.
    (void)next_proto;
    return ethertype == 0x0800; // ETHERTYPE_IP
}

ParseResult IPv4Parser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const {

    auto& stats = get_global_stats();
    stats.ipv4_count.fetch_add(1, std::memory_order_relaxed);

    ParseResult r; // must be zero-initialized by ParseResult's ctor (see note below)

    if (len < sizeof(IPv4Header)) {
        r.text = "<IPv4 too short>";
        return r;
    }

    const IPv4Header* hdr = reinterpret_cast<const IPv4Header*>(data);

    // header length in bytes
    uint8_t ihl = (hdr->ihl_version & 0x0F) * 4;
    if (ihl < 20 || ihl > len) {
        r.text = "<Invalid IHL>";
        return r;
    }

    uint16_t total_len = ntohs16(hdr->total_length);

    // Ensure payload_len doesn't exceed the IP total length or provided buffer
    size_t ip_payload_len = 0;
    if (total_len > ihl) {
        ip_payload_len = static_cast<size_t>(total_len - ihl);
    }
    else {
        ip_payload_len = 0;
    }
    // but we must also not read past 'len' (the buffer length provided by caller)
    size_t avail_after_ihl = (len > ihl) ? (len - ihl) : 0;
    size_t payload_len = (ip_payload_len < avail_after_ihl) ? ip_payload_len : avail_after_ihl;

    std::string src = ipv4_to_str(hdr->src_addr);
    std::string dst = ipv4_to_str(hdr->dst_addr);

    std::ostringstream oss;
    oss << "IPv4 " << src
        << " -> " << dst
        << " proto=" << static_cast<int>(hdr->protocol)
        << " len=" << total_len;
    r.text = oss.str();

    // Must explicitly clear ethertype (we are now in L3)
    r.next_ethertype = 0;

    // Set next_proto from IP header (L4: TCP/UDP/ICMP)
    r.next_proto = hdr->protocol;

    // payload pointer and length -- safe bounds (use computed payload_len)
    r.payload = (payload_len > 0) ? (data + ihl) : nullptr;
    r.payload_len = payload_len;

    pkt->src_ip = src;
    pkt->dst_ip = dst;

    return r;
}

std::string IPv4Parser::name() const { return "IPv4"; }

void register_ipv4_parser() {
    ProtocolRegistry::instance().register_parser(std::make_shared<IPv4Parser>());
}
//static bool ipv4_registered = [] { register_ipv4_parser(); return true; }();
