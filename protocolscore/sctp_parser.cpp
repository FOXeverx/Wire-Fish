#include "sctp_parser.h"
#include "protocol_registry.h"
#include <sstream>

static inline uint16_t ntohs16(uint16_t x) { return (x << 8) | (x >> 8); }
static inline uint32_t ntohl32(uint32_t x) {
    return ((x & 0x000000FFu) << 24) |
        ((x & 0x0000FF00u) << 8) |
        ((x & 0x00FF0000u) >> 8) |
        ((x & 0xFF000000u) >> 24);
}

bool SctpParser::can_parse(uint16_t ethertype, uint16_t next_proto) const {
    return next_proto == 132;  // SCTP 的协议号是 132
}

ParseResult SctpParser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const {
    ParseResult r;
    if (len < sizeof(SctpHeader)) {
        r.text = "<SCTP too short>";
        return r;
    }

    const SctpHeader* sctp = reinterpret_cast<const SctpHeader*>(data);
    uint16_t source_port = ntohs16(sctp->source_port);
    uint16_t dest_port = ntohs16(sctp->dest_port);
    uint32_t verification_tag = ntohl32(sctp->verification_tag);

    std::ostringstream oss;
    oss << "SCTP SrcPort=" << source_port << " DstPort=" << dest_port
        << " VerificationTag=" << verification_tag;

    r.text = oss.str();

    pkt->protocol = "SCTP";

    return r;
}

void register_sctp_parser() {
    ProtocolRegistry::instance().register_parser(std::make_shared<SctpParser>());
}

//static bool sctp_registered = [] { register_sctp_parser(); return true; }();
