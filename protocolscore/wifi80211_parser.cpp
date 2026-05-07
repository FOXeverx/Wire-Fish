#include "wifi80211_parser.h"
#include "protocol_registry.h"
#include <sstream>
#include <iomanip>

static inline uint16_t ntohs16(uint16_t x) { return (x << 8) | (x >> 8); }

static std::string mac_str(const uint8_t* mac) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (int i = 0; i < 6; ++i) {
        if (i) oss << ":";
        oss << std::setw(2) << (int)mac[i];
    }
    return oss.str();
}

bool WifiParser::can_parse(uint16_t ethertype, uint16_t next_proto) const {
    return (ethertype == 0 && next_proto == 0); // 假设pcap中802.11类型
}

ParseResult WifiParser::parse_layer(const uint8_t* data, size_t len, ParsedPacket* pkt) const {
    ParseResult r;
    if (len < sizeof(WifiHeader)) {
        r.text = "<WiFi802.11 too short>";
        return r;
    }
    const WifiHeader* wh = reinterpret_cast<const WifiHeader*>(data);
    uint16_t fc = ntohs16(wh->frame_ctrl);
    std::ostringstream oss;
    oss << "WiFi802.11 FC=0x" << std::hex << fc << std::dec
        << " " << mac_str(wh->addr2) << " -> " << mac_str(wh->addr1);
    r.text = oss.str();
    r.payload = data + sizeof(WifiHeader);
    r.payload_len = len - sizeof(WifiHeader);
    return r;
}

std::string WifiParser::name() const { return "WiFi802.11"; }

void register_wifi_parser() {
    ProtocolRegistry::instance().register_parser(std::make_shared<WifiParser>());
}
//static bool wifi_registered = [] { register_wifi_parser(); return true; }();
