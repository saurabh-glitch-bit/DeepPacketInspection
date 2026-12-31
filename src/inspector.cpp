#include "inspector.h"

#include <arpa/inet.h>
#include <cstring>
#include <netinet/in.h>
#include <string_view>

namespace {

std::string ip_to_string(const uint8_t* ip_bytes) {
    char buf[INET_ADDRSTRLEN] = {};
    inet_ntop(AF_INET, ip_bytes, buf, sizeof(buf));
    return std::string(buf);
}

std::string extract_http_host(std::string_view payload) {
    size_t pos = payload.find("Host:");
    if (pos == std::string_view::npos) {
        pos = payload.find("host:");
    }
    if (pos == std::string_view::npos) {
        return "";
    }

    pos += 5; // skip "Host:"
    while (pos < payload.size() && (payload[pos] == ' ' || payload[pos] == '\t')) {
        ++pos;
    }

    size_t end = payload.find_first_of("\r\n", pos);
    if (end == std::string_view::npos) {
        end = payload.size();
    }
    return std::string(payload.substr(pos, end - pos));
}

} // namespace

InspectionResult inspect_packet(const uint8_t* data,
                                size_t len,
                                const SignatureEngine& engine,
                                int rescans) {
    InspectionResult res;

    // Minimum Ethernet (14) + IPv4 (20) headers
    constexpr size_t ETH_LEN = 14;
    if (!data || len < ETH_LEN + 20) {
        return res;
    }

    // Check EtherType == IPv4 (0x0800)
    uint16_t eth_type = (static_cast<uint16_t>(data[12]) << 8) | data[13];
    if (eth_type != 0x0800) {
        return res;
    }

    const uint8_t* ip = data + ETH_LEN;
    uint8_t version = ip[0] >> 4;
    uint8_t ihl = (ip[0] & 0x0F) * 4;
    if (version != 4 || ihl < 20 || len < ETH_LEN + ihl) {
        return res;
    }

    res.src_ip = ip_to_string(ip + 12);
    res.dst_ip = ip_to_string(ip + 16);
    uint8_t proto = ip[9];

    size_t transport_offset = ETH_LEN + ihl;
    size_t payload_offset = 0;

    if (proto == 6) { // TCP
        if (len < transport_offset + 20) {
            return res;
        }
        const uint8_t* tcp = data + transport_offset;
        uint16_t sp, dp;
        std::memcpy(&sp, tcp, 2);
        std::memcpy(&dp, tcp + 2, 2);
        res.src_port = ntohs(sp);
        res.dst_port = ntohs(dp);
        res.protocol = "TCP";

        uint8_t tcp_header_len = ((tcp[12] >> 4) & 0x0F) * 4;
        if (tcp_header_len < 20 || len < transport_offset + tcp_header_len) {
            return res;
        }
        payload_offset = transport_offset + tcp_header_len;
    } else if (proto == 17) { // UDP
        if (len < transport_offset + 8) {
            return res;
        }
        const uint8_t* udp = data + transport_offset;
        uint16_t sp, dp;
        std::memcpy(&sp, udp, 2);
        std::memcpy(&dp, udp + 2, 2);
        res.src_port = ntohs(sp);
        res.dst_port = ntohs(dp);
        res.protocol = "UDP";
        payload_offset = transport_offset + 8;
    } else {
        return res;
    }

    res.valid = true;

    if (res.src_port == 443 || res.dst_port == 443) {
        res.is_encrypted = true;
    }

    if (payload_offset >= len) {
        return res;
    }

    const uint8_t* payload = data + payload_offset;
    size_t payload_len = len - payload_offset;

    if (!res.is_encrypted) {
        std::string_view pv(reinterpret_cast<const char*>(payload), payload_len);
        if (res.src_port == 80 || res.dst_port == 80 ||
            pv.find("HTTP/") != std::string_view::npos ||
            pv.rfind("GET ", 0) == 0 || pv.rfind("POST ", 0) == 0) {
            res.is_http = true;
            res.website = extract_http_host(pv);
        }
    }

    int runs = (rescans < 1) ? 1 : rescans;
    for (int i = 0; i < runs; ++i) {
        auto hits = engine.scan(payload, payload_len);
        if (i == 0) {
            res.alerts = std::move(hits);
        }
    }

    return res;
}