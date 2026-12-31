#include "inspector.h"
#include "packet_queue.h"
#include "signature_engine.h"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <pcap.h>
#include <string>
#include <thread>
#include <vector>

static RawPacket make_synthetic_http_packet(bool inject_eicar) {
    std::string payload = "GET /index.html HTTP/1.1\r\nHost: neverssl.com\r\nUser-Agent: DPI-Bench\r\n\r\n";
    if (inject_eicar) {
        payload += "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    } else {
        payload += std::string(120, 'A');
    }

    RawPacket pkt;
    pkt.data.resize(14 + 20 + 20 + payload.size(), 0);

    // Ethernet header (EtherType = 0x0800 IPv4)
    pkt.data[12] = 0x08;
    pkt.data[13] = 0x00;

    // IPv4 header (version 4, IHL 5 = 20 bytes, proto 6 = TCP)
    pkt.data[14] = 0x45;
    pkt.data[23] = 6;
    pkt.data[26] = 172; pkt.data[27] = 24; pkt.data[28] = 74; pkt.data[29] = 25;
    pkt.data[30] = 34;  pkt.data[31] = 223; pkt.data[32] = 124; pkt.data[33] = 45;

    // TCP header (src port 57986, dst port 80, data offset 5 = 20 bytes)
    pkt.data[34] = 0xE2; pkt.data[35] = 0x82;
    pkt.data[36] = 0x00; pkt.data[37] = 0x50;
    pkt.data[46] = 0x50;

    std::memcpy(pkt.data.data() + 54, payload.data(), payload.size());
    return pkt;
}

static std::vector<RawPacket> load_pcap(const std::string& filename) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_open_offline(filename.c_str(), errbuf);
    if (!handle) {
        std::cerr << "Failed to open " << filename << ": " << errbuf << "\n";
        std::exit(1);
    }

    std::vector<RawPacket> packets;
    struct pcap_pkthdr* header = nullptr;
    const u_char* bytes = nullptr;
    while (pcap_next_ex(handle, &header, &bytes) > 0) {
        RawPacket pkt;
        pkt.data.assign(bytes, bytes + header->caplen);
        packets.push_back(std::move(pkt));
    }
    pcap_close(handle);
    return packets;
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        std::cout << "Usage:\n"
                  << "  ./benchmark --synthetic <num_packets> <rescans_per_packet>\n"
                  << "  ./benchmark <file.pcap> <rescans_per_packet>\n";
        return 1;
    }

    std::vector<RawPacket> packets;
    int rescans = 60;

    if (std::string(argv[1]) == "--synthetic") {
        int count = std::atoi(argv[2]);
        rescans = (argc >= 4) ? std::atoi(argv[3]) : 60;
        packets.reserve(count);
        for (int i = 0; i < count; ++i) {
            packets.push_back(make_synthetic_http_packet(i % 100 == 0));
        }
    } else {
        packets = load_pcap(argv[1]);
        rescans = std::atoi(argv[2]);
    }

    unsigned int num_workers = std::thread::hardware_concurrency();
    if (const char* env_w = std::getenv("DPI_WORKERS")) {
        int w = std::atoi(env_w);
        if (w > 0) num_workers = static_cast<unsigned int>(w);
    }
    if (num_workers == 0) num_workers = 4;

    SignatureEngine engine;

    // 1. Single-threaded run
    auto t1_start = std::chrono::high_resolution_clock::now();
    size_t single_valid = 0;
    for (const auto& pkt : packets) {
        auto res = inspect_packet(pkt.data.data(), pkt.data.size(), engine, rescans);
        if (res.valid) ++single_valid;
    }
    auto t1_end = std::chrono::high_resolution_clock::now();
    double single_ms = std::chrono::duration<double, std::milli>(t1_end - t1_start).count();

    // 2. Multithreaded run (Producer-Consumer)
    PacketQueue queue;
    std::atomic<size_t> multi_valid{0};

    auto t2_start = std::chrono::high_resolution_clock::now();
    std::vector<std::thread> workers;
    workers.reserve(num_workers);
    for (unsigned int i = 0; i < num_workers; ++i) {
        workers.emplace_back([&]() {
            RawPacket pkt;
            size_t local_valid = 0;
            while (queue.pop(pkt)) {
                auto res = inspect_packet(pkt.data.data(), pkt.data.size(), engine, rescans);
                if (res.valid) ++local_valid;
            }
            multi_valid += local_valid;
        });
    }

    for (const auto& pkt : packets) {
        queue.push(pkt);
    }
    queue.close();

    for (auto& t : workers) {
        t.join();
    }
    auto t2_end = std::chrono::high_resolution_clock::now();
    double multi_ms = std::chrono::duration<double, std::milli>(t2_end - t2_start).count();

    double speedup = (multi_ms > 0.0) ? (single_ms / multi_ms) : 0.0;

    std::cout << "Packets: " << packets.size()
              << " | re-scans per packet: " << rescans
              << " | signatures: " << engine.rule_count()
              << " | worker threads: " << num_workers << "\n"
              << "------------------------------------------------------\n"
              << std::fixed << std::setprecision(2)
              << "  Single-threaded : " << std::setw(8) << single_ms << " ms  (" << single_valid << " valid packets)\n"
              << "  Multithreaded   : " << std::setw(8) << multi_ms  << " ms  (" << multi_valid.load() << " valid packets)\n"
              << "------------------------------------------------------\n"
              << "  Speedup         : " << speedup << "x faster on " << num_workers << " threads\n";

    return 0;
}