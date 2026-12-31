#include "packet_queue.h"
#include "signature_engine.h"
#include "worker.h"

#include <csignal>
#include <cstdlib>
#include <iostream>
#include <mutex>
#include <pcap.h>
#include <thread>
#include <vector>

static pcap_t* g_handle = nullptr;

static void handle_sigint(int) {
    if (g_handle) {
        pcap_breakloop(g_handle);
    }
}

static void packet_callback(u_char* user,
                            const struct pcap_pkthdr* header,
                            const u_char* bytes) {
    auto* queue = reinterpret_cast<PacketQueue*>(user);
    RawPacket pkt;
    pkt.data.assign(bytes, bytes + header->caplen);
    queue->push(std::move(pkt));
}

int main(int argc, char* argv[]) {
    int packet_count = 100;
    if (argc >= 2) {
        packet_count = std::atoi(argv[1]);
    }

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t* alldevs = nullptr;
    if (pcap_findalldevs(&alldevs, errbuf) == -1 || !alldevs) {
        std::cerr << "Error finding devices: " << errbuf << "\n";
        return 1;
    }

    std::string dev = alldevs->name;
    pcap_freealldevs(alldevs);

    g_handle = pcap_open_live(dev.c_str(), 65535, 1, 1000, errbuf);
    if (!g_handle) {
        std::cerr << "Could not open device " << dev << ": " << errbuf << "\n"
                  << "Tip: run with sudo ./dpi\n";
        return 1;
    }

    unsigned int num_workers = std::thread::hardware_concurrency();
    if (const char* env_w = std::getenv("DPI_WORKERS")) {
        int w = std::atoi(env_w);
        if (w > 0) num_workers = static_cast<unsigned int>(w);
    }
    if (num_workers == 0) num_workers = 4;

    std::cout << "Capturing on interface: " << dev
              << " | Workers: " << num_workers
              << " | Count: " << (packet_count == 0 ? "continuous (Ctrl+C to stop)" : std::to_string(packet_count))
              << "\n\n";

    std::signal(SIGINT, handle_sigint);

    PacketQueue queue;
    SignatureEngine engine;
    std::mutex print_mtx;

    std::vector<std::thread> workers;
    workers.reserve(num_workers);
    for (unsigned int i = 0; i < num_workers; ++i) {
        workers.emplace_back(run_worker, i + 1, std::ref(queue), std::cref(engine), std::ref(print_mtx));
    }

    pcap_loop(g_handle, packet_count, packet_callback, reinterpret_cast<u_char*>(&queue));

    queue.close();
    for (auto& t : workers) {
        t.join();
    }

    pcap_close(g_handle);
    std::cout << "Capture finished.\n";
    return 0;
}