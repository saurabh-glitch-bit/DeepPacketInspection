#pragma once

#include "inspector.h"
#include "packet_queue.h"
#include "signature_engine.h"

#include <iostream>
#include <mutex>

inline void run_worker(int worker_id,
                       PacketQueue& queue,
                       const SignatureEngine& engine,
                       std::mutex& print_mtx) {
    RawPacket pkt;
    while (queue.pop(pkt)) {
        InspectionResult res = inspect_packet(pkt.data.data(), pkt.data.size(), engine);
        if (!res.valid) {
            continue;
        }

        std::lock_guard<std::mutex> lock(print_mtx);
        std::cout << "[Worker " << worker_id << "]\n"
                  << "FROM : " << res.src_ip << "\n"
                  << "TO   : " << res.dst_ip << "\n"
                  << "Proto: " << res.protocol << "\n"
                  << "Ports: " << res.src_port << " -> " << res.dst_port << "\n"
                  << "--- DEEP INSPECTION ---\n";

        if (res.is_encrypted) {
            std::cout << "(encrypted: no content)\n";
        } else {
            if (res.is_http) {
                std::cout << "[DETECTED] HTTP traffic\n";
                if (!res.website.empty()) {
                    std::cout << "[WEBSITE]  " << res.website << "\n";
                }
            }
            for (const auto& alert : res.alerts) {
                std::cout << "[SIGNATURE ALERT] " << alert << "\n";
            }
        }
        std::cout << "----------------------------------------\n";
    }
}