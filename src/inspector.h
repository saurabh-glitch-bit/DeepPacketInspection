#pragma once

#include "signature_engine.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

struct InspectionResult {
    bool valid = false;
    std::string src_ip;
    std::string dst_ip;
    std::string protocol;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    bool is_encrypted = false;
    bool is_http = false;
    std::string website;
    std::vector<std::string> alerts;
};

InspectionResult inspect_packet(const uint8_t* data,
                                size_t len,
                                const SignatureEngine& engine,
                                int rescans = 1);