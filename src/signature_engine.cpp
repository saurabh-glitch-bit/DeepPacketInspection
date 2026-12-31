#include "signature_engine.h"

#include <string_view>

SignatureEngine::SignatureEngine() {
    rules_ = {
        {"EICAR-Test-Malware", "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"},
        {"Cleartext-Password", "password="},
        {"Command-Injection",  "; rm -rf"},
        {"Shell-Execution",    "/bin/sh"},
        {"Directory-Traversal","../etc/passwd"},
        {"SQL-Injection",      "' OR '1'='1"}
    };
}

std::vector<std::string> SignatureEngine::scan(const uint8_t* payload, size_t len) const {
    std::vector<std::string> matches;
    if (!payload || len == 0) {
        return matches;
    }

    std::string_view view(reinterpret_cast<const char*>(payload), len);
    for (const auto& rule : rules_) {
        if (view.find(rule.pattern) != std::string_view::npos) {
            matches.push_back(rule.name);
        }
    }
    return matches;
}