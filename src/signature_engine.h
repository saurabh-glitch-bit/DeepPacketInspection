#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

struct SignatureRule {
    std::string name;
    std::string pattern;
};

class SignatureEngine {
public:
    SignatureEngine();

    std::vector<std::string> scan(const uint8_t* payload, size_t len) const;
    size_t rule_count() const { return rules_.size(); }

private:
    std::vector<SignatureRule> rules_;
};