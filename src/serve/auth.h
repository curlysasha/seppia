#pragma once

#include "core/host/parse.h"

#include <cstddef>
#include <string>
#include <string_view>

namespace seppia::serve {

// The pure half of API key checking, kept out of http.cpp so that it can be
// covered by a CPU-only test: no GPU, no model, no HTTP server needed.

// Length is compared first and therefore leaks, which is standard for API keys:
// what must not leak is the secret itself through an early exit on the first
// differing byte.
inline bool keys_match(std::string_view presented, std::string_view expected) noexcept {
    if (presented.size() != expected.size()) return false;
    unsigned char diff = 0;
    for (std::size_t i = 0; i < presented.size(); ++i) {
        diff |= static_cast<unsigned char>(presented[i] ^ expected[i]);
    }
    return diff == 0;
}

// Accepts both header forms clients use in the wild: `x-api-key: <key>`
// (Anthropic-style) wins when present, otherwise `Authorization: Bearer <key>`
// (OpenAI). The scheme name is matched case-insensitively, as RFC 9110 requires,
// and surrounding whitespace is ignored. Anything else yields an empty string,
// which never matches a configured key.
inline std::string presented_key(std::string_view x_api_key, std::string_view authorization) {
    const std::string_view direct = parse::trim_ascii(x_api_key);
    if (!direct.empty()) return std::string{direct};

    constexpr std::string_view k_scheme = "bearer ";
    if (authorization.size() > k_scheme.size() &&
        parse::ascii_lower(authorization.substr(0, k_scheme.size())) == k_scheme) {
        return std::string{parse::trim_ascii(authorization.substr(k_scheme.size()))};
    }
    return {};
}

// The chat UI at `/` and the liveness probe at `/health` stay reachable without
// a key: the former is static HTML that cannot carry a header before it has
// loaded, the latter is what orchestrators poll and carries no model data.
// Everything that can read or spend the model sits under `/v1/`.
inline bool route_needs_key(std::string_view path) noexcept {
    return path.rfind("/v1/", 0) == 0;
}

}  // namespace seppia::serve
