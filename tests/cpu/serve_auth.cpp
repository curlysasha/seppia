#include "serve/auth.h"
#include "test_support.h"

#include <string>

namespace {

using namespace seppia;
using serve::keys_match;
using serve::presented_key;
using serve::route_needs_key;

void test_keys_match() {
    SEPPIA_TEST_CHECK(keys_match("s3cret", "s3cret"));
    SEPPIA_TEST_CHECK(!keys_match("s3cret", "s3creT"));
    SEPPIA_TEST_CHECK(!keys_match("s3cre", "s3cret"));
    SEPPIA_TEST_CHECK(!keys_match("s3crett", "s3cret"));
    SEPPIA_TEST_CHECK(!keys_match("", "s3cret"));
    SEPPIA_TEST_CHECK(!keys_match("s3cret", ""));
    // Only reachable when no key is configured, where the caller short-circuits
    // before asking; pinned so the degenerate case cannot start returning false.
    SEPPIA_TEST_CHECK(keys_match("", ""));
    // A difference in the last byte must still be caught: the comparison may not
    // stop early, but it also may not ignore the tail.
    SEPPIA_TEST_CHECK(!keys_match("aaaaaaab", "aaaaaaaa"));
    SEPPIA_TEST_CHECK(!keys_match("baaaaaaa", "aaaaaaaa"));
}

void test_presented_key() {
    // x-api-key wins when both arrive.
    SEPPIA_TEST_EQ(presented_key("from-x", "Bearer from-auth"), std::string("from-x"));

    // Authorization is used on its own, with the scheme matched case-insensitively.
    SEPPIA_TEST_EQ(presented_key("", "Bearer tok"), std::string("tok"));
    SEPPIA_TEST_EQ(presented_key("", "bearer tok"), std::string("tok"));
    SEPPIA_TEST_EQ(presented_key("", "BEARER tok"), std::string("tok"));
    SEPPIA_TEST_EQ(presented_key("", "BeArEr tok"), std::string("tok"));

    // Surrounding whitespace is ignored on both paths.
    SEPPIA_TEST_EQ(presented_key("  spaced  ", ""), std::string("spaced"));
    SEPPIA_TEST_EQ(presented_key("", "Bearer   tok  "), std::string("tok"));

    // Nothing usable yields an empty string, which never matches a real key.
    SEPPIA_TEST_EQ(presented_key("", ""), std::string(""));
    SEPPIA_TEST_EQ(presented_key("   ", ""), std::string(""));
    SEPPIA_TEST_EQ(presented_key("", "Bearer"), std::string(""));
    SEPPIA_TEST_EQ(presented_key("", "Bearer "), std::string(""));
    SEPPIA_TEST_EQ(presented_key("", "Basic dXNlcjpwYXNz"), std::string(""));
    SEPPIA_TEST_EQ(presented_key("", "tok"), std::string(""));
    // A token may itself contain spaces-free junk; it is passed through verbatim
    // so that the comparison, not the parser, decides.
    SEPPIA_TEST_EQ(presented_key("", "Bearer a.b-c_d"), std::string("a.b-c_d"));
}

void test_route_needs_key() {
    SEPPIA_TEST_CHECK(route_needs_key("/v1/models"));
    SEPPIA_TEST_CHECK(route_needs_key("/v1/chat/completions"));
    SEPPIA_TEST_CHECK(route_needs_key("/v1/stats"));
    SEPPIA_TEST_CHECK(route_needs_key("/v1/logs"));
    SEPPIA_TEST_CHECK(route_needs_key("/v1/models/qwen4-35b-a3b"));

    // Deliberately open: static UI and the liveness probe.
    SEPPIA_TEST_CHECK(!route_needs_key("/"));
    SEPPIA_TEST_CHECK(!route_needs_key("/index.html"));
    SEPPIA_TEST_CHECK(!route_needs_key("/health"));

    // Not a prefix match on "/v1": these are 404s, and must not be mistaken for
    // protected routes nor for protected prefixes of unrelated paths.
    SEPPIA_TEST_CHECK(!route_needs_key("/v1"));
    SEPPIA_TEST_CHECK(!route_needs_key("/v10/models"));
    SEPPIA_TEST_CHECK(!route_needs_key("/api/v1/models"));
    SEPPIA_TEST_CHECK(!route_needs_key(""));
}

}  // namespace

int main() {
    return seppia::test::run("serve_auth", [] {
        test_keys_match();
        test_presented_key();
        test_route_needs_key();
    });
}
