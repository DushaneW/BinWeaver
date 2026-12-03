// libFuzzer entry point for the rule language: parses the input as a rule
// file and matches the result against a fixed PE and ELF image.
#include "binweaver/binweaver.hpp"

#include <cstdlib>
#include <string_view>

namespace {
const bw::FileImage& target() {
    // Smallest header shapes that reach both parsers; the rule matcher only
    // needs an Analysis and bytes to search.
    static const bw::FileImage image = bw::FileImage::from_bytes(
        {'M', 'Z', 0x90, 0, 3, 0, 0, 0, 4, 0, 0, 0, 0xff, 0xff, 0, 0, 0x7f, 'E', 'L', 'F', 'U', 'P', 'X', '!'}, "rules-target");
    return image;
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    using namespace bw;
    static const Analysis analysis = analyze(target());
    std::vector<std::string> errors;
    const auto rules = parse_rules(std::string_view(reinterpret_cast<const char*>(data), size), errors);
    for (const auto& r : rules)
        if (r.atoms.empty() || r.atoms.size() > 256) std::abort();  // the parser drops such rules
    for (const auto& m : match_rules(rules, analysis, target()))
        for (const auto& h : m.matched)
            if (h.offset && *h.offset >= target().size()) std::abort();
    return 0;
}
