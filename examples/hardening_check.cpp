// Reports common exploit-mitigation flags for PE and ELF files and exits
// non-zero when a required one is missing; usable as a CI gate:
//   binweaver-hardening-check build/app.exe build/libfoo.so
// Only header-level flags are checked. A set flag says the loader is asked
// to apply the mitigation; it does not prove the code is free of bypasses.
#include "binweaver/binweaver.hpp"

#include <cstdio>

namespace {
bool report(const char* name, bool ok, const char* detail) {
    if (*detail) std::printf("  %-28s %-4s %s\n", name, ok ? "ok" : "MISS", detail);
    else std::printf("  %-28s %s\n", name, ok ? "ok" : "MISS");
    return ok;
}
bool imports_symbol(const bw::Analysis& a, bool (*match)(std::string_view)) {
    for (const auto& s : a.symbols)
        if (s.section_index == 0 && match(s.name)) return true;  // undefined: resolved from a library
    return false;
}

bool property_is(const bw::Analysis& a, const char* key, std::string_view prefix) {
    const auto* v = a.property(key);
    return v && v->compare(0, prefix.size(), prefix) == 0;
}
} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <file>...\n", argv[0]);
        return 2;
    }
    int failures = 0;
    for (int i = 1; i < argc; ++i) {
        const auto a = bw::analyze(argv[i]);
        std::printf("%s (%s, %s)\n", argv[i], bw::format_name(a.format), a.file_type.c_str());
        bool ok = !a.has_errors();
        if (!ok) std::printf("  structural errors; flags below may be unreliable\n");

        if (a.format == bw::Format::PE) {
            ok &= report("ASLR (DYNAMIC_BASE)", property_is(a, "ASLR (DYNAMIC_BASE)", "set"), "");
            ok &= report("DEP (NX_COMPAT)", property_is(a, "DEP (NX_COMPAT)", "set"), "");
            const auto* chars = a.property("DllCharacteristics");
            const bool cfg = chars && chars->find("GUARD_CF") != std::string::npos;
            report("Control Flow Guard", cfg, "(informational)");
            report("CET shadow stack", property_is(a, "CET shadow stack (CET_COMPAT)", "set"), "(informational)");
            if (a.bitness == "64-bit")
                ok &= report("High-entropy ASLR", chars && chars->find("HIGH_ENTROPY_VA") != std::string::npos, "");
            const auto* cookie = a.property("Security cookie (/GS)");
            report("Security cookie (/GS)", cookie && *cookie != "none", "(informational, load config)");
            if (a.bitness == "32-bit") {
                // SEH-based images need a handler table; NO_SEH images have nothing to protect.
                const bool no_seh = chars && chars->find("NO_SEH") != std::string::npos;
                const auto* safeseh = a.property("SafeSEH handlers");
                report("SafeSEH", no_seh || (safeseh && *safeseh != "no table"), no_seh ? "(NO_SEH)" : "(informational)");
            }

        } else if (a.format == bw::Format::ELF) {
            const bool pie = a.file_type.find("PIE") != std::string::npos || a.file_type == "Shared object";
            ok &= report("PIE / position independent", pie, a.file_type.c_str());
            ok &= report("Non-executable stack", property_is(a, "Stack", "non-executable"), "(PT_GNU_STACK)");
            ok &= report("RELRO", a.property("RELRO") != nullptr, "(PT_GNU_RELRO)");
            report("BIND_NOW (full RELRO)", a.property("BIND_NOW") != nullptr, "(informational)");
            if (a.architecture == "x86-64" || a.architecture == "x86") {
                const auto* f = a.property("x86 features (GNU property)");
                report("CET IBT", f && f->find("IBT") != std::string::npos, "(informational, GNU property)");
                report("CET shadow stack", f && f->find("SHSTK") != std::string::npos, "(informational, GNU property)");
            } else if (a.architecture == "AArch64") {
                const auto* f = a.property("AArch64 features (GNU property)");
                report("BTI", f && f->find("BTI") != std::string::npos, "(informational, GNU property)");
                report("Pointer authentication", f && f->find("PAC") != std::string::npos, "(informational, GNU property)");
            }
            report("Stack protector", imports_symbol(a, [](std::string_view n) { return n == "__stack_chk_fail"; }),
                   "(informational, __stack_chk_fail)");
            report("FORTIFY_SOURCE", imports_symbol(a, [](std::string_view n) {
                       return n.size() > 6 && n.substr(0, 2) == "__" && n.substr(n.size() - 4) == "_chk";

                   }),
                   "(informational, __*_chk calls)");

        } else {
            std::printf("  not a PE or ELF file\n");
            ok = false;
        }
        failures += ok ? 0 : 1;
    }
    return failures ? 1 : 0;
}
