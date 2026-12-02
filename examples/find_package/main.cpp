// Prints a one-line summary per file:
//   binweaver-summary app.exe libfoo.so
#include <binweaver/binweaver.hpp>
#include <binweaver/version.hpp>

#include <cstdio>

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "binweaver %s\nusage: %s <file>...\n", bw::kVersion, argv[0]);
        return 2;
    }
    int status = 0;
    for (int i = 1; i < argc; ++i) {
        const auto a = bw::analyze(argv[i]);
        std::printf("%s: %s %s %s, %zu sections, %zu diagnostics\n", argv[i], bw::format_name(a.format),
                    a.architecture.c_str(), a.file_type.c_str(), a.sections.size(), a.diagnostics.size());
        if (a.has_errors()) status = 1;
    }
    return status;
}
