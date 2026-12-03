#include "internal.hpp"

#include <algorithm>

namespace bw {
namespace {
std::string utf8_path(const std::filesystem::path& p) {
    const auto u8 = p.u8string();
    return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

// Names a few common formats BinWeaver does not parse, so that
// format.unknown can say what the file probably is.
const char* other_format(std::span<const std::uint8_t> b) {
    const ByteView v(b, Endian::Big);
    const auto magic = v.u32(0);
    if (!magic) return nullptr;
    switch (*magic) {
    case 0xfeedface: case 0xcefaedfe: return "Mach-O 32-bit";
    case 0xfeedfacf: case 0xcffaedfe: return "Mach-O 64-bit";
    case 0xcafebabe: {
        // Shared by universal Mach-O (followed by a small architecture count)
        // and Java class files (followed by minor/major version, major >= 45).
        const auto next = v.u32(4);
        return next && *next < 45 ? "Mach-O universal binary" : "Java class file";
    }
    case 0x0061736d: return "WebAssembly module";
    case 0x504b0304: return "ZIP archive (also JAR, APK, Office documents)";
    case 0x25504446: return "PDF document";
    case 0x7f454c46: return nullptr;
    default: break;
    }
    if (b[0] == 0x1f && b[1] == 0x8b) return "gzip data";
    if (b[0] == '#' && b[1] == '!') return "script with a #! interpreter line";
    return nullptr;
}
} // namespace

Analysis analyze(const std::filesystem::path& p, const AnalyzeOptions& options) {
    std::string e;
    auto f = FileImage::open(p, e);
    if (!f) {
        Analysis a;
        a.path = utf8_path(p);
        detail::diag(a, "file.open", e, 0);
        return a;
    }
    return analyze(*f, options);
}

Analysis analyze(const FileImage& f, const AnalyzeOptions& options) {
    Analysis a;
    a.path = utf8_path(f.path());
    a.file_size = f.size();
    a.sha256 = sha256(f.bytes());
    const auto b = f.bytes();
    if (b.size() >= 2 && b[0] == 'M' && b[1] == 'Z') {
        a.format = Format::PE;
        detail::parse_pe(f, a, options);
    } else if (b.size() >= 4 && b[0] == 0x7f && b[1] == 'E' && b[2] == 'L' && b[3] == 'F') {
        a.format = Format::ELF;
        detail::parse_elf(f, a, options);
    }
    if (a.format != Format::Unknown) {
        if (options.heuristics) detail::run_heuristics(f, a);
    } else {
        const char* other = other_format(f.bytes());
        detail::diag(a, "format.unknown",
                     other ? std::string("Not a PE or ELF file; looks like a ") + other + "."
                           : std::string("Unrecognized PE/ELF signature."),
                     0);
        if (other) detail::add_property(a, "Detected format", other);
    }
    return a;
}

MappedOffset address_to_offset(const Analysis& a, std::uint64_t address) {
    // Later mappings win for PE (sections override the header mapping), so
    // search in reverse insertion order.
    for (auto it = a.mappings.rbegin(); it != a.mappings.rend(); ++it) {
        const auto& m = *it;
        if (!subrange_of(m.address, m.memory_size, address, 1)) continue;
        const auto delta = address - m.address;
        if (delta >= m.file_size) return {MapStatus::ZeroFill, 0, m.name};
        auto off = checked_add(m.offset, delta);
        if (!off || *off >= a.file_size) return {MapStatus::ZeroFill, 0, m.name};
        return {MapStatus::FileBacked, *off, m.name};
    }
    return {};
}

std::vector<std::uint64_t> offset_to_addresses(const Analysis& a, std::uint64_t offset) {
    std::vector<std::uint64_t> out;
    for (const auto& m : a.mappings) {
        if (!subrange_of(m.offset, m.file_size, offset, 1)) continue;
        auto addr = checked_add(m.address, offset - m.offset);
        if (addr && std::find(out.begin(), out.end(), *addr) == out.end()) out.push_back(*addr);
    }
    return out;
}

std::vector<Region> locate(const Analysis& a, std::uint64_t offset) {
    std::vector<Region> out;
    auto consider = [&](const std::string& name, const std::string& kind, std::uint64_t off, std::uint64_t size) {
        if (size && subrange_of(off, size, offset, 1)) out.push_back({name, kind, off, size});
    };
    for (const auto& r : a.structures) consider(r.name, r.kind, r.offset, r.size);
    for (const auto& s : a.sections) consider(s.name, "section", s.offset, s.size);
    for (const auto& s : a.segments) consider(s.name, "segment", s.offset, s.size);
    for (const auto& d : a.directories)
        if (d.file_offset) consider(d.name, "directory", *d.file_offset, d.size);
    std::stable_sort(out.begin(), out.end(), [](const Region& x, const Region& y) { return x.size < y.size; });
    return out;
}

} // namespace bw
