#include "binweaver/binweaver.hpp"
#include "binweaver/version.hpp"

#include <algorithm>
#include <atomic>
#include <charconv>
#include <filesystem>
#include <fstream>
#include <map>
#include <thread>
#include <iomanip>
#include <iostream>
#include <limits>
#include <sstream>

namespace {

constexpr const char* kUsage =
    "Usage: binweaver-cli <command> [arguments]\n"
    "\n"
    "Reports\n"
    "  inspect <file> [--json | --html | --sarif | --markdown] [--no-mmap]\n"
    "  compare <a> <b> [--json | --brief] [--all] [--exit-code]\n"
    "  scan <path>... [--recursive] [--csv <out>] [--jsonl <out>] [--jobs <n>]\n"
    "  match <rules> <path>... [--recursive]\n"
    "  info <file>...                 one line per file: format, architecture, counts\n"
    "\n"
    "Tables and fields\n"
    "  list <file> <table> [--csv]    sections segments imports exports symbols\n"
    "                                 relocations resources dynamic notes\n"
    "                                 directories debug diagnostics\n"
    "  fields <file> [--csv]          every header field with its offset\n"
    "  diagnostics [--json]           the diagnostic code catalog\n"
    "\n"
    "Bytes\n"
    "  hash <file> [--all]            SHA-256; --all adds MD5, SHA-1, imphash\n"
    "  entropy <file> [--window <n>]\n"
    "  strings <file> [--min <n>] [--max <n>] [--ascii | --utf16] [--section <name>]\n"
    "  find <file> <pattern> [--text] [--max <n>]\n"
    "  extract <file> <what> <out>    section:<name> segment:<n> resource:<n>\n"
    "                                 overlay range:<offset>:<size>\n"
    "  icon <file> <out.ico> [--index <n>]\n"
    "\n"
    "Addresses\n"
    "  map <file> <address>           PE RVA or ELF virtual address to file offset\n"
    "  locate <file> <offset>         structures that contain a file offset\n"
    "\n"
    "  --help, --version\n"
    "\n"
    "Numbers are decimal or 0x-prefixed hex. Patterns are hex bytes with ??\n"
    "wildcards. Rules: docs/RULES.md. Exit status: 0 success, 1 failure or\n"
    "structural errors (inspect) or differences (compare --exit-code),\n"
    "2 usage error.\n";

std::optional<std::uint64_t> parse_number(std::string_view s) {
    int base = 10;
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s.remove_prefix(2);
        base = 16;
    }
    std::uint64_t v{};
    auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v, base);
    if (ec != std::errc{} || p != s.data() + s.size() || s.empty()) return std::nullopt;
    return v;
}

bool has_flag(int argc, char** argv, int from, std::string_view flag) {
    for (int i = from; i < argc; ++i)
        if (argv[i] == flag) return true;
    return false;
}

std::optional<std::string_view> flag_value(int argc, char** argv, int from, std::string_view flag) {
    for (int i = from; i + 1 < argc; ++i)
        if (argv[i] == flag) return argv[i + 1];
    return std::nullopt;
}

struct Flag {
    std::string_view name;
    bool takes_value;
};

// First argument from `from` on that looks like an option but is not one the
// command accepts. Values of accepted options are skipped.
std::optional<std::string_view> unknown_flag(int argc, char** argv, int from, const std::vector<Flag>& allowed) {
    for (int i = from; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg.size() < 2 || arg.substr(0, 2) != "--") continue;
        const auto it = std::find_if(allowed.begin(), allowed.end(), [&](const Flag& f) { return f.name == arg; });
        if (it == allowed.end()) return arg;
        if (it->takes_value) ++i;
    }
    return std::nullopt;
}

// Writing over the input would truncate the file while it is mapped (SIGBUS
// on POSIX) and destroy it in any case.
bool same_file(const std::filesystem::path& input, const std::filesystem::path& output) {
    std::error_code ec;
    return std::filesystem::equivalent(input, output, ec);
}

int refuse_overwrite(const char* path) {
    std::cerr << path << ": refusing to overwrite the input file\n";
    return 1;
}

int bad_option(std::string_view flag) {
    std::cerr << "unknown option " << flag << " (see --help)\n";
    return 2;
}

std::string csv(std::string_view v) {
    std::string out = "\"";
    for (char ch : v) {
        if (ch == '"') out += '"';
        out += ch;
    }
    return out + '"';
}

// Expands directories (one level, or all levels with `recursive`) into the
// regular files they contain. Missing inputs are reported on stderr.
std::vector<std::filesystem::path> collect_files(const std::vector<std::filesystem::path>& inputs, bool recursive) {
    namespace fs = std::filesystem;
    std::vector<fs::path> files;
    std::error_code ec;
    for (const auto& in : inputs) {
        if (fs::is_regular_file(in, ec)) {
            files.push_back(in);
        } else if (fs::is_directory(in, ec)) {
            const auto opts = fs::directory_options::skip_permission_denied;
            if (recursive) {
                for (fs::recursive_directory_iterator it(in, opts, ec), end; it != end; it.increment(ec))
                    if (!ec && it->is_regular_file(ec)) files.push_back(it->path());
            } else {
                for (fs::directory_iterator it(in, opts, ec), end; it != end; it.increment(ec))
                    if (!ec && it->is_regular_file(ec)) files.push_back(it->path());
            }
        } else {
            std::cerr << in.string() << ": not found\n";
        }
    }
    std::sort(files.begin(), files.end());
    return files;
}

struct Table {
    std::vector<std::string> header;
    std::vector<std::vector<std::string>> rows;
};

std::string fixed(double v, int digits) {
    std::ostringstream o;
    o << std::fixed << std::setprecision(digits) << v;
    return o.str();
}

std::optional<Table> make_table(const bw::Analysis& a, std::string_view what) {
    using bw::hex;
    Table t;
    if (what == "sections" || what == "segments") {
        t.header = {"index", "name", "kind", "offset", "size", "address", "virtual_size", "flags", "entropy"};
        for (const auto& s : what == "sections" ? a.sections : a.segments) {
            std::string e;
            if (s.entropy) e = fixed(*s.entropy, 2);
            t.rows.push_back({std::to_string(s.index), bw::printable(s.name), s.kind, hex(s.offset), hex(s.size),
                              hex(s.address), hex(s.virtual_size), s.flags_text, e});
        }
        return t;
    }
    if (what == "imports") {
        t.header = {"library", "name", "ordinal", "hint", "delayed", "iat_rva"};
        for (const auto& i : a.imports)
            t.rows.push_back({bw::printable(i.library), bw::printable(i.name), i.ordinal ? std::to_string(*i.ordinal) : "",
                              std::to_string(i.hint), i.delayed ? "yes" : "no", hex(i.thunk_rva)});
        return t;
    }
    if (what == "symbols") {
        t.header = {"table", "index", "name", "value", "size", "type", "bind", "visibility", "section", "version"};
        for (const auto& s : a.symbols)
            t.rows.push_back({s.table, std::to_string(s.index), bw::printable(s.name), hex(s.value), std::to_string(s.size),
                              s.type, s.bind, s.visibility, std::to_string(s.section_index), bw::printable(s.version)});
        return t;
    }
    if (what == "relocations") {
        t.header = {"section", "offset", "type", "symbol", "addend"};
        for (const auto& r : a.relocations)
            t.rows.push_back({r.section, hex(r.offset), r.type_name, bw::printable(r.symbol),
                              r.has_addend ? std::to_string(r.addend) : ""});
        return t;
    }
    if (what == "resources") {
        t.header = {"index", "type", "name", "language", "rva", "size", "offset"};
        for (std::size_t i = 0; i < a.resources.size(); ++i) {
            const auto& r = a.resources[i];
            t.rows.push_back({std::to_string(i), bw::printable(r.type), bw::printable(r.name), r.language, hex(r.rva),
                              hex(r.size), r.offset ? hex(*r.offset) : ""});
        }
        return t;
    }
    if (what == "dynamic") {
        t.header = {"tag", "value", "text"};
        for (const auto& d : a.dynamic) t.rows.push_back({d.tag_name, hex(d.value), bw::printable(d.text)});
        return t;
    }
    if (what == "notes") {
        t.header = {"source", "owner", "type", "offset", "description"};
        for (const auto& n : a.notes)
            t.rows.push_back({n.source, bw::printable(n.owner), n.type_name.empty() ? hex(n.type) : n.type_name,
                              hex(n.offset), bw::printable(n.description)});
        return t;
    }
    if (what == "directories") {
        t.header = {"index", "name", "address", "size", "file_offset", "status"};
        for (const auto& d : a.directories)
            t.rows.push_back({std::to_string(d.index), d.name, hex(d.address), hex(d.size),
                              d.file_offset ? hex(*d.file_offset) : "", d.status});
        return t;
    }
    if (what == "diagnostics") {
        t.header = {"severity", "code", "offset", "message"};
        for (const auto& d : a.diagnostics)
            t.rows.push_back({bw::severity_name(d.severity), d.code, hex(d.offset), bw::printable(d.message)});
        return t;
    }
    if (what == "debug") {
        t.header = {"type", "size", "rva", "pointer", "detail"};
        for (const auto& d : a.debug_entries)
            t.rows.push_back({d.type_name, hex(d.size), hex(d.rva), hex(d.pointer), bw::printable(d.detail)});
        return t;
    }
    if (what == "exports") {
        t.header = {"ordinal", "name", "rva", "forwarder"};
        for (const auto& e : a.exports)
            t.rows.push_back({std::to_string(e.ordinal), bw::printable(e.name), hex(e.rva), bw::printable(e.forwarder)});
        return t;
    }
    return std::nullopt;
}

void print_csv(const Table& t) {
    auto line = [](const std::vector<std::string>& cells) {
        for (std::size_t c = 0; c < cells.size(); ++c) std::cout << (c ? "," : "") << csv(cells[c]);
        std::cout << '\n';
    };
    line(t.header);
    for (const auto& r : t.rows) line(r);
}

void print_table(const Table& t) {
    std::vector<std::size_t> width(t.header.size());
    for (std::size_t c = 0; c < t.header.size(); ++c) width[c] = t.header[c].size();
    for (const auto& r : t.rows)
        for (std::size_t c = 0; c < r.size(); ++c) width[c] = std::max(width[c], r[c].size());
    auto line = [&](const std::vector<std::string>& cells) {
        std::string out;
        for (std::size_t c = 0; c < cells.size(); ++c) {
            out += cells[c];
            if (c + 1 < cells.size()) out.append(width[c] - cells[c].size() + 2, ' ');
        }
        while (!out.empty() && out.back() == ' ') out.pop_back();
        std::cout << out << '\n';
    };
    line(t.header);
    for (const auto& r : t.rows) line(r);
}

struct ScanRow {
    std::string path, error;
    bw::Analysis a;
};

// Analyzes every regular file under the given paths on `jobs` threads and
// writes one CSV row per file (in path order) plus a summary to stdout.
int scan(const std::vector<std::filesystem::path>& inputs, bool recursive, const std::string& csv_path,
         const std::string& jsonl_path, unsigned jobs) {
    const auto files = collect_files(inputs, recursive);
    std::vector<ScanRow> rows(files.size());
    std::atomic<std::size_t> next{0};
    auto worker = [&] {
        for (std::size_t i; (i = next++) < files.size();) {
            const auto u8 = files[i].u8string();
            rows[i].path.assign(reinterpret_cast<const char*>(u8.data()), u8.size());
            std::string e;
            auto f = bw::FileImage::open(files[i], e);
            if (!f) {
                rows[i].error = e;
                continue;
            }
            rows[i].a = bw::analyze(*f);
        }
    };
    std::vector<std::thread> pool;
    for (unsigned t = 0; t < std::max(1u, jobs); ++t) pool.emplace_back(worker);
    for (auto& t : pool) t.join();

    std::ofstream out;
    if (!csv_path.empty()) {
        out.open(csv_path, std::ios::binary);
        if (!out) {
            std::cerr << "cannot write " << csv_path << '\n';
            return 1;
        }
        out << "path,size,format,architecture,bitness,file_type,sha256,imphash,errors,warnings,heuristics,signer,signature_digest,open_error,"
               "detected_format\n";
    }
    std::ofstream jsonl;
    if (!jsonl_path.empty()) {
        jsonl.open(jsonl_path, std::ios::binary);
        if (!jsonl) {
            std::cerr << "cannot write " << jsonl_path << '\n';
            return 1;
        }
    }
    std::map<std::string, std::size_t> formats, heuristics;
    std::size_t with_errors = 0, unreadable = 0, signed_files = 0, digest_mismatch = 0;
    for (const auto& r : rows) {
        if (!r.error.empty()) ++unreadable;
        std::size_t errors = 0, warnings = 0;
        std::string heur;
        for (const auto& d : r.a.diagnostics) {
            errors += d.severity == bw::Severity::Error;
            warnings += d.severity == bw::Severity::Warning;
            if (d.code.rfind("heur.", 0) == 0 && heur.find(d.code) == std::string::npos) {
                heur += (heur.empty() ? "" : ";") + d.code;
                ++heuristics[d.code];
            }
        }
        if (r.error.empty()) {
            const auto* other = r.a.property("Detected format");
            ++formats[other ? "Unknown (" + *other + ")" : std::string(bw::format_name(r.a.format))];
        }
        with_errors += errors > 0;
        const auto* sig = r.a.signatures.empty() ? nullptr : &r.a.signatures.front();
        signed_files += sig != nullptr;
        digest_mismatch += sig && sig->digest_status == "mismatch";
        if (out)
            out << csv(r.path) << ',' << r.a.file_size << ',' << bw::format_name(r.a.format) << ',' << csv(r.a.architecture)
                << ',' << csv(r.a.bitness) << ',' << csv(r.a.file_type) << ',' << r.a.sha256 << ',' << r.a.imphash << ','
                << errors << ',' << warnings << ',' << csv(heur) << ',' << csv(sig ? sig->signer_subject : "") << ','
                << csv(sig ? sig->digest_status : "") << ',' << csv(r.error) << ','
                << csv(r.a.property("Detected format") ? *r.a.property("Detected format") : "") << '\n';
        if (jsonl) {
            jsonl << "{\"path\":" << bw::json_quote(r.path) << ",\"size\":" << r.a.file_size
                  << ",\"format\":" << bw::json_quote(bw::format_name(r.a.format))
                  << ",\"architecture\":" << bw::json_quote(r.a.architecture) << ",\"file_type\":" << bw::json_quote(r.a.file_type)
                  << ",\"sha256\":" << bw::json_quote(r.a.sha256) << ",\"imphash\":" << bw::json_quote(r.a.imphash)
                  << ",\"errors\":" << errors << ",\"warnings\":" << warnings << ",\"diagnostics\":[";
            for (std::size_t k = 0; k < r.a.diagnostics.size(); ++k)
                jsonl << (k ? "," : "") << bw::json_quote(r.a.diagnostics[k].code);
            jsonl << "],\"signer\":" << bw::json_quote(sig ? sig->signer_subject : "")
                  << ",\"open_error\":" << bw::json_quote(r.error) << "}\n";
        }
    }
    std::cout << "scanned " << rows.size() << " files (" << unreadable << " unreadable)\n";
    for (const auto& [k, v] : formats) std::cout << "  " << std::left << std::setw(10) << k << ' ' << v << '\n';
    std::cout << "with structural errors: " << with_errors << "\nembedded Authenticode signatures: " << signed_files
              << " (" << digest_mismatch << " with digest mismatch)\n";
    if (!heuristics.empty()) {
        std::cout << "heuristic observations (files):\n";
        for (const auto& [k, v] : heuristics) std::cout << "  " << std::left << std::setw(36) << k << v << '\n';
    }
    return 0;
}

int usage() {
    std::cerr << kUsage;
    return 2;
}

// Runs a rule file over files and directories; see docs/RULES.md.
int run_match(int argc, char** argv) {
    using namespace bw;
    std::string e;
    if (argc < 4) return usage();
    std::ifstream in(argv[2], std::ios::binary);
    if (!in) {
        std::cerr << "cannot read " << argv[2] << '\n';
        return 1;
    }
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::vector<std::string> errors;
    const auto rules = parse_rules(text, errors);
    for (const auto& er : errors) std::cerr << argv[2] << ": " << er << '\n';
    if (!errors.empty()) return 2;
    bool recursive = false;
    std::vector<std::filesystem::path> inputs;
    for (int i = 3; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--recursive") recursive = true;
        else if (arg.rfind("--", 0) == 0) return bad_option(arg);
        else inputs.emplace_back(argv[i]);
    }
    const auto files = collect_files(inputs, recursive);
    std::size_t matched_files = 0, unreadable = 0;
    for (const auto& p : files) {
        auto f = FileImage::open(p, e);
        if (!f) {
            std::cerr << p.string() << ": " << e << '\n';
            ++unreadable;
            continue;
        }
        const auto an = analyze(*f);
        const auto hits = match_rules(rules, an, *f);
        matched_files += !hits.empty();
        for (const auto& h : hits) {
            std::cout << h.rule;
            for (std::size_t t = 0; t < h.tags.size(); ++t) std::cout << (t ? "," : " [") << h.tags[t];
            std::cout << (h.tags.empty() ? "" : "]") << ' ' << p.string();
            for (const auto& m : h.matched) std::cout << ' ' << m.id << (m.offset ? "@" + hex(*m.offset) : std::string());
            std::cout << '\n';
        }
    }
    std::cerr << rules.size() << " rule(s), " << files.size() << " file(s), " << matched_files << " matched, "
              << unreadable << " unreadable\n";
    return unreadable ? 1 : 0;
}

// One summary line per file; exit status 1 if any file has errors.
int run_info(int argc, char** argv) {
    using namespace bw;
    if (auto bad = unknown_flag(argc, argv, 2, {})) return bad_option(*bad);
    int status = 0;
    for (int i = 2; i < argc; ++i) {
        const auto an = analyze(std::filesystem::path(argv[i]));
        std::size_t errors = 0, warnings = 0;
        for (const auto& d : an.diagnostics) {
            errors += d.severity == Severity::Error;
            warnings += d.severity == Severity::Warning;
        }
        std::cout << argv[i] << ": ";
        if (!an.diagnostics.empty() && an.diagnostics[0].code == "file.open") {
            std::cout << an.diagnostics[0].message << '\n';
            status = 1;
            continue;
        }
        if (an.format == Format::Unknown) {
            const auto* other = an.property("Detected format");
            std::cout << (other ? *other + " (not parsed)" : std::string("unknown format"));
        } else {
            std::cout << format_name(an.format) << ' ' << an.architecture << ' ' << an.file_type << ", "
                      << an.sections.size() << " sections";
        }
        std::cout << ", " << an.file_size << " bytes, " << errors << " errors, " << warnings << " warnings\n";
        if (errors) status = 1;
    }
    return status;
}

// Prints one report; exit status 1 when the file has structural errors.
int run_inspect(int argc, char** argv) {
    using namespace bw;
    std::string e;
    if (auto bad = unknown_flag(argc, argv, 3,
                                {{"--json", false}, {"--html", false}, {"--sarif", false}, {"--markdown", false},
                                 {"--no-mmap", false}}))
        return bad_option(*bad);
    const auto mode = has_flag(argc, argv, 3, "--no-mmap") ? FileImage::Mode::Read : FileImage::Mode::Auto;
    auto f = FileImage::open(argv[2], e, FileImage::kDefaultMaxSize, mode);
    Analysis a = f ? analyze(*f) : analyze(argv[2]);
    if (has_flag(argc, argv, 3, "--json")) std::cout << json_report(a);
    else if (has_flag(argc, argv, 3, "--html")) std::cout << html_report(a);
    else if (has_flag(argc, argv, 3, "--sarif")) std::cout << sarif_report(a);
    else if (has_flag(argc, argv, 3, "--markdown")) std::cout << markdown_report(a);
    else std::cout << text_report(a);
    return a.has_errors() ? 1 : 0;
}

// The diagnostic catalog as aligned text or a JSON array.
int run_diagnostics(int argc, char** argv) {
    using namespace bw;
    if (auto bad = unknown_flag(argc, argv, 2, {{"--json", false}})) return bad_option(*bad);
    if (has_flag(argc, argv, 2, "--json")) {
        std::cout << "[\n";
        const auto& catalog = diagnostic_catalog();
        for (std::size_t i = 0; i < catalog.size(); ++i) {
            const auto& d = catalog[i];
            std::cout << "  {\"code\": " << json_quote(d.code) << ", \"severity\": " << json_quote(severity_name(d.severity))
                      << ", \"summary\": " << json_quote(d.summary) << ", \"retired\": " << (d.retired ? "true" : "false")
                      << (i + 1 < catalog.size() ? "},\n" : "}\n");
        }
        std::cout << "]\n";
        return 0;
    }
    for (const auto& d : diagnostic_catalog())
        std::cout << std::left << std::setw(8) << severity_name(d.severity) << std::setw(36) << d.code << d.summary << '\n';
    return 0;
}

// Parses scan's options and runs scan().
int run_scan(int argc, char** argv) {
    using namespace bw;
    std::vector<std::filesystem::path> inputs;
    std::string csv_path, jsonl_path;
    bool recursive = false;
    unsigned jobs = std::max(1u, std::thread::hardware_concurrency());
    for (int i = 2; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--recursive") recursive = true;
        else if (arg == "--csv" && i + 1 < argc) csv_path = argv[++i];
        else if (arg == "--jsonl" && i + 1 < argc) jsonl_path = argv[++i];
        else if (arg == "--jobs" && i + 1 < argc) {
            auto v = parse_number(argv[++i]);
            if (!v || *v == 0 || *v > 256) return usage();
            jobs = static_cast<unsigned>(*v);
        } else if (arg.rfind("--", 0) == 0) return bad_option(arg);
        else inputs.emplace_back(argv[i]);
    }
    return inputs.empty() ? usage() : scan(inputs, recursive, csv_path, jsonl_path, jobs);
}

// Writes a section, segment, resource, the overlay or a raw range to a file.
int run_extract(const bw::FileImage& file, int argc, char** argv) {
    using namespace bw;
    if (argc < 5) return usage();
    const auto an = analyze(file);
    const std::string what = argv[3];
    std::optional<ByteRange> r;
    auto index_of = [&](std::size_t prefix) { return parse_number(std::string_view(what).substr(prefix)); };
    if (what.rfind("section:", 0) == 0) {
        for (const auto& s : an.sections)
            if (s.name == what.substr(8) && s.file_range_valid && s.size) { r = ByteRange{s.offset, s.size}; break; }
    } else if (what.rfind("segment:", 0) == 0) {
        if (auto i = index_of(8); i && *i < an.segments.size() && an.segments[*i].file_range_valid)
            r = ByteRange{an.segments[*i].offset, an.segments[*i].size};
    } else if (what.rfind("resource:", 0) == 0) {
        if (auto i = index_of(9); i && *i < an.resources.size() && an.resources[*i].offset)
            r = ByteRange{*an.resources[*i].offset, an.resources[*i].size};
    } else if (what == "overlay") {
        for (const auto& s : an.structures)
            if (s.kind == "overlay") r = ByteRange{s.offset, s.size};
    } else if (what.rfind("range:", 0) == 0) {
        const auto colon = what.find(':', 6);
        if (colon != std::string::npos) {
            auto off = parse_number(std::string_view(what).substr(6, colon - 6));
            auto len = parse_number(std::string_view(what).substr(colon + 1));
            if (off && len) r = ByteRange{*off, *len};
        }
    } else {
        return usage();
    }
    if (!r || !file.contains(r->offset, r->size)) {
        std::cerr << "nothing to extract for '" << what << "' (missing, not file-backed or outside the file)\n";
        return 1;
    }
    if (same_file(argv[2], argv[4])) return refuse_overwrite(argv[4]);
    std::ofstream out(argv[4], std::ios::binary);
    out.write(reinterpret_cast<const char*>(file.bytes().data() + r->offset), static_cast<std::streamsize>(r->size));
    if (!out) {
        std::cerr << "cannot write " << argv[4] << '\n';
        return 1;
    }
    std::cout << "wrote " << r->size << " bytes from [" << hex(r->offset) << ", +" << hex(r->size) << ")\n";
    return 0;
}

// Printable strings of the whole file or one section.
int run_strings(const bw::FileImage& file, int argc, char** argv) {
    using namespace bw;
    StringOptions o;
    if (auto m = flag_value(argc, argv, 3, "--min")) {
        auto v = parse_number(*m);
        if (!v || *v == 0) return usage();
        o.min_length = static_cast<std::size_t>(*v);
    }
    if (auto m = flag_value(argc, argv, 3, "--max")) {
        auto v = parse_number(*m);
        if (!v) return usage();
        o.max_count = *v ? static_cast<std::size_t>(*v) : std::numeric_limits<std::size_t>::max();  // 0: no limit
    }
    if (has_flag(argc, argv, 3, "--ascii")) o.utf16 = false;
    if (has_flag(argc, argv, 3, "--utf16")) o.ascii = false;
    std::uint64_t base = 0;
    auto bytes = file.bytes();
    if (auto name = flag_value(argc, argv, 3, "--section")) {
        const auto an = analyze(file);
        const auto it = std::find_if(an.sections.begin(), an.sections.end(), [&](const Section& s) {
            return s.name == *name && s.file_range_valid && s.size && file.contains(s.offset, s.size);
        });
        if (it == an.sections.end()) {
            std::cerr << "no file-backed section named '" << *name << "'\n";
            return 1;
        }
        base = it->offset;
        bytes = bytes.subspan(static_cast<std::size_t>(it->offset), static_cast<std::size_t>(it->size));
    }
    const auto scan = extract_strings(bytes, o);
    for (const auto& s : scan.strings)
        std::cout << std::setw(12) << hex(base + s.offset) << (s.utf16 ? "  u16  " : "  asc  ") << printable(s.text)
                  << '\n';
    if (scan.truncated) std::cerr << "output truncated at " << o.max_count << " strings (--max)\n";
    return 0;
}

// Prints the offset of each pattern match; exit status 1 when there is none.
int run_find(const bw::FileImage& file, int argc, char** argv) {
    using namespace bw;
    std::string e;
    if (argc < 4) return usage();
    auto p = parse_pattern(argv[3], has_flag(argc, argv, 4, "--text"), e);
    if (!p) {
        std::cerr << e << '\n';
        return 2;
    }
    std::uint64_t max = 100;
    if (auto m = flag_value(argc, argv, 4, "--max")) {
        auto v = parse_number(*m);
        if (!v) return usage();
        max = *v ? *v : std::numeric_limits<std::uint64_t>::max();  // 0: no limit
    }
    std::uint64_t from = 0, found = 0;
    while (found < max) {
        auto hit = find_pattern(file.bytes(), *p, from);
        if (!hit) break;
        std::cout << hex(*hit) << '\n';
        ++found;
        from = *hit + 1;
    }
    return found ? 0 : 1;
}

// Rebuilds an .ico file from a PE icon group.
int run_icon(const bw::FileImage& file, int argc, char** argv) {
    using namespace bw;
    if (argc < 4) return usage();
    std::uint64_t index = 0;
    if (auto m = flag_value(argc, argv, 4, "--index")) {
        auto v = parse_number(*m);
        if (!v) return usage();
        index = *v;
    }
    const auto an = analyze(file);
    std::string why;
    if (same_file(argv[2], argv[3])) return refuse_overwrite(argv[3]);
    auto ico = extract_icon(an, file, static_cast<std::size_t>(index), &why);
    if (!ico) {
        std::cerr << "no icon: " << why << " (" << icon_group_count(an) << " icon group(s))\n";
        return 1;
    }
    std::ofstream out(argv[3], std::ios::binary);
    out.write(reinterpret_cast<const char*>(ico->data()), static_cast<std::streamsize>(ico->size()));
    if (!out) {
        std::cerr << "cannot write " << argv[3] << '\n';
        return 1;
    }
    std::cout << "wrote " << ico->size() << " bytes, " << ((*ico)[4] | ((*ico)[5] << 8)) << " image(s), group " << index
              << " of " << icon_group_count(an) << '\n';
    return 0;
}

// Structural and byte diff of argv[2] and argv[3].
int run_compare(const bw::FileImage& file, int argc, char** argv) {
    using namespace bw;
    std::string e;
    if (argc < 4) return usage();
    auto b = FileImage::open(argv[3], e);
    if (!b) {
        std::cerr << argv[3] << ": " << e << '\n';
        return 1;
    }
    DiffOptions options;
    options.include_unchanged = has_flag(argc, argv, 4, "--all");
    const auto d = diff_structure(analyze(file), file, analyze(*b), *b, options);
    const bool differs = d.raw.changed > 0 || d.raw.size_a != d.raw.size_b ||
                         d.count(ChangeKind::Added) + d.count(ChangeKind::Removed) + d.count(ChangeKind::Modified) > 0;
    if (has_flag(argc, argv, 4, "--json")) {
        std::cout << json_report(d);
    } else if (has_flag(argc, argv, 4, "--brief")) {
        std::cout << (differs ? "differ" : "identical") << ": " << d.raw.changed << " bytes changed, "
                  << d.count(ChangeKind::Added) << " added, " << d.count(ChangeKind::Removed) << " removed, "
                  << d.count(ChangeKind::Modified) << " modified\n";
    } else {
        std::cout << text_report(d);
    }
    return has_flag(argc, argv, 4, "--exit-code") && differs ? 1 : 0;
}

} // namespace

int main(int argc, char** argv) {
    using namespace bw;
    if (argc < 2) return usage();
    const std::string c = argv[1];
    std::string e;

    if (c == "--help" || c == "-h" || c == "help") {
        std::cout << kUsage;
        return 0;
    }
    if (c == "--version" || c == "version") {
        std::cout << "binweaver-cli " << kVersion << '\n';
        return 0;
    }

    if (c == "diagnostics") return run_diagnostics(argc, argv);
    if (argc < 3) return usage();

    if (c == "match") return run_match(argc, argv);
    if (c == "scan") return run_scan(argc, argv);
    if (c == "info") return run_info(argc, argv);
    if (c == "inspect") return run_inspect(argc, argv);

    const std::pair<std::string_view, std::vector<Flag>> command_flags[] = {
        {"hash", {{"--all", false}}},
        {"entropy", {{"--window", true}}},
        {"compare", {{"--json", false}, {"--all", false}, {"--brief", false}, {"--exit-code", false}}},
        {"locate", {}},
        {"map", {}},
        {"icon", {{"--index", true}}},
        {"fields", {{"--csv", false}}},
        {"list", {{"--csv", false}}},
        {"extract", {}},
        {"strings", {{"--min", true}, {"--max", true}, {"--ascii", false}, {"--utf16", false}, {"--section", true}}},
        {"find", {{"--text", false}, {"--max", true}}},
    };
    const auto known = std::find_if(std::begin(command_flags), std::end(command_flags),
                                    [&](const auto& cf) { return cf.first == c; });
    if (known == std::end(command_flags)) return usage();
    if (auto bad = unknown_flag(argc, argv, 3, known->second)) return bad_option(*bad);

    auto a = FileImage::open(argv[2], e);
    if (!a) {

        std::cerr << argv[2] << ": " << e << '\n';
        return 1;
    }
    if (c == "hash") {
        if (!has_flag(argc, argv, 3, "--all")) {
            std::cout << sha256(a->bytes()) << '\n';
            return 0;
        }
        std::cout << "md5      " << md5(a->bytes()) << "\nsha1     " << sha1(a->bytes()) << "\nsha256   "
                  << sha256(a->bytes()) << '\n';
        const auto an = analyze(*a);
        if (!an.imphash.empty()) std::cout << "imphash  " << an.imphash << '\n';
        return 0;
    }
    if (c == "entropy") {
        std::cout << std::fixed << std::setprecision(4) << entropy(a->bytes()) << " bits/byte\n";
        if (auto w = flag_value(argc, argv, 3, "--window")) {
            auto window = parse_number(*w);
            if (!window || *window == 0) return usage();
            for (const auto& x : entropy_windows(a->bytes(), *window))
                std::cout << std::setw(14) << hex(x.offset) << std::setw(12) << x.size << "  " << x.entropy << '\n';
        }
        return 0;
    }
    if (c == "compare") return run_compare(*a, argc, argv);
    if (c == "locate" || c == "map") {
        if (argc < 4) return usage();
        auto n = parse_number(argv[3]);
        if (!n) return usage();
        const auto an = analyze(*a);
        if (c == "map") {
            auto m = address_to_offset(an, *n);
            // PE mappings are RVAs; accept a VA (as debuggers show them) when it is not a valid RVA.
            if (m.status == MapStatus::Unmapped && an.format == Format::PE && an.image_base && *n >= an.image_base) {
                const auto rva = *n - an.image_base;
                if (auto by_rva = address_to_offset(an, rva); by_rva.status != MapStatus::Unmapped) {
                    std::cout << hex(*n) << " is a VA: RVA " << hex(rva) << '\n';
                    m = by_rva;
                    *n = rva;
                }
            }
            if (m.status == MapStatus::FileBacked) std::cout << hex(*n) << " -> file offset " << hex(m.offset) << " (" << m.mapping << ")\n";
            else if (m.status == MapStatus::ZeroFill) std::cout << hex(*n) << " is mapped by " << m.mapping << " but zero-filled (no file bytes)\n";
            else std::cout << hex(*n) << " is not mapped by any section or segment\n";
            return m.status == MapStatus::FileBacked ? 0 : 1;
        }
        if (*n >= an.file_size) {
            std::cerr << "offset is beyond the end of the file\n";
            return 1;
        }
        for (const auto& r : locate(an, *n))
            std::cout << std::left << std::setw(12) << r.kind << std::setw(32) << r.name << '[' << hex(r.offset) << ", +"
                      << hex(r.size) << ")\n";
        for (auto addr : offset_to_addresses(an, *n)) std::cout << "mapped at   " << hex(addr) << '\n';
        return 0;
    }
    if (c == "icon") return run_icon(*a, argc, argv);
    if (c == "list") {
        if (argc < 4) return usage();
        const auto table = make_table(analyze(*a), argv[3]);
        if (!table) return usage();
        if (has_flag(argc, argv, 4, "--csv")) print_csv(*table);
        else print_table(*table);
        return 0;
    }
    if (c == "fields") {
        const auto an = analyze(*a);
        if (has_flag(argc, argv, 3, "--csv")) {
            Table t;
            t.header = {"offset", "size", "structure", "field", "value", "text"};
            for (const auto& fld : header_fields(an, *a))
                t.rows.push_back({hex(fld.offset), std::to_string(fld.size), fld.structure, fld.name, hex(fld.value),
                                  printable(fld.text)});
            print_csv(t);
            return 0;
        }
        for (const auto& fld : header_fields(an, *a))
            std::cout << std::setw(10) << hex(fld.offset) << "  " << std::left << std::setw(44) << (fld.structure + "." + fld.name)
                      << std::right << fld.text << '\n';
        return 0;
    }
    if (c == "extract") return run_extract(*a, argc, argv);
    if (c == "strings") return run_strings(*a, argc, argv);
    if (c == "find") return run_find(*a, argc, argv);
    return usage();
}
