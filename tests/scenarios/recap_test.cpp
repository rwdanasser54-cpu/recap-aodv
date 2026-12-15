// tests/scenarios/recap_test.cpp
// RECAP-AODV test harness and metrics, C++17, standard library + POSIX only.
// Owner: Rwda. Contract sections 4, 5, 6, 7, 9, 11 and 12.
//
// One program replaces the harness scripts that used to live in this folder
// and in scripts/: the whole project is C++, so the test tooling is C++ too.
//
//   ./build/recap_test s1            # one scenario
//   ./build/recap_test all           # the five, in order, one line each
//   ./build/recap_test metrics results/s1_baseline.log --src A --dest E
//
// What a scenario does, exactly as section 12 defines it:
//   * preflight: refuse with one clear line and exit 2 when ./build/recap_node
//     or config/node_A.json .. node_E.json is missing (no traceback);
//   * start the five node processes, wait for readiness (BOOT + HELLO in the
//     node's log) instead of sleeping blindly;
//   * drive the scenario: baseline traffic, kill -9 and restart, restart with
//     the alternate path in use, an old-generation replay, a forged epoch;
//   * read the section 11 log, compute the section 12 numbers, and write
//     results/sN.json, results/sN.txt and the merged results/sN_<name>.log.
//
// Nothing here modifies another member's source file, and nothing leaves
// localhost: the nodes and the injector only use 127.0.0.1.

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <set>
#include <signal.h>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace recap_test {

// ---------------------------------------------------------------------------
// Contract section 4: the topology. One machine, 127.0.0.1, five processes.
// ---------------------------------------------------------------------------

const char* const NODES[] = {"A", "B", "C", "D", "E"};
const int NODE_COUNT = 5;
const int PORT_A = 5001;

const char* const SOURCE = "A";
const char* const DEST = "E";

int port_of(const std::string& node) {
    for (int i = 0; i < NODE_COUNT; ++i) {
        if (node == NODES[i]) return PORT_A + i;
    }
    return 0;
}

std::vector<std::string> neighbours_of(const std::string& node) {
    if (node == "A") return {"B", "C"};
    if (node == "B") return {"A", "E"};
    if (node == "C") return {"A", "D"};
    if (node == "D") return {"C", "E"};
    if (node == "E") return {"B", "D"};
    return {};
}

// Contract section 7: the frozen constants. Never re-typed in a scenario.
const long long HELLO_INTERVAL_MS = 1000;
const long long NEIGHBOR_TIMEOUT_MS = 3000;
const long long RECONCILE_STEP_MS = 1000;
const long long RECONCILE_ATTEMPTS = 5;
const long long ROUTE_LIFETIME_MS = 30000;
const long long RREQ_TTL = 8;
const long long RREP_WAIT_MS = 2000;
const long long RREQ_RETRIES = 2;
const long long REQUEST_CACHE_MS = 10000;
const long long REPLAY_WINDOW = 64;
const long long MAX_DATAGRAM_BYTES = 1400;
const long long DEST_SEQ_STEP = 1;
const long long BOOT_EPOCH_START = 1;

// Contract section 11: the log line, in order. A line missing a key is counted.
const char* const LOG_KEYS[] = {
    "ts", "node", "event", "peer", "msg", "packet_id", "tx",
    "sender_epoch", "expected_receiver_epoch", "current_epoch",
    "link_sequence", "result", "reason", "extra",
};
const int LOG_KEY_COUNT = 14;

// The frozen event and message names (docs/DECISIONS.md, 2026-12-12).
const char* const EV_BOOT = "BOOT";
const char* const EV_SEND = "MSG_SEND";
const char* const EV_RECV = "MSG_RECV";
const char* const EV_DROP = "MSG_DROP";
const char* const EV_RETRY = "RETRY_PENDING";

const char* const REJOIN_HANDSHAKE[] = {
    "REJOIN_ANNOUNCE", "CHALLENGE", "EPOCH_PROOF",
    "REJOIN_ACK", "REJOIN_CONFIRM", "REJOIN_READY",
};
const int REJOIN_STEP_COUNT = 6;

// Harness waits. These are how long the test waits for the team's code, not
// protocol numbers: they are deliberately generous multiples of section 7.
const double READY_TIMEOUT_S = 3.0 * static_cast<double>(NEIGHBOR_TIMEOUT_MS) / 1000.0 + 6.0;  // 15 s
const double DATA_TIMEOUT_S = 40.0;
const double RECOVERY_TIMEOUT_S = 20.0;
const double STOP_GRACE_S = 3.0;
const double RESTART_DELAY_S = 1.0;  // contract section 12, scenario 2: "بعد ثانية"
const double POLL_S = 0.1;

// Scenario traffic. A test parameter, not a protocol constant.
const long long EXPECTED_PACKETS = 50;
const char* const PACKET_RANGE = "1-50";

// Section 5 frame format. One ambiguity: does the HMAC cover the 0x1F separator
// as well as the JSON prefix? Settled 2026-12-15: the prefix only, which is what
// the section 5 worked example computes (8a01db65... for the example frame).
// Flipping this shows up as reason=HMAC_FAIL on every injected packet.
const bool MAC_COVERS_SEPARATOR = false;
// Where a DATA frame carries the epoch. Section 6 shows boot_epoch on HELLO,
// REJOIN_ANNOUNCE, EPOCH_PROOF, REJOIN_ACK and REJOIN_CONFIRM, so that is the
// spelling used here; a node that uses another name answers HMAC_FAIL/REPLAY.
const char* const FRAME_EPOCH_FIELD = "boot_epoch";

const int EXIT_PASS = 0;
const int EXIT_FAIL = 1;
const int EXIT_PREREQ = 2;

// ---------------------------------------------------------------------------
// Time and small helpers
// ---------------------------------------------------------------------------

std::int64_t now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

std::string now_iso() {
    std::time_t t = std::time(nullptr);
    std::tm tm_utc {};
    gmtime_r(&t, &tm_utc);
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d+00:00",
                  tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                  tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec);
    return std::string(buf);
}

void sleep_s(double seconds) {
    if (seconds <= 0.0) return;
    const auto ns = static_cast<long long>(seconds * 1e9);
    struct timespec ts;
    ts.tv_sec = static_cast<time_t>(ns / 1000000000LL);
    ts.tv_nsec = static_cast<long>(ns % 1000000000LL);
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
}

std::string trim(const std::string& in) {
    const std::size_t first = in.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return std::string();
    const std::size_t last = in.find_last_not_of(" \t\r\n");
    return in.substr(first, last - first + 1);
}

bool starts_with(const std::string& text, const std::string& prefix) {
    return text.size() >= prefix.size() && text.compare(0, prefix.size(), prefix) == 0;
}

std::string join(const std::vector<std::string>& parts, const std::string& sep) {
    std::string out;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i) out += sep;
        out += parts[i];
    }
    return out;
}

// ---------------------------------------------------------------------------
// A small JSON reader and writer. The config files and the section 11 log
// lines are JSON, so the tool has to read JSON without a library.
// ---------------------------------------------------------------------------

struct Json {
    enum Type { Null, Bool, Num, Str, Arr, Obj };

    Type type = Null;
    bool boolean = false;
    double number = 0.0;
    std::string text;
    std::vector<Json> items;
    std::vector<std::pair<std::string, Json>> members;

    bool is_object() const { return type == Obj; }
    bool is_string() const { return type == Str; }
    bool is_number() const { return type == Num; }

    const Json* find(const std::string& key) const {
        if (type != Obj) return nullptr;
        for (const auto& member : members) {
            if (member.first == key) return &member.second;
        }
        return nullptr;
    }
};

class JsonParser {
public:
    explicit JsonParser(const std::string& source) : source_(source), pos_(0) {}

    bool parse(Json& out) {
        skip();
        if (!value(out)) return false;
        skip();
        return true;
    }

private:
    const std::string& source_;
    std::size_t pos_;

    void skip() {
        while (pos_ < source_.size()) {
            const char c = source_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool literal(const char* word) {
        const std::size_t len = std::strlen(word);
        if (source_.compare(pos_, len, word) == 0) {
            pos_ += len;
            return true;
        }
        return false;
    }

    bool value(Json& out) {
        skip();
        if (pos_ >= source_.size()) return false;
        const char c = source_[pos_];
        if (c == '{') return object(out);
        if (c == '[') return array(out);
        if (c == '"') {
            out.type = Json::Str;
            return string(out.text);
        }
        if (c == 't') {
            if (!literal("true")) return false;
            out.type = Json::Bool;
            out.boolean = true;
            return true;
        }
        if (c == 'f') {
            if (!literal("false")) return false;
            out.type = Json::Bool;
            out.boolean = false;
            return true;
        }
        if (c == 'n') {
            if (!literal("null")) return false;
            out.type = Json::Null;
            return true;
        }
        return number(out);
    }

    bool object(Json& out) {
        out.type = Json::Obj;
        ++pos_;  // '{'
        skip();
        if (pos_ < source_.size() && source_[pos_] == '}') {
            ++pos_;
            return true;
        }
        while (pos_ < source_.size()) {
            skip();
            if (pos_ >= source_.size() || source_[pos_] != '"') return false;
            std::string key;
            if (!string(key)) return false;
            skip();
            if (pos_ >= source_.size() || source_[pos_] != ':') return false;
            ++pos_;
            Json child;
            if (!value(child)) return false;
            out.members.emplace_back(key, std::move(child));
            skip();
            if (pos_ < source_.size() && source_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (pos_ < source_.size() && source_[pos_] == '}') {
                ++pos_;
                return true;
            }
            return false;
        }
        return false;
    }

    bool array(Json& out) {
        out.type = Json::Arr;
        ++pos_;  // '['
        skip();
        if (pos_ < source_.size() && source_[pos_] == ']') {
            ++pos_;
            return true;
        }
        while (pos_ < source_.size()) {
            Json child;
            if (!value(child)) return false;
            out.items.push_back(std::move(child));
            skip();
            if (pos_ < source_.size() && source_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (pos_ < source_.size() && source_[pos_] == ']') {
                ++pos_;
                return true;
            }
            return false;
        }
        return false;
    }

    static void append_utf8(std::string& out, unsigned int code) {
        if (code <= 0x7F) {
            out += static_cast<char>(code);
        } else if (code <= 0x7FF) {
            out += static_cast<char>(0xC0 | (code >> 6));
            out += static_cast<char>(0x80 | (code & 0x3F));
        } else {
            out += static_cast<char>(0xE0 | (code >> 12));
            out += static_cast<char>(0x80 | ((code >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (code & 0x3F));
        }
    }

    bool hex4(unsigned int& out) {
        if (pos_ + 4 > source_.size()) return false;
        out = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = source_[pos_ + static_cast<std::size_t>(i)];
            out <<= 4;
            if (c >= '0' && c <= '9') {
                out |= static_cast<unsigned int>(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                out |= static_cast<unsigned int>(c - 'a' + 10);
            } else if (c >= 'A' && c <= 'F') {
                out |= static_cast<unsigned int>(c - 'A' + 10);
            } else {
                return false;
            }
        }
        pos_ += 4;
        return true;
    }

    bool string(std::string& out) {
        if (pos_ >= source_.size() || source_[pos_] != '"') return false;
        ++pos_;
        out.clear();
        while (pos_ < source_.size()) {
            const char c = source_[pos_++];
            if (c == '"') return true;
            if (c != '\\') {
                out += c;
                continue;
            }
            if (pos_ >= source_.size()) return false;
            const char esc = source_[pos_++];
            switch (esc) {
                case '"': out += '"'; break;
                case '\\': out += '\\'; break;
                case '/': out += '/'; break;
                case 'b': out += '\b'; break;
                case 'f': out += '\f'; break;
                case 'n': out += '\n'; break;
                case 'r': out += '\r'; break;
                case 't': out += '\t'; break;
                case 'u': {
                    unsigned int code = 0;
                    if (!hex4(code)) return false;
                    append_utf8(out, code);
                    break;
                }
                default: return false;
            }
        }
        return false;
    }

    bool number(Json& out) {
        const std::size_t start = pos_;
        if (pos_ < source_.size() && (source_[pos_] == '-' || source_[pos_] == '+')) ++pos_;
        while (pos_ < source_.size()) {
            const char c = source_[pos_];
            if ((c >= '0' && c <= '9') || c == '.' || c == 'e' || c == 'E' || c == '-' || c == '+') {
                ++pos_;
            } else {
                break;
            }
        }
        if (pos_ == start) return false;
        const std::string slice = source_.substr(start, pos_ - start);
        char* end = nullptr;
        const double parsed = std::strtod(slice.c_str(), &end);
        if (end == slice.c_str()) return false;
        out.type = Json::Num;
        out.number = parsed;
        return true;
    }
};

std::string json_escape(const std::string& in) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    out += "\\u00";
                    out += kHex[(c >> 4) & 0x0F];
                    out += kHex[c & 0x0F];
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    return out;
}

std::string quote(const std::string& in) { return "\"" + json_escape(in) + "\""; }

std::string jstr(const Json& object, const std::string& key, const std::string& fallback = std::string()) {
    const Json* field = object.find(key);
    if (field == nullptr || !field->is_string()) return fallback;
    return field->text;
}

bool jnum(const Json& object, const std::string& key, long long& out) {
    const Json* field = object.find(key);
    if (field == nullptr || !field->is_number()) return false;
    out = static_cast<long long>(field->number);
    return true;
}

std::string number_text(double value) {
    if (std::fabs(value - std::floor(value)) < 1e-9) {
        std::ostringstream out;
        out.precision(0);
        out << std::fixed << value;
        return out.str();
    }
    std::ostringstream out;
    out.precision(2);
    out << std::fixed << value;
    return out.str();
}

}  // namespace recap_test

namespace recap_test {

// ---------------------------------------------------------------------------
// Files, paths and the two things a scenario cannot work around: the binary
// and the five config files.
// ---------------------------------------------------------------------------

struct PrereqError : std::runtime_error {
    explicit PrereqError(const std::string& what) : std::runtime_error(what) {}
};

struct WaitTimeout : std::runtime_error {
    explicit WaitTimeout(const std::string& what) : std::runtime_error(what) {}
};

bool is_file(const std::string& path) {
    struct stat st;
    return ::stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode);
}

bool is_dir(const std::string& path) {
    struct stat st;
    return ::stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

bool is_executable(const std::string& path) { return ::access(path.c_str(), X_OK) == 0; }

void make_dirs(const std::string& path) {
    if (path.empty()) return;
    std::error_code ec;
    std::filesystem::create_directories(path, ec);  // ignore: the open() reports failure
}

std::string parent_of(const std::string& path) {
    const std::size_t slash = path.find_last_of('/');
    if (slash == std::string::npos) return std::string();
    if (slash == 0) return "/";
    return path.substr(0, slash);
}

std::string join_path(const std::string& base, const std::string& child) {
    if (child.empty()) return base;
    if (!child.empty() && child[0] == '/') return child;
    if (base.empty()) return child;
    if (base.back() == '/') return base + child;
    return base + "/" + child;
}

bool read_text(const std::string& path, std::string& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::ostringstream buffer;
    buffer << in.rdbuf();
    out = buffer.str();
    return true;
}

bool write_text(const std::string& path, const std::string& text) {
    make_dirs(parent_of(path));
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out << text;
    out.flush();
    return static_cast<bool>(out);
}

std::string rel(const std::string& root, const std::string& path) {
    std::error_code ec;
    const std::filesystem::path relative = std::filesystem::relative(path, root, ec);
    if (ec || relative.empty()) return path;
    const std::string text = relative.string();
    if (text.empty() || text == ".") return path;
    return text;
}

std::string executable_path() {
    char buffer[4096];
    const ssize_t len = ::readlink("/proc/self/exe", buffer, sizeof(buffer) - 1);
    if (len <= 0) return std::string();
    buffer[len] = '\0';
    return std::string(buffer);
}

bool looks_like_repo_root(const std::string& path) {
    return is_dir(join_path(path, "config")) || is_dir(join_path(path, "docs")) ||
           is_file(join_path(path, "CMakeLists.txt"));
}

// The scenarios are documented to run from the repo root. Honour that first,
// then fall back to walking up from the executable (build/recap_test).
std::string repo_root() {
    const char* env = std::getenv("RECAP_ROOT");
    if (env != nullptr && *env != '\0') return std::string(env);
    std::error_code ec;
    const std::string cwd = std::filesystem::current_path(ec).string();
    if (!ec && looks_like_repo_root(cwd)) return cwd;
    std::string dir = parent_of(executable_path());
    for (int i = 0; i < 6 && !dir.empty(); ++i) {
        if (looks_like_repo_root(dir)) return dir;
        const std::string up = parent_of(dir);
        if (up == dir) break;
        dir = up;
    }
    return ec ? std::string(".") : cwd;
}

std::string binary_path(const std::string& root) { return join_path(root, "build/recap_node"); }
std::string config_path(const std::string& root, const std::string& node) {
    return join_path(root, "config/node_" + node + ".json");
}

struct NodeConfig {
    std::string node;
    Json raw;
    std::string log_path;
    std::map<std::string, std::string> state_paths;
};

NodeConfig load_config(const std::string& root, const std::string& node) {
    const std::string path = config_path(root, node);
    std::string text;
    if (!read_text(path, text)) {
        throw PrereqError("config/node_" + node + ".json مش موجود");
    }
    Json parsed;
    JsonParser parser(text);
    if (!parser.parse(parsed) || !parsed.is_object()) {
        throw PrereqError("config/node_" + node + ".json مش JSON صالح: لازم يكون object");
    }
    NodeConfig config;
    config.node = node;
    config.raw = std::move(parsed);
    const std::string log_value = jstr(config.raw, "log_path");
    config.log_path = join_path(root, log_value.empty() ? ("logs/" + node + ".log") : log_value);
    const char* const state_keys[] = {"boot_epoch_file", "own_dest_seq_file", "peer_epoch_file"};
    for (const char* key : state_keys) {
        const std::string value = jstr(config.raw, key);
        if (!value.empty()) config.state_paths[key] = join_path(root, value);
    }
    return config;
}

const char* const OWNER_BINARY =
    "البناء عند عبدالله (CMakeLists.txt و src/main.cpp و src/node.cpp — جدول القسم 2)";
const char* const OWNER_CONFIG =
    "ملفات الإعداد في مجلد config/ (قسم 3)؛ جدول القسم 2 مش مسمّي مالك ليها، محتاجة تتحدد";
const char* const OWNER_HMAC =
    "secrets/ مش في Git (.gitignore)، فالمفتاح لازم يتولّد محليًا قبل التشغيل";

struct MissingItem {
    std::string path;
    std::string owner;
};

std::vector<MissingItem> missing_prerequisites(const std::string& root) {
    std::vector<MissingItem> missing;
    const std::string binary = binary_path(root);
    if (!is_file(binary)) {
        missing.push_back({"./build/recap_node", OWNER_BINARY});
    } else if (!is_executable(binary)) {
        missing.push_back({"./build/recap_node",
                           "الملف موجود بس مش executable — شغّل chmod +x أو أعد البناء"});
    }
    for (int i = 0; i < NODE_COUNT; ++i) {
        const std::string path = config_path(root, NODES[i]);
        if (!is_file(path)) missing.push_back({rel(root, path), OWNER_CONFIG});
    }
    return missing;
}

// One readable line: the missing paths, grouped by who owns them.
std::string describe_missing(const std::vector<MissingItem>& missing) {
    std::vector<std::string> owners;
    std::vector<std::vector<std::string>> names;
    for (const MissingItem& item : missing) {
        std::size_t index = 0;
        for (; index < owners.size(); ++index) {
            if (owners[index] == item.owner) break;
        }
        if (index == owners.size()) {
            owners.push_back(item.owner);
            names.push_back({});
        }
        names[index].push_back(item.path);
    }
    std::vector<std::string> groups;
    for (std::size_t i = 0; i < owners.size(); ++i) {
        groups.push_back(join(names[i], ", ") + " (" + owners[i] + ")");
    }
    return join(groups, "؛ ");
}

void require_prerequisites(const std::string& root) {
    const std::vector<MissingItem> missing = missing_prerequisites(root);
    if (!missing.empty()) throw PrereqError(describe_missing(missing));
}

// ---------------------------------------------------------------------------
// Reading the unified log (section 11)
// ---------------------------------------------------------------------------

struct Row {
    Json obj;
    std::string raw;
    std::string file;
    std::size_t seq = 0;
};

void read_log_file(const std::string& path, std::vector<Row>& rows, int& bad, int& blank) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return;
    std::string line;
    std::size_t index = 0;
    while (std::getline(in, line)) {
        const std::string trimmed = trim(line);
        if (trimmed.empty()) {
            ++blank;
            ++index;
            continue;
        }
        Json parsed;
        JsonParser parser(trimmed);
        if (!parser.parse(parsed) || !parsed.is_object()) {
            ++bad;
            ++index;
            continue;
        }
        Row row;
        row.obj = std::move(parsed);
        row.raw = trimmed;
        row.file = path;
        row.seq = index++;
        rows.push_back(std::move(row));
    }
}

std::string text_of(const Row& row, const char* key) {
    const Json* field = row.obj.find(key);
    if (field == nullptr || !field->is_string()) return std::string();
    return field->text;
}

long long ts_of(const Row& row) {
    long long value = 0;
    if (jnum(row.obj, "ts", value)) return value;
    return 0;
}

std::string event_of(const Row& row) { return text_of(row, "event"); }
std::string msg_of(const Row& row) { return text_of(row, "msg"); }
std::string node_of(const Row& row) { return text_of(row, "node"); }
std::string reason_of(const Row& row) { return text_of(row, "reason"); }
std::string result_of(const Row& row) { return text_of(row, "result"); }
std::string peer_of(const Row& row) { return text_of(row, "peer"); }
std::string packet_of(const Row& row) { return text_of(row, "packet_id"); }

bool int_field(const Row& row, const char* key, long long& out) { return jnum(row.obj, key, out); }

bool is_data_send(const Row& row) { return event_of(row) == EV_SEND && msg_of(row) == "DATA"; }
bool is_data_recv(const Row& row) {
    return event_of(row) == EV_RECV && msg_of(row) == "DATA" && result_of(row) == "OK";
}
bool is_boot(const Row& row) { return event_of(row) == EV_BOOT; }

std::vector<const Row*> sends(const std::vector<Row>& rows, const std::string& node,
                              const std::string& peer, const std::string& msg) {
    std::vector<const Row*> out;
    for (const Row& row : rows) {
        if (event_of(row) != EV_SEND) continue;
        if (!node.empty() && node_of(row) != node) continue;
        if (!peer.empty() && peer_of(row) != peer) continue;
        if (!msg.empty() && msg_of(row) != msg) continue;
        out.push_back(&row);
    }
    return out;
}

std::vector<const Row*> recvs(const std::vector<Row>& rows, const std::string& node,
                              const std::string& peer, const std::string& msg) {
    std::vector<const Row*> out;
    for (const Row& row : rows) {
        if (event_of(row) != EV_RECV) continue;
        if (!node.empty() && node_of(row) != node) continue;
        if (!peer.empty() && peer_of(row) != peer) continue;
        if (!msg.empty() && msg_of(row) != msg) continue;
        out.push_back(&row);
    }
    return out;
}

std::set<std::string> ids_of(const std::vector<const Row*>& rows) {
    std::set<std::string> out;
    for (const Row* row : rows) {
        const std::string pid = packet_of(*row);
        if (!pid.empty() && pid != "-") out.insert(pid);
    }
    return out;
}

// The number at the end of a packet id ("A-7" -> 7), like the metrics read it.
long long packet_number(const std::string& packet_id) {
    long long found = -1;
    std::string digits;
    for (std::size_t i = 0; i <= packet_id.size(); ++i) {
        const char c = (i < packet_id.size()) ? packet_id[i] : '\0';
        if (c >= '0' && c <= '9') {
            digits += c;
        } else if (!digits.empty()) {
            found = std::atoll(digits.c_str());
            digits.clear();
        }
    }
    return found;
}

bool has_packet_number(const std::string& packet_id) {
    for (char c : packet_id) {
        if (c >= '0' && c <= '9') return true;
    }
    return false;
}

std::set<std::string> in_range(const std::set<std::string>& values, long long expected) {
    std::set<std::string> out;
    for (const std::string& value : values) {
        const long long number = packet_number(value);
        if (number >= 0 && number <= expected) out.insert(value);
    }
    return out;
}

std::string describe_ids(const std::set<std::string>& values, std::size_t limit = 6) {
    if (values.empty()) return "-";
    std::vector<std::string> shown(values.begin(), values.end());
    std::string out;
    for (std::size_t i = 0; i < shown.size() && i < limit; ++i) {
        if (i) out += ", ";
        out += shown[i];
    }
    if (shown.size() > limit) {
        out += " … (+" + std::to_string(shown.size() - limit) + ")";
    }
    return out;
}

std::set<std::string> set_minus(const std::set<std::string>& a, const std::set<std::string>& b) {
    std::set<std::string> out;
    for (const std::string& value : a) {
        if (b.find(value) == b.end()) out.insert(value);
    }
    return out;
}

}  // namespace recap_test

namespace recap_test {

// ---------------------------------------------------------------------------
// SHA-256 and HMAC-SHA-256 (section 5 signs every frame with it). The node
// code owns its own crypto; this copy exists only so s4 and s5 can put one
// frame on the wire by hand.
// ---------------------------------------------------------------------------

struct Sha256 {
    std::uint32_t state[8];
    std::uint64_t bitlen;
    unsigned char buffer[64];
    std::size_t buflen;

    Sha256() { reset(); }

    void reset() {
        state[0] = 0x6a09e667u; state[1] = 0xbb67ae85u; state[2] = 0x3c6ef372u; state[3] = 0xa54ff53au;
        state[4] = 0x510e527fu; state[5] = 0x9b05688cu; state[6] = 0x1f83d9abu; state[7] = 0x5be0cd19u;
        bitlen = 0;
        buflen = 0;
        std::memset(buffer, 0, sizeof(buffer));
    }

    static std::uint32_t rotr(std::uint32_t x, std::uint32_t n) { return (x >> n) | (x << (32 - n)); }

    void block(const unsigned char* chunk) {
        static const std::uint32_t k[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
        };
        std::uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<std::uint32_t>(chunk[i * 4]) << 24) |
                   (static_cast<std::uint32_t>(chunk[i * 4 + 1]) << 16) |
                   (static_cast<std::uint32_t>(chunk[i * 4 + 2]) << 8) |
                   static_cast<std::uint32_t>(chunk[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const std::uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const std::uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        std::uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        std::uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
        for (int i = 0; i < 64; ++i) {
            const std::uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const std::uint32_t ch = (e & f) ^ ((~e) & g);
            const std::uint32_t t1 = h + s1 + ch + k[i] + w[i];
            const std::uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t t2 = s0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    }

    void update(const unsigned char* data, std::size_t len) {
        for (std::size_t i = 0; i < len; ++i) {
            buffer[buflen++] = data[i];
            if (buflen == 64) {
                block(buffer);
                bitlen += 512;
                buflen = 0;
            }
        }
    }

    void update(const std::string& text) {
        update(reinterpret_cast<const unsigned char*>(text.data()), text.size());
    }

    void final(unsigned char out[32]) {
        std::size_t i = buflen;
        buffer[i++] = 0x80;
        if (i > 56) {
            while (i < 64) buffer[i++] = 0;
            block(buffer);
            i = 0;
        }
        while (i < 56) buffer[i++] = 0;
        bitlen += static_cast<std::uint64_t>(buflen) * 8u;
        for (int j = 7; j >= 0; --j) {
            buffer[56 + (7 - j)] = static_cast<unsigned char>((bitlen >> (j * 8)) & 0xFFu);
        }
        block(buffer);
        for (int j = 0; j < 8; ++j) {
            out[j * 4] = static_cast<unsigned char>((state[j] >> 24) & 0xFFu);
            out[j * 4 + 1] = static_cast<unsigned char>((state[j] >> 16) & 0xFFu);
            out[j * 4 + 2] = static_cast<unsigned char>((state[j] >> 8) & 0xFFu);
            out[j * 4 + 3] = static_cast<unsigned char>(state[j] & 0xFFu);
        }
    }
};

std::string sha256_hex(const std::string& text) {
    Sha256 hash;
    hash.update(text);
    unsigned char digest[32];
    hash.final(digest);
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (unsigned char byte : digest) {
        out += kHex[(byte >> 4) & 0x0F];
        out += kHex[byte & 0x0F];
    }
    return out;
}

std::string hmac_sha256(const std::string& key, const std::string& message) {
    unsigned char block_key[64];
    std::memset(block_key, 0, sizeof(block_key));
    for (std::size_t i = 0; i < key.size() && i < 64; ++i) {
        block_key[i] = static_cast<unsigned char>(key[i]);
    }
    std::string inner;
    std::string outer;
    for (std::size_t i = 0; i < 64; ++i) {
        inner += static_cast<char>(block_key[i] ^ 0x36u);
        outer += static_cast<char>(block_key[i] ^ 0x5cu);
    }
    Sha256 first;
    first.update(inner);
    first.update(message);
    unsigned char digest[32];
    first.final(digest);
    Sha256 second;
    second.update(outer);
    second.update(digest, 32);
    unsigned char mac[32];
    second.final(mac);
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (unsigned char byte : mac) {
        out += kHex[(byte >> 4) & 0x0F];
        out += kHex[byte & 0x0F];
    }
    return out;
}

// ---------------------------------------------------------------------------
// Injecting one frame by hand (sections 5 and 6), for s4 and s5
// ---------------------------------------------------------------------------

std::string hmac_key(const std::string& root) {
    const std::string path = join_path(root, "secrets/hmac.key");
    std::string data;
    if (!read_text(path, data)) {
        throw PrereqError(std::string("secrets/hmac.key مش موجود — ") + OWNER_HMAC);
    }
    if (data.size() == 32) return data;
    const std::string stripped = trim(data);
    if (stripped.size() == 64) {
        std::string decoded;
        bool ok = true;
        for (std::size_t i = 0; i + 1 < stripped.size() && ok; i += 2) {
            const char hi = stripped[i];
            const char lo = stripped[i + 1];
            int value = 0;
            for (int part = 0; part < 2; ++part) {
                const char c = (part == 0) ? hi : lo;
                int digit = -1;
                if (c >= '0' && c <= '9') digit = c - '0';
                else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
                else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
                if (digit < 0) { ok = false; break; }
                value = (part == 0) ? (digit << 4) : (value | digit);
            }
            if (ok) decoded += static_cast<char>(value);
        }
        if (ok && decoded.size() == 32) return decoded;
    }
    if (data.size() > 32) return data.substr(0, 32);
    throw PrereqError("secrets/hmac.key لازم يكون 32 بايت (أو 64 حرف hex)، الموجود " +
                      std::to_string(data.size()) + " بايت");
}

// Canonical frame: JSON (type, src, dst, tx, then the message fields), 0x1F,
// HMAC-SHA-256 hex. Field values arrive already encoded as JSON.
std::string build_frame(const std::string& type_name, const std::string& src, const std::string& dst,
                        long long tx, const std::vector<std::pair<std::string, std::string>>& fields,
                        const std::string& key) {
    std::string prefix = "{\"type\":" + quote(type_name) + ",\"src\":" + quote(src) +
                         ",\"dst\":" + quote(dst) + ",\"tx\":" + std::to_string(tx);
    for (const auto& field : fields) {
        prefix += "," + quote(field.first) + ":" + field.second;
    }
    prefix += "}";
    const std::string signed_part = prefix + (MAC_COVERS_SEPARATOR ? std::string(1, '\x1f') : std::string());
    const std::string mac = hmac_sha256(key, signed_part);
    const std::string frame = prefix + std::string(1, '\x1f') + mac;
    if (static_cast<long long>(frame.size()) > MAX_DATAGRAM_BYTES) {
        throw std::runtime_error("frame is " + std::to_string(frame.size()) + " B, over MAX_DATAGRAM_BYTES");
    }
    return frame;
}

std::size_t send_frame(int port, const std::string& frame) {
    const int sock = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) throw std::runtime_error(std::string("socket(): ") + std::strerror(errno));
    struct timeval timeout;
    timeout.tv_sec = 1;
    timeout.tv_usec = 0;
    ::setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    struct sockaddr_in address;
    std::memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<std::uint16_t>(port));
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const ssize_t sent = ::sendto(sock, frame.data(), frame.size(), 0,
                                  reinterpret_cast<struct sockaddr*>(&address), sizeof(address));
    const int saved = errno;
    ::close(sock);
    if (sent < 0) throw std::runtime_error(std::string("sendto(): ") + std::strerror(saved));
    return static_cast<std::size_t>(sent);
}

std::string random_hex(std::size_t bytes) {
    std::string raw;
    raw.resize(bytes);
    std::ifstream random("/dev/urandom", std::ios::binary);
    bool ok = false;
    if (random) {
        random.read(&raw[0], static_cast<std::streamsize>(bytes));
        ok = random.gcount() == static_cast<std::streamsize>(bytes);
    }
    if (!ok) {
        for (std::size_t i = 0; i < bytes; ++i) {
            raw[i] = static_cast<char>(std::rand() & 0xFF);
        }
    }
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(bytes * 2);
    for (unsigned char byte : raw) {
        out += kHex[(byte >> 4) & 0x0F];
        out += kHex[byte & 0x0F];
    }
    return out;
}

}  // namespace recap_test

namespace recap_test {

// ---------------------------------------------------------------------------
// The numbers of section 12. analyse_rows is the one place the log is turned
// into numbers; both `recap_test metrics` and every scenario use it, so a
// scenario and a hand-run of the metrics can never disagree.
// ---------------------------------------------------------------------------

struct PacketStats {
    long long sent = 0;
    long long delivered = 0;
    long long lost = 0;
    std::vector<std::string> lost_ids;
    std::vector<std::string> sent_ids;
    std::vector<std::string> delivered_ids;
};

struct OverheadStats {
    bool has_bytes = false;
    long long bytes_sent = 0;
    long long lines_with_bytes = 0;
    long long lines_without_bytes = 0;
    long long packets_delivered = 0;
    bool has_per_packet = false;
    double bytes_per_delivered = 0.0;
};

struct MetricsReport {
    std::string file;
    std::string src;
    std::string dest;
    long long lines = 0;
    long long readable_lines = 0;
    long long bad_lines = 0;
    long long blank_lines = 0;
    std::vector<std::string> nodes;
    std::map<std::string, long long> missing_fields;
    std::string restart_node;
    bool has_restart_ts = false;
    long long restart_ts = 0;
    std::string restart_anchor;
    std::string reconcile_event;
    bool has_reconcile_ts = false;
    long long reconcile_ts = 0;
    bool has_recovery = false;
    long long recovery_ms = 0;
    bool has_first_data = false;
    long long first_data_ts = 0;
    std::string first_data_node;
    PacketStats packets;
    OverheadStats overhead;
    std::vector<std::string> notes;
    std::vector<std::string> sources;
};

MetricsReport analyse_rows(const std::string& label, const std::vector<Row>& rows, int bad, int blank,
                           const std::string& src, const std::string& dest,
                           bool has_range, long long range_low, long long range_high);
std::string metrics_document(const MetricsReport& report, const std::string& src, const std::string& dest,
                             bool has_range, long long range_low, long long range_high,
                             const std::vector<std::string>& files, bool merged);
int metrics_command(const std::vector<std::string>& args, const std::string& root);

// ---------------------------------------------------------------------------
// The scenario runner: prerequisites, node processes, checks, results files.
// ---------------------------------------------------------------------------

struct Check {
    std::string name;
    std::string detail;
    bool ok = false;
};

struct Proc {
    pid_t pid = -1;
    int status = -1;
    bool reaped = false;
};

double monotonic_s() {
    using namespace std::chrono;
    return duration<double>(steady_clock::now().time_since_epoch()).count();
}

class Scenario {
public:
    Scenario(std::string sid, std::string slug, std::string title, const char* packet_range)
        : sid_(std::move(sid)), slug_(std::move(slug)), title_(std::move(title)) {
        if (packet_range != nullptr && *packet_range != '\0') {
            has_range_ = true;
            packet_range_ = packet_range;
            const std::string text(packet_range);
            const std::size_t dash = text.find('-');
            if (dash == std::string::npos) {
                range_low_ = std::atoll(text.c_str());
                range_high_ = range_low_;
            } else {
                range_low_ = std::atoll(text.substr(0, dash).c_str());
                range_high_ = std::atoll(text.substr(dash + 1).c_str());
            }
        }
        root_ = repo_root();
    }

    virtual ~Scenario() = default;

    // Runs the whole thing: prerequisites, session, body, verdict, exit code.
    int execute();

    // One scenario's steps (contract section 12).
    virtual void body() = 0;

    const std::string& slug() const { return slug_; }

protected:
    // -- setup ------------------------------------------------------------

    void prepare() {
        missing_ = missing_prerequisites(root_);
        if (!missing_.empty()) throw PrereqError(describe_missing(missing_));
        for (int i = 0; i < NODE_COUNT; ++i) {
            const std::string node = NODES[i];
            NodeConfig config = load_config(root_, node);
            log_paths_[node] = config.log_path;
            state_paths_[node] = config.state_paths;
            configs_[node] = std::move(config);
        }
    }

    // State files two nodes share: with one shared file the epochs clash.
    std::vector<std::array<std::string, 4>> state_collisions() const {
        std::vector<std::array<std::string, 4>> clashes;
        std::map<std::string, std::pair<std::string, std::string>> seen;
        for (int i = 0; i < NODE_COUNT; ++i) {
            const std::string node = NODES[i];
            const auto found = state_paths_.find(node);
            if (found == state_paths_.end()) continue;
            for (const auto& entry : found->second) {
                const std::string& key = entry.first;
                const std::string& path = entry.second;
                auto inserted = seen.find(path);
                if (inserted == seen.end()) {
                    seen.emplace(path, std::make_pair(node, key));
                    continue;
                }
                if (inserted->second.first != node) {
                    clashes.push_back({key, path, inserted->second.first, node});
                }
            }
        }
        return clashes;
    }

    void reset_logs_and_state() {
        for (int i = 0; i < NODE_COUNT; ++i) {
            const std::string node = NODES[i];
            const std::string path = log_paths_.at(node);
            make_dirs(parent_of(path));
            write_text(path, std::string());
            const std::string out = join_path(root_, "logs/" + node + ".out");
            make_dirs(parent_of(out));
            write_text(out, std::string());
        }
        std::set<std::string> done;
        for (int i = 0; i < NODE_COUNT; ++i) {
            const std::string node = NODES[i];
            const auto found = state_paths_.find(node);
            if (found == state_paths_.end()) continue;
            for (const auto& entry : found->second) {
                if (!done.insert(entry.second).second) continue;
                if (::unlink(entry.second.c_str()) == 0) {
                    reset_state_.push_back(rel(root_, entry.second));
                }
            }
        }
        make_dirs(join_path(root_, "results"));
    }

    // -- processes --------------------------------------------------------

    void start(const std::string& node) {
        auto found = procs_.find(node);
        if (found != procs_.end() && alive(node)) return;
        const std::string binary = binary_path(root_);
        const std::string config = rel(root_, config_path(root_, node));
        const std::string out_path = join_path(root_, "logs/" + node + ".out");
        const pid_t pid = ::fork();
        if (pid < 0) {
            throw std::runtime_error(std::string("fork(): ") + std::strerror(errno));
        }
        if (pid == 0) {
            // child: own session, output to logs/<node>.out, then exec the node
            ::setsid();
            const int out_fd = ::open(out_path.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
            if (out_fd >= 0) {
                ::dup2(out_fd, STDOUT_FILENO);
                ::dup2(out_fd, STDERR_FILENO);
                if (out_fd > 2) ::close(out_fd);
            }
            const int null_fd = ::open("/dev/null", O_RDONLY);
            if (null_fd >= 0) {
                ::dup2(null_fd, STDIN_FILENO);
                if (null_fd > 2) ::close(null_fd);
            }
            if (::chdir(root_.c_str()) != 0) {
                _exit(127);
            }
            ::execl(binary.c_str(), binary.c_str(), config.c_str(), static_cast<char*>(nullptr));
            _exit(127);
        }
        Proc proc;
        proc.pid = pid;
        procs_[node] = proc;
    }

    void start_all() {
        for (int i = 0; i < NODE_COUNT; ++i) start(NODES[i]);
    }

    bool alive(const std::string& node) {
        auto found = procs_.find(node);
        if (found == procs_.end() || found->second.pid <= 0) return false;
        if (found->second.reaped) return false;
        int status = 0;
        const pid_t waited = ::waitpid(found->second.pid, &status, WNOHANG);
        if (waited == found->second.pid) {
            found->second.reaped = true;
            found->second.status = status;
            return false;
        }
        if (waited < 0) {
            found->second.reaped = true;
            return false;
        }
        return true;
    }

    int returncode(const std::string& node) {
        auto found = procs_.find(node);
        if (found == procs_.end() || !found->second.reaped) return -1;
        const int status = found->second.status;
        if (WIFEXITED(status)) return WEXITSTATUS(status);
        if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
        return -1;
    }

    std::string out_tail(const std::string& node, std::size_t lines = 8) {
        std::string text;
        if (!read_text(join_path(root_, "logs/" + node + ".out"), text)) return std::string();
        std::vector<std::string> kept;
        std::istringstream stream(text);
        std::string line;
        while (std::getline(stream, line)) {
            if (!trim(line).empty()) kept.push_back(line);
        }
        if (kept.size() > lines) kept.erase(kept.begin(), kept.end() - static_cast<long>(lines));
        return join(kept, "\n");
    }

    pid_t kill9(const std::string& node) {
        if (!alive(node)) {
            throw WaitTimeout("العقدة " + node + " مش شغالة، مينفعش kill -9");
        }
        const pid_t pid = procs_.at(node).pid;
        ::kill(pid, SIGKILL);
        const double deadline = monotonic_s() + STOP_GRACE_S;
        while (monotonic_s() < deadline) {
            if (!alive(node)) break;
            sleep_s(0.02);
        }
        killed_.insert(node);
        return pid;
    }

    void restart(const std::string& node, double delay_s = RESTART_DELAY_S) {
        if (delay_s > 0.0) sleep_s(delay_s);
        killed_.erase(node);
        start(node);
        wait_ready(node);
    }

    void stop(const std::string& node) {
        auto found = procs_.find(node);
        if (found == procs_.end()) return;
        if (alive(node)) {
            ::kill(found->second.pid, SIGTERM);
            const double deadline = monotonic_s() + STOP_GRACE_S;
            while (monotonic_s() < deadline) {
                if (!alive(node)) break;
                sleep_s(0.02);
            }
        }
        if (alive(node)) {
            ::kill(found->second.pid, SIGKILL);
            const double deadline = monotonic_s() + STOP_GRACE_S;
            while (monotonic_s() < deadline) {
                if (!alive(node)) break;
                sleep_s(0.02);
            }
        }
    }

    void stop_all() {
        for (int i = 0; i < NODE_COUNT; ++i) stop(NODES[i]);
    }

    // -- log reading ------------------------------------------------------

    std::vector<Row> rows() const {
        int bad = 0;
        int blank = 0;
        return rows_with_counts(bad, blank);
    }

    std::vector<Row> rows_with_counts(int& bad, int& blank) const {
        std::vector<Row> all;
        bad = 0;
        blank = 0;
        for (int i = 0; i < NODE_COUNT; ++i) {
            const std::string node = NODES[i];
            auto found = log_paths_.find(node);
            const std::string path = (found == log_paths_.end())
                                         ? join_path(root_, "logs/" + node + ".log")
                                         : found->second;
            std::vector<Row> node_rows;
            int node_bad = 0;
            int node_blank = 0;
            read_log_file(path, node_rows, node_bad, node_blank);
            bad += node_bad;
            blank += node_blank;
            all.insert(all.end(), node_rows.begin(), node_rows.end());
        }
        std::stable_sort(all.begin(), all.end(), [](const Row& a, const Row& b) {
            const long long ta = ts_of(a);
            const long long tb = ts_of(b);
            if (ta != tb) return ta < tb;
            const std::string na = node_of(a);
            const std::string nb = node_of(b);
            if (na != nb) return na < nb;
            return a.seq < b.seq;
        });
        return all;
    }

    // Waits for a predicate over the whole log; returns the snapshot that
    // satisfied it. A node that dies while we wait stops the wait with its
    // last output lines, so the failure is readable instead of a timeout.
    std::vector<Row> wait_until(const std::function<bool(const std::vector<Row>&)>& predicate,
                               double timeout_s, const std::string& what) {
        const double deadline = monotonic_s() + timeout_s;
        while (monotonic_s() < deadline) {
            std::vector<Row> snapshot = rows();
            if (predicate(snapshot)) return snapshot;
            for (int i = 0; i < NODE_COUNT; ++i) {
                const std::string node = NODES[i];
                if (killed_.count(node)) continue;
                if (procs_.count(node) && !alive(node)) {
                    throw WaitTimeout("العقدة " + node + " وقعت وأنا مستني " + what + " (exit " +
                                      std::to_string(returncode(node)) + "). آخر سطور logs/" + node +
                                      ".out:\n" + out_tail(node));
                }
            }
            sleep_s(POLL_S);
        }
        throw WaitTimeout("مستنيت " + what + " " + std::to_string(static_cast<long long>(timeout_s)) +
                          " ثانية ومحصلش");
    }

    // -- readiness and traffic -------------------------------------------

    void wait_ready(const std::string& node, double timeout_s = READY_TIMEOUT_S) {
        killed_.erase(node);
        const double deadline = monotonic_s() + timeout_s;
        while (monotonic_s() < deadline) {
            const std::vector<Row> snapshot = rows();
            bool booted = false;
            for (const Row& row : snapshot) {
                if (is_boot(row) && node_of(row) == node) {
                    booted = true;
                    break;
                }
            }
            bool hello = !sends(snapshot, node, std::string(), "HELLO").empty() ||
                         !recvs(snapshot, node, std::string(), "HELLO").empty();
            if (booted && hello) return;
            if (!alive(node)) {
                throw WaitTimeout("العقدة " + node + " خرجت قبل ما تجهز (exit " +
                                  std::to_string(returncode(node)) + "). آخر سطور logs/" + node +
                                  ".out:\n" + out_tail(node));
            }
            sleep_s(POLL_S);
        }
        throw WaitTimeout("العقدة " + node + " مش جاهزة بعد " +
                          std::to_string(static_cast<long long>(timeout_s)) +
                          " ثانية: مفيش BOOT + HELLO في " + rel(root_, log_paths_.at(node)));
    }

    void wait_ready_all() {
        for (int i = 0; i < NODE_COUNT; ++i) wait_ready(NODES[i]);
    }

    long long expected_packets() const {
        auto found = configs_.find(SOURCE);
        if (found != configs_.end()) {
            const Json* traffic = found->second.raw.find("test_traffic");
            if (traffic != nullptr && traffic->is_object()) {
                long long count = 0;
                if (jnum(*traffic, "count", count) && count > 0) return count;
            }
        }
        return EXPECTED_PACKETS;
    }

    void wait_data_started() {
        wait_until(
            [](const std::vector<Row>& snapshot) {
                const bool sent = !sends(snapshot, SOURCE, std::string(), "DATA").empty();
                bool delivered = false;
                for (const Row& row : snapshot) {
                    if (is_data_recv(row) && node_of(row) == DEST) {
                        delivered = true;
                        break;
                    }
                }
                return sent && delivered;
            },
            DATA_TIMEOUT_S,
            std::string("DATA من ") + SOURCE + " توصل " + DEST +
                " (لو A مش بيبعت خالص، راجع مين بيبدأ الـ traffic: src/main.cpp)");
    }

    std::vector<Row> wait_delivered(long long count) {
        return wait_until(
            [count](const std::vector<Row>& snapshot) {
                long long delivered = 0;
                for (const Row& row : snapshot) {
                    if (is_data_recv(row) && node_of(row) == DEST) ++delivered;
                }
                return delivered >= count;
            },
            DATA_TIMEOUT_S,
            std::to_string(count) + " حزمة DATA توصل " + DEST);
    }

    // Reconciliation finished for a returning node: REJOIN_READY seen.
    const Row* wait_rejoin(const std::string& node, long long after_ts,
                           std::vector<Row>& snapshot, double timeout_s = RECOVERY_TIMEOUT_S) {
        snapshot = wait_until(
            [after_ts](const std::vector<Row>& rows_) {
                for (const Row& row : rows_) {
                    if (ts_of(row) < after_ts) continue;
                    if (msg_of(row) == "REJOIN_READY") return true;
                }
                return false;
            },
            timeout_s,
            "REJOIN_READY لـ " + node + " بعد إعادة التشغيل (القسم 9)");
        for (const Row& row : snapshot) {
            if (ts_of(row) < after_ts) continue;
            if (msg_of(row) == "REJOIN_READY") return &row;
        }
        return nullptr;
    }

    // -- checks and notes -------------------------------------------------

    bool check(bool ok, const std::string& name, const std::string& detail = std::string()) {
        Check entry;
        entry.name = name;
        entry.detail = detail;
        entry.ok = ok;
        checks_.push_back(entry);
        return ok;
    }

    void note(const std::string& text) { notes_.push_back(text); }

    std::vector<const Check*> failed() const {
        std::vector<const Check*> out;
        for (const Check& entry : checks_) {
            if (!entry.ok) out.push_back(&entry);
        }
        return out;
    }

    void set_extra(const std::string& key, const std::string& json_value) {
        extra_.emplace_back(key, json_value);
    }

    // -- state shared with the scenario bodies ---------------------------

    std::string root_;
    std::string sid_;
    std::string slug_;
    std::string title_;
    bool has_range_ = false;
    std::string packet_range_;
    long long range_low_ = 0;
    long long range_high_ = 0;
    std::map<std::string, NodeConfig> configs_;
    std::map<std::string, std::string> log_paths_;
    std::map<std::string, std::map<std::string, std::string>> state_paths_;
    std::map<std::string, Proc> procs_;
    std::set<std::string> killed_;
    std::vector<Check> checks_;
    std::vector<std::string> notes_;
    std::vector<std::pair<std::string, std::string>> extra_;
    std::vector<MissingItem> missing_;
    std::vector<std::string> reset_state_;
    long long started_at_ms_ = 0;
    double duration_s_ = 0.0;
    std::string paths_json_;
    std::string paths_txt_;
    std::string paths_log_;
    std::string paths_metrics_;

    // -- results ----------------------------------------------------------

    int finish();
    std::string write_prereq_results(const std::string& message);
    std::string report_text(const MetricsReport* metrics, const std::string& verdict) const;
    std::string verdict_line(const std::string& verdict, const MetricsReport* metrics) const;
};

}  // namespace recap_test

namespace recap_test {

std::string metrics_report_json(const MetricsReport& report);

std::string fixed2(double value) {
    std::ostringstream out;
    out.setf(std::ios::fixed);
    out.precision(2);
    out << value;
    return out.str();
}

std::string json_num_or_null(bool has, long long value) {
    return has ? std::to_string(value) : std::string("null");
}

std::string json_string_list(const std::vector<std::string>& values) {
    std::vector<std::string> quoted;
    quoted.reserve(values.size());
    for (const std::string& value : values) quoted.push_back(quote(value));
    return "[" + join(quoted, ", ") + "]";
}

// results/sN.json for the state the team will actually run this in.
std::string Scenario::write_prereq_results(const std::string& message) {
    const std::string path = join_path(root_, "results/" + sid_ + ".json");
    make_dirs(join_path(root_, "results"));
    std::vector<std::string> missing_json;
    for (const MissingItem& item : missing_) {
        missing_json.push_back("{\"path\": " + quote(item.path) + ", \"owner\": " + quote(item.owner) + "}");
    }
    std::string document;
    document += "{\n";
    document += "  \"scenario\": " + quote(sid_) + ",\n";
    document += "  \"slug\": " + quote(slug_) + ",\n";
    document += "  \"title\": " + quote(title_) + ",\n";
    document += "  \"verdict\": \"MISSING_PREREQUISITES\",\n";
    document += "  \"missing\": [" + join(missing_json, ", ") + "],\n";
    document += "  \"message\": " + quote(message) + ",\n";
    document += "  \"checks\": [],\n";
    document += "  \"notes\": [" +
                quote("مفيش حاجة اتشغلت: السيناريو مش هيعدي قبل ما الملفات دي تبقى موجودة") + "],\n";
    document += "  \"generated_at\": " + quote(now_iso()) + "\n";
    document += "}\n";
    if (!write_text(path, document)) return std::string();
    return rel(root_, path);
}

// Merge the five per-node logs into results/<slug>.log, compute the numbers,
// write results/sN.json, results/sN.txt and results/sN_metrics.json.
int Scenario::finish() {
    int bad = 0;
    int blank = 0;
    const std::vector<Row> merged_rows = rows_with_counts(bad, blank);

    const std::string merged_path = join_path(root_, "results/" + slug_ + ".log");
    std::string merged_text;
    merged_text.reserve(merged_rows.size() * 200);
    for (const Row& row : merged_rows) merged_text += row.raw + "\n";
    if (!write_text(merged_path, merged_text)) {
        note("مقدرتش أكتب " + rel(root_, merged_path));
    }

    const std::string metrics_path = join_path(root_, "results/" + sid_ + "_metrics.json");
    MetricsReport report = analyse_rows(merged_path, merged_rows, bad, blank, SOURCE, DEST,
                                        has_range_, range_low_, range_high_);
    std::vector<std::string> files{rel(root_, merged_path)};
    const std::string metrics_text = metrics_document(report, SOURCE, DEST, has_range_, range_low_,
                                                      range_high_, files, false);
    bool metrics_ok = write_text(metrics_path, metrics_text);
    if (!metrics_ok) note("مقدرتش أكتب مخرجات metrics: " + rel(root_, metrics_path));
    const MetricsReport* metrics = metrics_ok ? &report : nullptr;

    if (bad) note(std::to_string(bad) + " سطر في اللوج مش JSON صالح");

    std::map<std::string, long long> missing_keys;
    for (const Row& row : merged_rows) {
        for (int k = 0; k < LOG_KEY_COUNT; ++k) {
            if (row.obj.find(LOG_KEYS[k]) == nullptr) ++missing_keys[LOG_KEYS[k]];
        }
    }
    for (const auto& entry : missing_keys) {
        note("المفتاح " + entry.first + " ناقص في " + std::to_string(entry.second) + " سطر (القسم 11)");
    }

    const std::string verdict = (failed().empty() && !checks_.empty()) ? "PASS" : "FAIL";

    std::vector<std::string> checks_json;
    for (const Check& entry : checks_) {
        checks_json.push_back("{\"name\": " + quote(entry.name) + ", \"ok\": " +
                              (entry.ok ? "true" : "false") + ", \"detail\": " + quote(entry.detail) + "}");
    }
    std::vector<std::string> nodes_json;
    for (int i = 0; i < NODE_COUNT; ++i) {
        nodes_json.push_back(quote(NODES[i]) + ": " + std::to_string(port_of(NODES[i])));
    }
    std::vector<std::string> collisions_json;
    for (const auto& clash : state_collisions()) {
        collisions_json.push_back(quote(clash[0] + ": " + clash[1] + " shared by " + clash[2] + " and " + clash[3]));
    }

    std::string document;
    document += "{\n";
    document += "  \"scenario\": " + quote(sid_) + ",\n";
    document += "  \"slug\": " + quote(slug_) + ",\n";
    document += "  \"title\": " + quote(title_) + ",\n";
    document += "  \"verdict\": " + quote(verdict) + ",\n";
    document += "  \"checks\": [" + join(checks_json, ", ") + "],\n";
    document += "  \"notes\": [" + join([this]() {
        std::vector<std::string> out;
        for (const std::string& item : notes_) out.push_back(quote(item));
        return out;
    }(), ", ") + "],\n";
    document += "  \"metrics\": " + (metrics != nullptr ? metrics_report_json(*metrics) : std::string("null")) + ",\n";
    document += "  \"metrics_file\": " + quote(rel(root_, metrics_path)) + ",\n";
    document += "  \"merged_log\": " + quote(rel(root_, merged_path)) + ",\n";
    document += "  \"log_lines\": " + std::to_string(merged_rows.size()) + ",\n";
    document += "  \"bad_lines\": " + std::to_string(bad) + ",\n";
    document += "  \"packet_range\": " + (has_range_ ? quote(packet_range_) : std::string("null")) + ",\n";
    document += "  \"nodes\": {" + join(nodes_json, ", ") + "},\n";
    document += "  \"state_files_reset\": " + json_string_list(reset_state_) + ",\n";
    document += "  \"state_collisions\": [" + join(collisions_json, ", ") + "],\n";
    document += "  \"duration_s\": " + fixed2(duration_s_) + ",\n";
    document += "  \"generated_at\": " + quote(now_iso());
    for (const auto& entry : extra_) {
        document += ",\n  " + quote(entry.first) + ": " + entry.second;
    }
    document += "\n}\n";

    const std::string json_path = join_path(root_, "results/" + sid_ + ".json");
    const std::string txt_path = join_path(root_, "results/" + sid_ + ".txt");
    if (!write_text(json_path, document)) {
        std::cout << "FAIL " << slug_ << ": مقدرتش أكتب " << rel(root_, json_path) << "\n";
        return EXIT_FAIL;
    }
    const std::string text = report_text(metrics, verdict);
    if (!write_text(txt_path, text)) {
        std::cout << "FAIL " << slug_ << ": مقدرتش أكتب " << rel(root_, txt_path) << "\n";
        return EXIT_FAIL;
    }

    paths_json_ = rel(root_, json_path);
    paths_txt_ = rel(root_, txt_path);
    paths_log_ = rel(root_, merged_path);
    paths_metrics_ = rel(root_, metrics_path);

    const std::string line = verdict_line(verdict, metrics);
    std::cout << line << "\n";
    std::cout.flush();
    return verdict == "PASS" ? EXIT_PASS : EXIT_FAIL;
}

std::string Scenario::verdict_line(const std::string& verdict, const MetricsReport* metrics) const {
    std::vector<std::string> bits;
    if (metrics != nullptr) {
        bits.push_back("sent " + std::to_string(metrics->packets.sent) + " / delivered " +
                       std::to_string(metrics->packets.delivered) + " / lost " +
                       std::to_string(metrics->packets.lost));
        if (metrics->has_recovery) {
            bits.push_back("recovery " + std::to_string(metrics->recovery_ms) + " ms");
        }
        if (metrics->overhead.has_per_packet) {
            bits.push_back("overhead " + fixed2(metrics->overhead.bytes_per_delivered) + " B/packet");
        } else {
            bits.push_back("overhead n/a B/packet");
        }
    } else {
        bits.push_back("overhead n/a B/packet");
    }
    const std::string numbers = join(bits, ", ");
    if (verdict == "PASS") {
        return "PASS " + slug_ + ": " + numbers + " — " + paths_json_;
    }
    const std::vector<const Check*> failed_checks = failed();
    if (!failed_checks.empty()) {
        const Check* first = failed_checks.front();
        const std::string detail = first->detail.empty() ? std::string() : (": " + first->detail);
        return "FAIL " + slug_ + ": " + first->name + detail + " — " +
               std::to_string(failed_checks.size()) + " من " + std::to_string(checks_.size()) +
               " فحص فشل، التفاصيل في " + paths_txt_;
    }
    return "FAIL " + slug_ + ": مفيش فحوصات اتسجلت — " + paths_txt_;
}

std::string Scenario::report_text(const MetricsReport* metrics, const std::string& verdict) const {
    std::vector<std::string> lines;
    lines.push_back("RECAP-AODV — " + sid_ + ": " + title_);
    lines.push_back("النتيجة: " + verdict);
    lines.push_back("");
    lines.push_back("الأرقام (القسم 12):");
    if (metrics != nullptr) {
        lines.push_back("  زمن الاستعادة: " +
                        (metrics->has_recovery ? (std::to_string(metrics->recovery_ms) + " ms")
                                               : std::string("مش منطبق/مش محسوب")));
        lines.push_back("  DATA مرسلة: " + std::to_string(metrics->packets.sent));
        lines.push_back("  DATA مسلَّمة: " + std::to_string(metrics->packets.delivered));
        lines.push_back("  DATA مفقودة: " + std::to_string(metrics->packets.lost));
        if (!metrics->packets.lost_ids.empty()) {
            std::set<std::string> lost(metrics->packets.lost_ids.begin(), metrics->packets.lost_ids.end());
            lines.push_back("  أرقام المفقود: " + describe_ids(lost));
        }
        if (metrics->overhead.has_per_packet) {
            lines.push_back("  overhead: " + fixed2(metrics->overhead.bytes_per_delivered) + " بايت/حزمة");
        } else {
            lines.push_back("  overhead: مش محسوب");
        }
        if (metrics->overhead.lines_without_bytes) {
            lines.push_back("  تحذير: " + std::to_string(metrics->overhead.lines_without_bytes) +
                            " سطر MSG_SEND من غير extra.bytes");
        }
    } else {
        lines.push_back("  metrics مجابتش تقرير — شوف الملاحظات");
    }
    lines.push_back("");
    lines.push_back("الفحوصات:");
    for (const Check& entry : checks_) {
        lines.push_back(std::string("  [") + (entry.ok ? "OK" : "FAIL") + "] " + entry.name +
                        (entry.detail.empty() ? std::string() : (": " + entry.detail)));
    }
    if (!notes_.empty()) {
        lines.push_back("");
        lines.push_back("ملاحظات:");
        for (const std::string& item : notes_) lines.push_back("  - " + item);
    }
    lines.push_back("");
    lines.push_back("اللوج المجمّع: " + rel(root_, join_path(root_, "results/" + slug_ + ".log")));
    lines.push_back("");
    return join(lines, "\n");
}

// Run one scenario: prerequisites, session, verdict, exit code.
int Scenario::execute() {
    try {
        prepare();
        for (const auto& clash : state_collisions()) {
            note(clash[0] + " مشترك بين " + clash[2] + " و " + clash[3] + " (" + clash[1] +
                 "): العقدتين هيكتبوا على نفس الملف — كل عقدة محتاجة ملف state بتاعها "
                 "(قرار مطلوب في DECISIONS)");
        }
        reset_logs_and_state();
        started_at_ms_ = now_ms();
        start_all();
        body();
    } catch (const PrereqError& error) {
        stop_all();
        std::cout << "MISSING " << slug_ << ": " << error.what() << "\n";
        std::cout << "السيناريو مستني الكود: مش هيعدي قبل ما الملفات دي تبقى موجودة. "
                     "مفيش حاجة اتشغلت ومفيش لوج اتكتب.\n";
        const std::string path = write_prereq_results(error.what());
        if (!path.empty()) std::cout << "سجلت الحالة في " << path << "\n";
        std::cout.flush();
        return EXIT_PREREQ;
    } catch (const WaitTimeout& error) {
        check(false, "السيناريو كمل لآخره", error.what());
        stop_all();
        duration_s_ = static_cast<double>(now_ms() - started_at_ms_) / 1000.0;
        return finish();
    } catch (const std::exception& error) {
        check(false, "السيناريو كمل لآخره", std::string("خطأ غير متوقع: ") + error.what());
        stop_all();
        duration_s_ = static_cast<double>(now_ms() - started_at_ms_) / 1000.0;
        return finish();
    }
    stop_all();
    duration_s_ = static_cast<double>(now_ms() - started_at_ms_) / 1000.0;
    return finish();
}

}  // namespace recap_test

namespace recap_test {

// ---------------------------------------------------------------------------
// The metrics (contract section 12). Same maths as the tool it replaces:
//   recovery_ms  restart event -> first successful DATA after reconciliation
//   sent/delivered/lost   DATA packet ids inside the counted range
//   overhead     bytes of every MSG_SEND divided by DATA packets delivered
// Missing numbers are null with a note, never zero.
// ---------------------------------------------------------------------------

const char* const BOOT_EVENTS[] = {"BOOT", "NODE_START", "RESTART", "BOOT_EPOCH"};
const int BOOT_EVENT_COUNT = 4;
const char* const RECONCILE_EVENTS[] = {"REJOIN_READY", "RECONCILE_READY"};
const int RECONCILE_EVENT_COUNT = 2;
const char* const DATA_SEND_EVENTS[] = {"DATA_SEND", "DATA_SENT"};
const int DATA_SEND_EVENT_COUNT = 2;
const char* const DATA_RECV_EVENTS[] = {"DATA_DELIVERED", "DATA_RECV"};
const int DATA_RECV_EVENT_COUNT = 2;
const char* const BYTE_KEYS[] = {"bytes", "wire_bytes", "frame_bytes", "datagram_bytes", "size"};
const int BYTE_KEY_COUNT = 5;
const std::size_t MAX_LOST_IDS = 20;

bool in_list(const std::string& value, const char* const* list, int count) {
    for (int i = 0; i < count; ++i) {
        if (value == list[i]) return true;
    }
    return false;
}

bool row_is_data_send(const Row& row) {
    return in_list(event_of(row), DATA_SEND_EVENTS, DATA_SEND_EVENT_COUNT) ||
           (event_of(row) == "MSG_SEND" && msg_of(row) == "DATA");
}

bool row_is_data_recv(const Row& row) {
    if (in_list(event_of(row), DATA_RECV_EVENTS, DATA_RECV_EVENT_COUNT)) return true;
    return event_of(row) == "MSG_RECV" && msg_of(row) == "DATA" && result_of(row) == "OK";
}

bool row_bytes(const Row& row, long long& out) {
    for (int i = 0; i < BYTE_KEY_COUNT; ++i) {
        if (jnum(row.obj, BYTE_KEYS[i], out)) return true;
    }
    const Json* extra = row.obj.find("extra");
    if (extra != nullptr && extra->is_object()) {
        for (int i = 0; i < BYTE_KEY_COUNT; ++i) {
            if (jnum(*extra, BYTE_KEYS[i], out)) return true;
        }
    }
    return false;
}

bool row_has_ts(const Row& row) {
    long long value = 0;
    return jnum(row.obj, "ts", value);
}

std::vector<Row> ordered_rows(const std::vector<Row>& rows) {
    std::vector<Row> out = rows;
    std::stable_sort(out.begin(), out.end(), [](const Row& a, const Row& b) {
        const bool a_missing = !row_has_ts(a);
        const bool b_missing = !row_has_ts(b);
        if (a_missing != b_missing) return !a_missing;
        return ts_of(a) < ts_of(b);
    });
    return out;
}

struct RestartPoint {
    std::string node;
    bool has_ts = false;
    long long ts = 0;
    std::string anchor;
};

RestartPoint find_restart(const std::vector<Row>& rows) {
    RestartPoint out;
    std::map<std::string, std::vector<const Row*>> boots;
    const std::vector<Row> sorted = ordered_rows(rows);  // kept alive: boots holds pointers
    for (const Row& row : sorted) {
        if (in_list(event_of(row), BOOT_EVENTS, BOOT_EVENT_COUNT)) {
            boots[node_of(row)].push_back(&row);
        }
    }
    for (const auto& entry : boots) {
        if (entry.second.size() >= 2) {
            const Row* row = entry.second[1];
            out.node = entry.first;
            out.has_ts = row_has_ts(*row);
            out.ts = ts_of(*row);
            out.anchor = event_of(*row);
            return out;
        }
    }
    for (const Row& row : ordered_rows(rows)) {
        if (event_of(row) == "REJOIN_ANNOUNCE" ||
            (event_of(row) == "MSG_SEND" && msg_of(row) == "REJOIN_ANNOUNCE")) {
            out.node = node_of(row);
            out.has_ts = row_has_ts(row);
            out.ts = ts_of(row);
            out.anchor = event_of(row);
            return out;
        }
    }
    return out;
}

struct ReconcilePoint {
    bool has_ts = false;
    long long ts = 0;
    std::string event;
    std::string note;
};

ReconcilePoint find_reconcile(const std::vector<Row>& rows, const std::string& node, bool has_after,
                              long long after_ts) {
    auto scan = [&](bool filter_node, ReconcilePoint& point) {
        for (const Row& row : ordered_rows(rows)) {
            const std::string event = event_of(row);
            const std::string message = msg_of(row);
            const bool event_hit = in_list(event, RECONCILE_EVENTS, RECONCILE_EVENT_COUNT);
            const bool message_hit = in_list(message, RECONCILE_EVENTS, RECONCILE_EVENT_COUNT);
            if (!event_hit && !message_hit) continue;
            const bool row_has = row_has_ts(row);
            const long long ts = ts_of(row);
            if (has_after && row_has && ts < after_ts) continue;
            if (filter_node && node_of(row) != node) continue;
            point.has_ts = row_has;
            point.ts = ts;
            point.event = event_hit ? event : message;
            return true;
        }
        return false;
    };
    ReconcilePoint point;
    if (!node.empty()) {
        if (scan(true, point)) return point;
        if (scan(false, point)) {
            point.note = "reconciliation found at another node, not " + node;
            return point;
        }
        point.note = "no REJOIN_READY event after the restart";
        return point;
    }
    if (scan(false, point)) return point;
    point.note = "no REJOIN_READY event found";
    return point;
}

struct FirstData {
    bool has_ts = false;
    long long ts = 0;
    std::string node;
    std::string note;
};

FirstData first_data_after(const std::vector<Row>& rows, bool has_after, long long after_ts,
                           const std::string& dest) {
    auto scan = [&](bool filter_dest, FirstData& point) {
        for (const Row& row : ordered_rows(rows)) {
            if (!row_is_data_recv(row)) continue;
            const bool row_has = row_has_ts(row);
            const long long ts = ts_of(row);
            if (has_after && row_has && ts < after_ts) continue;
            if (filter_dest && node_of(row) != dest) continue;
            point.has_ts = row_has;
            point.ts = ts;
            point.node = node_of(row);
            return true;
        }
        return false;
    };
    FirstData point;
    if (!dest.empty()) {
        if (scan(true, point)) return point;
        if (scan(false, point)) {
            point.note = "first DATA arrived at " + point.node + ", not at the destination " + dest;
            return point;
        }
        point.note = "no successful DATA after reconciliation";
        return point;
    }
    if (scan(false, point)) return point;
    point.note = "no successful DATA after reconciliation";
    return point;
}

MetricsReport analyse_rows(const std::string& label, const std::vector<Row>& rows, int bad, int blank,
                           const std::string& src, const std::string& dest,
                           bool has_range, long long range_low, long long range_high) {
    MetricsReport report;
    report.file = label;
    report.src = src;
    report.dest = dest;
    report.bad_lines = bad;
    report.blank_lines = blank;
    report.readable_lines = static_cast<long long>(rows.size());
    report.lines = static_cast<long long>(rows.size()) + bad + blank;

    if (rows.empty()) {
        report.notes.push_back("empty log: 0 readable lines (" + std::to_string(blank) + " blank, " +
                               std::to_string(bad) + " unparsable)");
    }

    for (const Row& row : rows) {
        for (int k = 0; k < LOG_KEY_COUNT; ++k) {
            if (row.obj.find(LOG_KEYS[k]) == nullptr) ++report.missing_fields[LOG_KEYS[k]];
        }
    }
    for (const auto& entry : report.missing_fields) {
        report.notes.push_back("field missing: " + entry.first + " on " + std::to_string(entry.second) +
                               " line(s)");
    }

    std::set<std::string> nodes;
    for (const Row& row : rows) {
        if (!node_of(row).empty()) nodes.insert(node_of(row));
    }
    report.nodes.assign(nodes.begin(), nodes.end());

    const RestartPoint restart = find_restart(rows);
    report.restart_node = restart.node;
    report.has_restart_ts = restart.has_ts;
    report.restart_ts = restart.ts;
    report.restart_anchor = restart.anchor;
    if (restart.node.empty()) {
        report.notes.push_back("no restart in this log (no second boot, no REJOIN_ANNOUNCE)");
    }

    if (!restart.node.empty()) {
        const ReconcilePoint reconcile = find_reconcile(rows, restart.node, restart.has_ts, restart.ts);
        report.has_reconcile_ts = reconcile.has_ts;
        report.reconcile_ts = reconcile.ts;
        report.reconcile_event = reconcile.event;
        if (!reconcile.note.empty()) report.notes.push_back(reconcile.note);
        if (restart.has_ts && reconcile.has_ts) {
            const FirstData first = first_data_after(rows, true, reconcile.ts, dest);
            if (!first.note.empty()) report.notes.push_back(first.note);
            report.has_first_data = first.has_ts;
            report.first_data_ts = first.ts;
            report.first_data_node = first.node;
            if (first.has_ts) {
                report.has_recovery = true;
                report.recovery_ms = first.ts - restart.ts;
            }
        }
    }

    // -- packets --------------------------------------------------------
    std::map<std::string, long long> sent;
    std::map<std::string, long long> delivered;
    for (const Row& row : rows) {
        const std::string pid = packet_of(row);
        if (pid.empty() || pid == "-") continue;
        if (has_range) {
            if (!has_packet_number(pid)) continue;
            const long long number = packet_number(pid);
            if (number < range_low || number > range_high) continue;
        }
        if (row_is_data_send(row)) {
            if (!src.empty() && node_of(row) != src) continue;
            ++sent[pid];
        } else if (row_is_data_recv(row)) {
            if (!dest.empty() && node_of(row) != dest) continue;
            ++delivered[pid];
        }
    }
    if (sent.empty()) {
        report.notes.push_back("no DATA send event" + (src.empty() ? std::string() : (" at " + src)));
    }
    if (delivered.empty()) {
        report.notes.push_back("no DATA delivery event" + (dest.empty() ? std::string() : (" at " + dest)));
    }
    report.packets.sent = static_cast<long long>(sent.size());
    report.packets.delivered = static_cast<long long>(delivered.size());
    for (const auto& entry : sent) {
        if (delivered.find(entry.first) == delivered.end()) report.packets.lost_ids.push_back(entry.first);
    }
    report.packets.lost = static_cast<long long>(report.packets.lost_ids.size());
    for (const auto& entry : sent) {
        if (report.packets.sent_ids.size() < MAX_LOST_IDS) report.packets.sent_ids.push_back(entry.first);
    }
    for (const auto& entry : delivered) {
        if (report.packets.delivered_ids.size() < MAX_LOST_IDS) {
            report.packets.delivered_ids.push_back(entry.first);
        }
    }
    if (report.packets.lost_ids.size() > MAX_LOST_IDS) {
        report.packets.lost_ids.resize(MAX_LOST_IDS);
        report.notes.push_back("lost packet ids, first " + std::to_string(MAX_LOST_IDS) + " listed");
    }

    // -- overhead -------------------------------------------------------
    long long total_bytes = 0;
    long long sized = 0;
    long long unsized = 0;
    for (const Row& row : rows) {
        if (event_of(row) != "MSG_SEND") continue;
        long long value = 0;
        if (!row_bytes(row, value)) {
            ++unsized;
            continue;
        }
        total_bytes += value;
        ++sized;
    }
    if (unsized) {
        report.notes.push_back(std::to_string(unsized) +
                               " MSG_SEND lines carry no byte size (add extra.bytes)");
    }
    report.overhead.has_bytes = sized > 0;
    report.overhead.bytes_sent = total_bytes;
    report.overhead.lines_with_bytes = sized;
    report.overhead.lines_without_bytes = unsized;
    report.overhead.packets_delivered = report.packets.delivered;
    if (sized == 0) {
        report.notes.push_back("overhead: no MSG_SEND line carries a byte size");
    } else if (report.packets.delivered == 0) {
        report.notes.push_back("overhead: no delivered DATA packet to divide by");
    } else {
        report.overhead.has_per_packet = true;
        const double raw = static_cast<double>(total_bytes) /
                           static_cast<double>(report.packets.delivered);
        report.overhead.bytes_per_delivered = std::round(raw * 100.0) / 100.0;
    }
    return report;
}

std::string metrics_report_json(const MetricsReport& report) {
    std::string out;
    out += "{";
    out += "\"file\": " + quote(report.file) + ", ";
    out += "\"src\": " + (report.src.empty() ? std::string("null") : quote(report.src)) + ", ";
    out += "\"dest\": " + (report.dest.empty() ? std::string("null") : quote(report.dest)) + ", ";
    out += "\"lines\": " + std::to_string(report.lines) + ", ";
    out += "\"readable_lines\": " + std::to_string(report.readable_lines) + ", ";
    out += "\"bad_lines\": " + std::to_string(report.bad_lines) + ", ";
    out += "\"blank_lines\": " + std::to_string(report.blank_lines) + ", ";
    out += "\"nodes\": " + json_string_list(report.nodes) + ", ";
    std::vector<std::string> missing;
    for (const auto& entry : report.missing_fields) {
        missing.push_back(quote(entry.first) + ": " + std::to_string(entry.second));
    }
    out += "\"missing_fields\": {" + join(missing, ", ") + "}, ";
    out += "\"restart\": {\"node\": " +
           (report.restart_node.empty() ? std::string("null") : quote(report.restart_node)) +
           ", \"ts\": " + json_num_or_null(report.has_restart_ts, report.restart_ts) +
           ", \"anchor\": " +
           (report.restart_anchor.empty() ? std::string("null") : quote(report.restart_anchor)) + "}, ";
    out += "\"reconciled\": {\"event\": " +
           (report.reconcile_event.empty() ? std::string("null") : quote(report.reconcile_event)) +
           ", \"ts\": " + json_num_or_null(report.has_reconcile_ts, report.reconcile_ts) + "}, ";
    out += "\"recovery_ms\": " + json_num_or_null(report.has_recovery, report.recovery_ms) + ", ";
    out += "\"first_data\": {\"ts\": " + json_num_or_null(report.has_first_data, report.first_data_ts) +
           ", \"node\": " +
           (report.first_data_node.empty() ? std::string("null") : quote(report.first_data_node)) + "}, ";
    out += "\"packets\": {\"sent\": " + std::to_string(report.packets.sent) +
           ", \"delivered\": " + std::to_string(report.packets.delivered) +
           ", \"lost\": " + std::to_string(report.packets.lost) +
           ", \"lost_ids\": " + json_string_list(report.packets.lost_ids) +
           ", \"sent_ids\": " + json_string_list(report.packets.sent_ids) +
           ", \"delivered_ids\": " + json_string_list(report.packets.delivered_ids) + "}, ";
    out += "\"overhead\": {\"bytes_sent\": " +
           json_num_or_null(report.overhead.has_bytes, report.overhead.bytes_sent) +
           ", \"msg_send_lines_with_bytes\": " + std::to_string(report.overhead.lines_with_bytes) +
           ", \"msg_send_lines_without_bytes\": " + std::to_string(report.overhead.lines_without_bytes) +
           ", \"packets_delivered\": " + std::to_string(report.overhead.packets_delivered) +
           ", \"bytes_per_delivered_packet\": " +
           (report.overhead.has_per_packet ? fixed2(report.overhead.bytes_per_delivered)
                                           : std::string("null")) +
           "}, ";
    out += "\"notes\": " + json_string_list(report.notes);
    out += "}";
    return out;
}

std::string metrics_document(const MetricsReport& report, const std::string& src, const std::string& dest,
                             bool has_range, long long range_low, long long range_high,
                             const std::vector<std::string>& files, bool merged) {
    std::string packet_range = "null";
    if (has_range) {
        packet_range = "[" + std::to_string(range_low) + ", " + std::to_string(range_high) + "]";
    }
    std::string out;
    out += "{\n";
    out += "  \"generated_at\": " + quote(now_iso()) + ",\n";
    out += "  \"config\": {\n";
    out += "    \"src\": " + (src.empty() ? std::string("null") : quote(src)) + ",\n";
    out += "    \"dest\": " + (dest.empty() ? std::string("null") : quote(dest)) + ",\n";
    out += "    \"packet_range\": " + packet_range + ",\n";
    out += "    \"contract\": \"RECAP-AODV MVP, section 11 log, section 12 numbers\"\n";
    out += "  },\n";
    out += "  \"files\": " + json_string_list(files) + ",\n";
    out += "  \"merged\": " + std::string(merged ? "true" : "false") + ",\n";
    out += "  \"scenarios\": [" + metrics_report_json(report) + "]\n";
    out += "}\n";
    return out;
}

// -- the `recap_test metrics` subcommand --------------------------------

std::vector<std::string> glob_logs(const std::string& folder) {
    std::vector<std::string> files;
    std::error_code ec;
    std::filesystem::directory_iterator it(folder, ec);
    if (ec) return files;
    for (const auto& entry : it) {
        if (!entry.is_regular_file(ec)) continue;
        const std::string name = entry.path().filename().string();
        const bool is_log = name.size() >= 4 && name.substr(name.size() - 4) == ".log";
        const bool is_jsonl = name.size() >= 6 && name.substr(name.size() - 6) == ".jsonl";
        if (is_log || is_jsonl) files.push_back(entry.path().string());
    }
    std::sort(files.begin(), files.end());
    return files;
}

bool parse_packet_range(const std::string& text, long long& low, long long& high) {
    const std::string body = trim(text);
    if (body.empty()) return false;
    std::size_t i = 0;
    while (i < body.size() && body[i] >= '0' && body[i] <= '9') ++i;
    if (i == 0) return false;
    low = std::atoll(body.substr(0, i).c_str());
    high = low;
    while (i < body.size() && (body[i] == ' ' || body[i] == '\t')) ++i;
    if (i == body.size()) return true;
    if (body[i] != '-') return false;
    ++i;
    while (i < body.size() && (body[i] == ' ' || body[i] == '\t')) ++i;
    const std::size_t start = i;
    while (i < body.size() && body[i] >= '0' && body[i] <= '9') ++i;
    if (i != body.size() || i == start) return false;
    high = std::atoll(body.substr(start, i - start).c_str());
    return high >= low;
}

int metrics_command(const std::vector<std::string>& args, const std::string& root) {
    std::vector<std::string> paths;
    std::string src;
    std::string dest;
    std::string out_path = join_path(root, "results/metrics.json");
    bool quiet = false;
    bool merge = false;
    bool has_range = false;
    long long range_low = 0;
    long long range_high = 0;

    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& arg = args[i];
        if (arg == "--quiet") {
            quiet = true;
        } else if (arg == "--merge") {
            merge = true;
        } else if (arg == "--src" || arg == "--dest" || arg == "--packets" || arg == "--out") {
            if (i + 1 >= args.size()) {
                std::cerr << "recap_test metrics: " << arg << " needs a value\n";
                return 2;
            }
            const std::string value = args[++i];
            if (arg == "--src") {
                src = value;
            } else if (arg == "--dest") {
                dest = value;
            } else if (arg == "--out") {
                out_path = value;
            } else {
                if (!parse_packet_range(value, range_low, range_high)) {
                    std::cerr << "packet range must look like 12 or 1-50\n";
                    return 2;
                }
                has_range = true;
            }
        } else if (starts_with(arg, "--")) {
            std::cerr << "recap_test metrics: unknown option " << arg << "\n";
            return 2;
        } else {
            paths.push_back(arg);
        }
    }

    std::vector<std::string> files;
    if (paths.empty()) {
        const char* const folders[] = {"logs", "results"};
        for (const char* folder : folders) {
            const std::string full = join_path(root, folder);
            if (!is_dir(full)) continue;
            for (const std::string& file : glob_logs(full)) files.push_back(file);
        }
    } else {
        for (const std::string& path : paths) {
            if (is_dir(path)) {
                for (const std::string& file : glob_logs(path)) files.push_back(file);
            } else if (is_file(path)) {
                files.push_back(path);
            } else {
                std::cerr << "no such file or directory: " << path << "\n";
            }
        }
    }
    std::sort(files.begin(), files.end());
    files.erase(std::unique(files.begin(), files.end()), files.end());
    if (files.empty()) {
        std::cerr << "no log files found. Put the scenario logs in logs/ or results/ "
                     "(*.log or *.jsonl), or pass a path.\n";
        return 1;
    }

    std::vector<MetricsReport> reports;
    if (merge) {
        std::vector<Row> rows;
        int bad = 0;
        int blank = 0;
        for (const std::string& path : files) {
            std::vector<Row> file_rows;
            int file_bad = 0;
            int file_blank = 0;
            read_log_file(path, file_rows, file_bad, file_blank);
            rows.insert(rows.end(), file_rows.begin(), file_rows.end());
            bad += file_bad;
            blank += file_blank;
        }
        std::set<std::string> nodes;
        for (const Row& row : rows) {
            if (!node_of(row).empty()) nodes.insert(node_of(row));
        }
        const std::string use_src = !src.empty() ? src : (nodes.empty() ? std::string() : *nodes.begin());
        const std::string use_dest = !dest.empty() ? dest : (nodes.empty() ? std::string() : *nodes.rbegin());
        MetricsReport report = analyse_rows("merged: " + std::to_string(files.size()) + " files", rows,
                                           bad, blank, use_src, use_dest, has_range, range_low, range_high);
        report.sources = files;
        reports.push_back(report);
    } else {
        for (const std::string& path : files) {
            std::vector<Row> rows;
            int bad = 0;
            int blank = 0;
            read_log_file(path, rows, bad, blank);
            std::set<std::string> nodes;
            for (const Row& row : rows) {
                if (!node_of(row).empty()) nodes.insert(node_of(row));
            }
            const std::string use_src = !src.empty() ? src : (nodes.empty() ? std::string() : *nodes.begin());
            const std::string use_dest = !dest.empty() ? dest : (nodes.empty() ? std::string() : *nodes.rbegin());
            MetricsReport report = analyse_rows(path, rows, bad, blank, use_src, use_dest,
                                                has_range, range_low, range_high);
            if (files.size() > 1 && report.packets.sent && !report.packets.delivered) {
                report.notes.push_back("this node sent DATA but nothing arrived here: it is one node's "
                                       "half of the run, use --merge or the merged log in results/");
            }
            reports.push_back(report);
        }
    }

    std::vector<std::string> file_names;
    for (const MetricsReport& report : reports) {
        file_names.push_back(rel(root, report.file));
    }
    const MetricsReport& first = reports.front();
    const std::string document = metrics_document(first, src, dest, has_range, range_low, range_high,
                                                  file_names, merge);
    if (!write_text(out_path, document)) {
        std::cerr << "cannot write " << out_path << "\n";
        return 1;
    }

    if (!quiet) {
        std::cout << "\n";
        std::cout << "RECAP-AODV metrics   src=" << (src.empty() ? "(any)" : src)
                  << "  dest=" << (dest.empty() ? "(any)" : dest)
                  << "  packets=" << (has_range ? (std::to_string(range_low) + "-" + std::to_string(range_high))
                                               : std::string("all"))
                  << "\n";
        std::cout << "log  lines  bad  recovery_ms  sent  deliv  lost  B/packet\n";
        for (const MetricsReport& report : reports) {
            std::cout << report.file << "  " << report.lines << "  " << report.bad_lines << "  "
                      << (report.has_recovery ? std::to_string(report.recovery_ms) : std::string("n/a"))
                      << "  " << report.packets.sent << "  " << report.packets.delivered << "  "
                      << report.packets.lost << "  "
                      << (report.overhead.has_per_packet ? fixed2(report.overhead.bytes_per_delivered)
                                                         : std::string("n/a"))
                      << "\n";
        }
        std::cout << "\n";
        for (const MetricsReport& report : reports) {
            if (report.notes.empty()) continue;
            std::cout << report.file << ":\n";
            for (const std::string& item : report.notes) std::cout << "  - " << item << "\n";
        }
        std::cout << "\nJSON written to " << rel(root, out_path) << "\n\n";
    }
    return 0;
}

}  // namespace recap_test

namespace recap_test {

std::string join_set(const std::set<std::string>& values, const std::string& sep) {
    return join(std::vector<std::string>(values.begin(), values.end()), sep);
}

std::vector<const Row*> data_recvs_at(const std::vector<Row>& rows, const std::string& node,
                                      long long after_ts, bool has_after) {
    std::vector<const Row*> out;
    for (const Row& row : rows) {
        if (!is_data_recv(row)) continue;
        if (node_of(row) != node) continue;
        if (has_after && ts_of(row) < after_ts) continue;
        out.push_back(&row);
    }
    return out;
}

// s1 — خط الأساس: DATA من A لـ E على المسار A-B-E (القسم 12، بند 1).
class Baseline : public Scenario {
public:
    Baseline()
        : Scenario("s1", "s1_baseline", "خط الأساس: DATA من A لـ E على A-B-E", PACKET_RANGE) {}

    void body() override {
        wait_ready_all();
        const long long expected = expected_packets();
        note("متوقع " + std::to_string(expected) + " حزمة DATA من " + SOURCE + " لـ " + DEST);
        wait_delivered(expected);

        const std::vector<Row> snapshot = rows();
        std::set<std::string> boots;
        for (const Row& row : snapshot) {
            if (is_boot(row)) boots.insert(node_of(row));
        }
        check(boots.size() == static_cast<std::size_t>(NODE_COUNT), "الخمس عقد قلعوا وكتبوا BOOT",
              "اللي قلع: " + (boots.empty() ? std::string("مفيش") : join_set(boots, ", ")));

        const std::set<std::string> sent_ids =
            in_range(ids_of(sends(snapshot, SOURCE, std::string(), "DATA")), expected);
        check(!sent_ids.empty(), std::string(SOURCE) + " بعت DATA",
              "أرقام الحزم: " + describe_ids(sent_ids));

        // The path is proven by peer= on every hop (tests/scenarios/README.md).
        const std::set<std::string> a_to_b =
            in_range(ids_of(sends(snapshot, "A", "B", "DATA")), expected);
        const std::set<std::string> b_to_e =
            in_range(ids_of(sends(snapshot, "B", "E", "DATA")), expected);
        const std::set<std::string> at_e =
            in_range(ids_of(data_recvs_at(snapshot, DEST, 0, false)), expected);

        check(!sent_ids.empty() && a_to_b == sent_ids, "A بعت كل الحزم للجار B",
              "ناقص عند A→B: " + describe_ids(set_minus(sent_ids, a_to_b)));
        check(!sent_ids.empty() && b_to_e == sent_ids, "B مرر كل الحزم لـ E (مسار A-B-E)",
              "ناقص عند B→E: " + describe_ids(set_minus(sent_ids, b_to_e)));
        check(!sent_ids.empty() && at_e == sent_ids, "E استقبل كل الحزم بـ result=OK",
              "ناقص عند E: " + describe_ids(set_minus(sent_ids, at_e)));

        std::set<std::string> drop_reasons;
        long long drops = 0;
        for (const Row& row : snapshot) {
            if (event_of(row) != EV_DROP) continue;
            ++drops;
            const std::string reason = reason_of(row);
            drop_reasons.insert(reason.empty() ? "-" : reason);
        }
        check(drops == 0, "صفر MSG_DROP في خط الأساس",
              std::to_string(drops) + " سطر MSG_DROP: " + join_set(drop_reasons, ", "));

        set_extra("path", "[\"A\", \"B\", \"E\"]");
        set_extra("packets_expected", std::to_string(expected));
    }
};

// s2 — إعادة تشغيل أثناء الحمل: kill -9 على B وإعادته بعد ثانية (القسم 12، بند 2).
class RestartUnderLoad : public Scenario {
public:
    RestartUnderLoad()
        : Scenario("s2", "s2_restart_under_load",
                   "إعادة تشغيل B أثناء الحمل: مصالحة كاملة وزمن استعادة", nullptr) {}

    void body() override {
        wait_ready_all();
        wait_data_started();

        std::vector<Row> snapshot = rows();
        long long epoch_before = 0;
        for (const Row* row : sends(snapshot, "B", std::string(), std::string())) {
            long long value = 0;
            if (int_field(*row, "sender_epoch", value) && value > epoch_before) epoch_before = value;
        }

        const long long kill_ts = now_ms();
        const pid_t pid = kill9("B");
        note("kill -9 على B (pid " + std::to_string(static_cast<long long>(pid)) + ") عند " +
             std::to_string(kill_ts));
        restart("B");  // waits for BOOT + HELLO again
        std::vector<Row> rejoin_snapshot;
        const Row* rejoin = wait_rejoin("B", kill_ts, rejoin_snapshot);
        const long long rejoin_ts = rejoin != nullptr ? ts_of(*rejoin) : 0;

        const std::vector<Row> after_rejoin = wait_until(
            [rejoin_ts](const std::vector<Row>& rows_) {
                for (const Row& row : rows_) {
                    if (ts_of(row) < rejoin_ts) continue;
                    if (is_data_recv(row) && node_of(row) == DEST) return true;
                }
                return false;
            },
            RECOVERY_TIMEOUT_S, std::string("أول DATA ناجحة عند ") + DEST + " بعد المصالحة");
        const Row* first_data = nullptr;
        for (const Row& row : after_rejoin) {
            if (ts_of(row) < rejoin_ts) continue;
            if (is_data_recv(row) && node_of(row) == DEST) {
                first_data = &row;
                break;
            }
        }
        const long long first_data_ts = first_data != nullptr ? ts_of(*first_data) : 0;
        note("أول DATA بعد المصالحة عند " + std::to_string(first_data_ts) + " (استعادة خام " +
             std::to_string(first_data_ts - kill_ts) + " ms)");

        snapshot = rows();
        long long boots_b = 0;
        for (const Row& row : snapshot) {
            if (is_boot(row) && node_of(row) == "B") ++boots_b;
        }
        check(boots_b >= 2, "B كتب BOOT تاني بعد الإعادة", "عدد BOOT لـ B: " + std::to_string(boots_b));

        // Section 9 handshake, in order, all after the kill.
        std::vector<std::string> names;
        for (const Row& row : snapshot) {
            if (ts_of(row) < kill_ts) continue;
            const std::string message = msg_of(row);
            if (!in_list(message, REJOIN_HANDSHAKE, REJOIN_STEP_COUNT)) continue;
            names.push_back(message);
        }
        std::vector<std::string> missing;
        for (int i = 0; i < REJOIN_STEP_COUNT; ++i) {
            const std::string step = REJOIN_HANDSHAKE[i];
            if (std::find(names.begin(), names.end(), step) == names.end()) missing.push_back(step);
        }
        std::vector<std::string> unique_names;
        for (const std::string& name : names) {
            if (std::find(unique_names.begin(), unique_names.end(), name) == unique_names.end()) {
                unique_names.push_back(name);
            }
        }
        check(missing.empty(),
              std::string("المصافحة كاملة: ") + join(std::vector<std::string>(
                  REJOIN_HANDSHAKE, REJOIN_HANDSHAKE + REJOIN_STEP_COUNT), " ← "),
              "ناقص: " + (missing.empty() ? std::string("-") : join(missing, ", ")) +
                  " (اللي اتشاف: " + (unique_names.empty() ? std::string("-") : join(unique_names, ", ")) + ")");
        if (missing.empty()) {
            std::vector<long long> first_index;
            for (int i = 0; i < REJOIN_STEP_COUNT; ++i) {
                const std::string step = REJOIN_HANDSHAKE[i];
                const std::vector<std::string>::const_iterator found =
                    std::find(names.begin(), names.end(), step);
                first_index.push_back(static_cast<long long>(found - names.begin()));
            }
            bool ordered = true;
            for (std::size_t i = 1; i < first_index.size(); ++i) {
                if (first_index[i] < first_index[i - 1]) ordered = false;
            }
            check(ordered, "ترتيب المصافحة زي القسم 9",
                  "الترتيب اللي اتشاف: " + join(unique_names, " ← "));
        }

        // Epoch must move forward by one boot (section 7: BOOT_EPOCH_START 1, +1 كل إقلاع).
        const Row* announce = nullptr;
        for (const Row& row : snapshot) {
            if (ts_of(row) < kill_ts) continue;
            if (msg_of(row) == "REJOIN_ANNOUNCE" && event_of(row) == EV_SEND) {
                announce = &row;
                break;
            }
        }
        long long after = 0;
        const bool has_after = announce != nullptr && int_field(*announce, "sender_epoch", after);
        if (!has_after || epoch_before == 0) {
            note("حقول sender_epoch فاضية (0) في اللوج: مش قادر أتحقق إن epoch زاد 1 — "
                 "كل سطر لازم يكتب sender_epoch (القسم 11)");
        } else {
            check(after == epoch_before + 1, "boot epoch زاد 1 بالظبط بعد الإعادة",
                  "قبل: " + std::to_string(epoch_before) + "، بعد: " + std::to_string(after));
        }

        const std::vector<const Row*> delivered = data_recvs_at(snapshot, DEST, 0, false);
        check(!delivered.empty(), "DATA رجعت توصل E بعد المصالحة",
              "عدد الحزم الواصلة: " + std::to_string(delivered.size()));

        set_extra("kill_ts", std::to_string(kill_ts));
        set_extra("rejoin_ts", std::to_string(rejoin_ts));
        set_extra("first_data_after_rejoin_ts", std::to_string(first_data_ts));
    }
};

// s3 — إعادة تشغيل والمسار البديل شغّال (القسم 12، بند 3).
class RestartWithAlternate : public Scenario {
public:
    RestartWithAlternate()
        : Scenario("s3", "s3_restart_alt_path", "إعادة تشغيل B والمسار البديل A-C-D-E شغّال",
                   nullptr) {}

    void body() override {
        wait_ready_all();
        wait_data_started();

        const long long kill_ts = now_ms();
        const pid_t pid = kill9("B");
        note("kill -9 على B (pid " + std::to_string(static_cast<long long>(pid)) + ") عند " +
             std::to_string(kill_ts));

        const std::vector<Row> alt = wait_until(
            [kill_ts](const std::vector<Row>& rows_) {
                const bool a_to_c = !sends(rows_, "A", "C", "DATA").empty();
                const bool c_to_d = !sends(rows_, "C", "D", "DATA").empty();
                const bool d_to_e = !sends(rows_, "D", "E", "DATA").empty();
                const bool at_e = !data_recvs_at(rows_, DEST, kill_ts, true).empty();
                return a_to_c && c_to_d && d_to_e && at_e;
            },
            DATA_TIMEOUT_S, "المسار البديل A-C-D-E (A→C، C→D، D→E، و DATA توصل E)");

        const std::size_t arrived = data_recvs_at(alt, DEST, kill_ts, true).size();
        check(true, "المسار البديل A-C-D-E اشتغل بعد موت B",
              "A→C، C→D، D→E، و " + std::to_string(arrived) + " حزمة وصلت E");

        // The RREPs that rebuild the route are written by C and D around the same
        // moment as the first DATA on the alternate path, so wait for them instead
        // of reading whatever the log holds at this instant. If they really never
        // come, the wait times out and the check below still reports it with its
        // original message.
        try {
            wait_until(
                [kill_ts](const std::vector<Row>& rows_) {
                    for (const Row& row : rows_) {
                        if (msg_of(row) != "RREP") continue;
                        if (ts_of(row) < kill_ts) continue;
                        return true;
                    }
                    return false;
                },
                RECOVERY_TIMEOUT_S, std::string("RREP يعيد بناء المسار بعد موت B"));
        } catch (const WaitTimeout& error) {
            note(std::string("استنيت RREP بعد موت B ومالقيتوش: ") + error.what());
        }

        std::vector<Row> snapshot = rows();
        std::set<std::string> rrep_nodes;
        for (const Row& row : snapshot) {
            if (msg_of(row) != "RREP") continue;
            if (ts_of(row) < kill_ts) continue;
            rrep_nodes.insert(node_of(row));
        }
        check(!rrep_nodes.empty(), "RREP اتبعت من C و D لإعادة بناء المسار",
              "RREP من: " + (rrep_nodes.empty() ? std::string("مفيش") : join_set(rrep_nodes, ", ")));

        restart("B");
        std::vector<Row> rejoin_snapshot;
        const Row* rejoin = wait_rejoin("B", kill_ts, rejoin_snapshot);
        const long long rejoin_ts = rejoin != nullptr ? ts_of(*rejoin) : 0;

        const std::vector<Row> after_rejoin = wait_until(
            [rejoin_ts](const std::vector<Row>& rows_) {
                for (const Row& row : rows_) {
                    if (ts_of(row) < rejoin_ts) continue;
                    if (is_data_recv(row) && node_of(row) == DEST) return true;
                }
                return false;
            },
            RECOVERY_TIMEOUT_S, std::string("DATA توصل ") + DEST + " بعد رجوع B");
        long long first_data_ts = 0;
        for (const Row& row : after_rejoin) {
            if (ts_of(row) < rejoin_ts) continue;
            if (is_data_recv(row) && node_of(row) == DEST) {
                first_data_ts = ts_of(row);
                break;
            }
        }

        // Liveness, without racing the traffic generator: A sends a burst of 50
        // packets and then idles for repeat_interval_ms, so a restart that lands in
        // that gap leaves no A send at the instant we look, even though the route
        // never went away. Wait for the first A DATA send at or after the rejoin,
        // then read the same rows this check has always read.
        try {
            wait_until(
                [rejoin_ts](const std::vector<Row>& rows_) {
                    for (const Row& row : rows_) {
                        if (ts_of(row) < rejoin_ts) continue;
                        if (!is_data_send(row)) continue;
                        if (node_of(row) != "A") continue;
                        return true;
                    }
                    return false;
                },
                RECOVERY_TIMEOUT_S, std::string("A يبعت DATA بعد رجوع B"));
        } catch (const WaitTimeout& error) {
            note(std::string("استنيت DATA من A بعد رجوع B ومالقيتها: ") + error.what());
        }

        snapshot = rows();
        std::set<std::string> hops;
        for (const Row& row : snapshot) {
            if (ts_of(row) < rejoin_ts) continue;
            if (event_of(row) != EV_SEND || msg_of(row) != "DATA") continue;
            if (node_of(row) != "A") continue;
            hops.insert(peer_of(row));
        }
        check(!hops.empty(), "المسار فضل شغّال بعد رجوع B",
              "A بيبعت DATA لـ: " + (hops.empty() ? std::string("مفيش") : join_set(hops, ", ")));
        note("المسار المستخدم بعد رجوع B: A → " + (hops.empty() ? std::string("-") : join_set(hops, " → ")));
        check(first_data_ts >= rejoin_ts, "DATA وصلت بعد المصالحة مش قبلها",
              "rejoin=" + std::to_string(rejoin_ts) + "، أول DATA=" + std::to_string(first_data_ts));

        long long rerr = 0;
        for (const Row& row : snapshot) {
            if (msg_of(row) == "RERR" && ts_of(row) >= kill_ts) ++rerr;
        }
        note(std::to_string(rerr) + " سطر RERR بعد موت B (متوقع: إبطال المسار اللي كان بيمر بيه)");

        set_extra("kill_ts", std::to_string(kill_ts));
        set_extra("rejoin_ts", std::to_string(rejoin_ts));
        set_extra("alt_path_hops", std::to_string(arrived));
    }
};

}  // namespace recap_test

namespace recap_test {

// s4 — replay من جيل قديم: حزمة قديمة بعد اعتماد epoch جديدة (القسم 12، بند 4).
class ReplayOldGeneration : public Scenario {
public:
    ReplayOldGeneration()
        : Scenario("s4", "s4_replay_old_epoch",
                   "replay حزمة من جيل قديم بعد اعتماد epoch جديدة", nullptr) {}

    void body() override {
        wait_ready_all();
        wait_data_started();

        std::vector<Row> snapshot = rows();
        const Row* old = nullptr;
        for (const Row& row : snapshot) {
            if (is_data_recv(row) && node_of(row) == DEST) old = &row;
        }
        if (old == nullptr) {
            throw WaitTimeout("مفيش حزمة DATA وصلت E قبل الإعادة، مفيش حاجة أكررها");
        }
        const std::string old_packet = packet_of(*old);
        long long old_seq = 0;
        long long old_epoch = 0;
        int_field(*old, "link_sequence", old_seq);
        int_field(*old, "sender_epoch", old_epoch);
        note("الحزمة اللي هتتعاد: packet_id=" + old_packet + "، link_sequence=" +
             std::to_string(old_seq) + "، epoch=" + std::to_string(old_epoch));

        // Advance the epoch: B restarts, the neighbour adopts epoch+1 (section 9).
        const long long kill_ts = now_ms();
        kill9("B");
        restart("B");
        std::vector<Row> rejoin_snapshot;
        const Row* rejoin = wait_rejoin("B", kill_ts, rejoin_snapshot);
        const long long rejoin_ts = rejoin != nullptr ? ts_of(*rejoin) : 0;

        snapshot = rows();
        long long new_epoch = 0;
        for (const Row& row : snapshot) {
            if (ts_of(row) < kill_ts) continue;
            if (node_of(row) != "B") continue;
            long long value = 0;
            if (int_field(row, "sender_epoch", value) && value > new_epoch) new_epoch = value;
        }
        note("epoch بعد الإعادة: " + std::to_string(new_epoch) + " (كان " + std::to_string(old_epoch) + ")");

        const std::string key = hmac_key(root_);
        const long long tx = 900000 + (now_ms() / 1000) % 100000;
        std::vector<std::pair<std::string, std::string>> fields;
        fields.emplace_back("packet_id", quote(old_packet));
        fields.emplace_back("ttl", std::to_string(RREQ_TTL));
        fields.emplace_back("link_sequence", std::to_string(old_seq));
        fields.emplace_back("app_payload", quote("replay-of-generation-" + std::to_string(old_epoch)));
        fields.emplace_back(FRAME_EPOCH_FIELD, std::to_string(old_epoch));
        const std::string frame = build_frame("DATA", "B", "E", tx, fields, key);
        const long long inject_ts = now_ms();
        const std::size_t size = send_frame(port_of(DEST), frame);
        note("اتبعتت حزمة replay (" + std::to_string(size) + " بايت) لـ " + DEST + " عند " +
             std::to_string(inject_ts));

        const Row* drop = nullptr;
        std::vector<Row> dropped;  // kept alive: drop points into it
        try {
            dropped = wait_until(
                [inject_ts](const std::vector<Row>& rows_) {
                    for (const Row& row : rows_) {
                        if (ts_of(row) < inject_ts) continue;
                        if (event_of(row) == EV_DROP && node_of(row) == DEST) return true;
                    }
                    return false;
                },
                RECOVERY_TIMEOUT_S,
                std::string("MSG_DROP عند ") + DEST + " للحزمة القديمة");
            for (const Row& row : dropped) {
                if (ts_of(row) < inject_ts) continue;
                if (event_of(row) == EV_DROP && node_of(row) == DEST) {
                    drop = &row;
                    break;
                }
            }
        } catch (const WaitTimeout& error) {
            check(false, "الحزمة القديمة اترفضت بـ MSG_DROP", error.what());
        }

        if (drop != nullptr) {
            const std::string reason = reason_of(*drop);
            check(result_of(*drop) == "FAIL", "MSG_DROP بـ result=FAIL",
                  "اللي اتكتب: " + (result_of(*drop).empty() ? std::string("-") : result_of(*drop)));
            check(reason == "EPOCH_MISMATCH", "سبب الرفض EPOCH_MISMATCH",
                  "السبب اللي اتكتب: " + (reason.empty() ? std::string("-") : reason));
            if (reason == "HMAC_FAIL") {
                note("HMAC_FAIL معناها إن الـ frame اللي الـ harness بيبنيه مش مطابق للعقدة: "
                     "راجع ترتيب المفاتيح وحقل الـ epoch وتغطية الـ 0x1F في القسم 5");
            }

            snapshot = rows();
            long long rerr = 0;
            for (const Row& row : snapshot) {
                if (ts_of(row) < ts_of(*drop)) continue;
                if (msg_of(row) == "RERR") ++rerr;
            }
            check(rerr == 0, "مفيش RERR بعد الرفض (المسار متأثرش)",
                  std::to_string(rerr) + " سطر RERR");

            const long long drop_ts = ts_of(*drop);
            try {
                const std::vector<Row> later = wait_until(
                    [drop_ts](const std::vector<Row>& rows_) {
                        for (const Row& row : rows_) {
                            if (ts_of(row) <= drop_ts) continue;
                            if (is_data_recv(row) && node_of(row) == DEST) return true;
                        }
                        return false;
                    },
                    RECOVERY_TIMEOUT_S, "DATA عادية لسه بتوصل بعد الحزمة المرفوضة");
                const Row* found = nullptr;
                for (const Row& row : later) {
                    if (ts_of(row) <= drop_ts) continue;
                    if (is_data_recv(row) && node_of(row) == DEST) {
                        found = &row;
                        break;
                    }
                }
                check(true, "DATA عادية لسه بتوصل بعد الرفض",
                      "packet_id=" + (found != nullptr ? packet_of(*found) : std::string("-")) +
                          " عند " + std::to_string(found != nullptr ? ts_of(*found) : 0));
            } catch (const WaitTimeout& error) {
                check(false, "DATA عادية لسه بتوصل بعد الرفض", error.what());
            }
        }

        set_extra("replayed_packet", quote(old_packet));
        set_extra("replayed_epoch", std::to_string(old_epoch));
        set_extra("current_epoch_after_restart", std::to_string(new_epoch));
        set_extra("inject_ts", std::to_string(inject_ts));
        set_extra("rejoin_ts", std::to_string(rejoin_ts));
    }
};

// s5 — ادعاء epoch مزوّر: عقدة تدّعي epoch أعلى بدون proof صحيح (القسم 12، بند 5).
class ForgedEpoch : public Scenario {
public:
    ForgedEpoch()
        : Scenario("s5", "s5_forged_epoch",
                   "ادعاء epoch مزوّر: EPOCH_NACK و accepted_epoch ما اتغيرش", nullptr) {}

    void body() override {
        wait_ready_all();
        wait_data_started();

        const std::vector<Row> snapshot = rows();
        long long current = 0;
        for (const Row* row : sends(snapshot, "B", std::string(), std::string())) {
            long long value = 0;
            if (int_field(*row, "sender_epoch", value) && value > current) current = value;
        }
        const long long forged = current + 5;

        std::string peer_epoch_path;
        const auto state = state_paths_.find(DEST);
        if (state != state_paths_.end()) {
            const auto entry = state->second.find("peer_epoch_file");
            if (entry != state->second.end()) peer_epoch_path = entry->second;
        }
        std::string before;
        bool has_before = false;
        if (!peer_epoch_path.empty()) {
            has_before = read_text(peer_epoch_path, before);
            if (!has_before) {
                note("state/peer_epoch.json لسه مش موجود قبل السيناريو — مش هقدر أقارن");
            }
        }

        const std::string key = hmac_key(root_);
        const std::string nonce = random_hex(8);
        const long long tx = 800000 + (now_ms() / 1000) % 100000;
        std::vector<std::pair<std::string, std::string>> fields;
        fields.emplace_back("challenge_nonce", quote(nonce));
        fields.emplace_back("boot_epoch", std::to_string(forged));
        fields.emplace_back("proof", quote(random_hex(32)));  // not HMAC(key, nonce||epoch)
        const std::string frame = build_frame("EPOCH_PROOF", "B", "E", tx, fields, key);
        const long long inject_ts = now_ms();
        const std::size_t size = send_frame(port_of(DEST), frame);
        note("ادعاء epoch=" + std::to_string(forged) + " (الحالي " + std::to_string(current) +
             ") اتبعت لـ " + DEST + " في " + std::to_string(size) + " بايت عند " +
             std::to_string(inject_ts));

        const Row* nack = nullptr;
        std::vector<Row> nacked;  // kept alive: nack points into it
        try {
            nacked = wait_until(
                [inject_ts](const std::vector<Row>& rows_) {
                    for (const Row& row : rows_) {
                        if (ts_of(row) < inject_ts) continue;
                        if (msg_of(row) == "EPOCH_NACK" && node_of(row) == DEST) return true;
                    }
                    return false;
                },
                RECOVERY_TIMEOUT_S, std::string("EPOCH_NACK من ") + DEST + " للادعاء المزوّر");
            for (const Row& row : nacked) {
                if (ts_of(row) < inject_ts) continue;
                if (msg_of(row) == "EPOCH_NACK" && node_of(row) == DEST) {
                    nack = &row;
                    break;
                }
            }
        } catch (const WaitTimeout& error) {
            check(false, std::string(DEST) + " ردت EPOCH_NACK على الادعاء المزوّر", error.what());
        }

        if (nack != nullptr) {
            const std::string reason = reason_of(*nack);
            check(result_of(*nack) == "FAIL", "EPOCH_NACK بـ result=FAIL",
                  "اللي اتكتب: " + (result_of(*nack).empty() ? std::string("-") : result_of(*nack)));
            check(reason == "STALE_EPOCH" || reason == "REPLAY", "سبب الرفض من القسم 6",
                  "السبب اللي اتكتب: " + (reason.empty() ? std::string("-") : reason));
        }

        const std::vector<Row> after = rows();
        long long acks = 0;
        for (const Row& row : after) {
            if (ts_of(row) < inject_ts) continue;
            if (msg_of(row) == "REJOIN_ACK" && node_of(row) == DEST) ++acks;
        }
        check(acks == 0, "مفيش REJOIN_ACK للادعاء المزوّر",
              std::to_string(acks) + " سطر REJOIN_ACK بعد الادعاء");

        if (has_before && !peer_epoch_path.empty()) {
            std::string now_bytes;
            const bool has_after = read_text(peer_epoch_path, now_bytes);
            check(has_after && now_bytes == before, "state/peer_epoch.json ما اتغيرش",
                  (has_after && now_bytes == before) ? "نفس المحتوى" : "الملف اتغير بعد الادعاء");
        }

        try {
            const std::vector<Row> later = wait_until(
                [inject_ts](const std::vector<Row>& rows_) {
                    for (const Row& row : rows_) {
                        if (ts_of(row) <= inject_ts) continue;
                        if (is_data_recv(row) && node_of(row) == DEST) return true;
                    }
                    return false;
                },
                RECOVERY_TIMEOUT_S, "DATA عادية لسه بتوصل بعد الادعاء");
            const Row* found = nullptr;
            for (const Row& row : later) {
                if (ts_of(row) <= inject_ts) continue;
                if (is_data_recv(row) && node_of(row) == DEST) {
                    found = &row;
                    break;
                }
            }
            check(true, "المسار متأثرش: DATA لسه بتوصل",
                  "packet_id=" + (found != nullptr ? packet_of(*found) : std::string("-")) +
                      " عند " + std::to_string(found != nullptr ? ts_of(*found) : 0));
        } catch (const WaitTimeout& error) {
            check(false, "المسار متأثرش: DATA لسه بتوصل", error.what());
        }

        set_extra("forged_epoch", std::to_string(forged));
        set_extra("current_epoch", std::to_string(current));
        set_extra("inject_ts", std::to_string(inject_ts));
    }
};

// ---------------------------------------------------------------------------
// Command line: one scenario, all five, or the metrics.
// ---------------------------------------------------------------------------

Scenario* make_scenario(const std::string& name) {
    if (name == "s1") return new Baseline();
    if (name == "s2") return new RestartUnderLoad();
    if (name == "s3") return new RestartWithAlternate();
    if (name == "s4") return new ReplayOldGeneration();
    if (name == "s5") return new ForgedEpoch();
    return nullptr;
}

std::string read_verdict(const std::string& root, const std::string& sid) {
    std::string text;
    if (!read_text(join_path(root, "results/" + sid + ".json"), text)) return std::string();
    Json parsed;
    JsonParser parser(text);
    if (!parser.parse(parsed)) return std::string();
    return jstr(parsed, "verdict");
}

std::string last_line(const std::string& text) {
    std::string out;
    std::istringstream stream(text);
    std::string line;
    while (std::getline(stream, line)) {
        const std::string trimmed = trim(line);
        if (!trimmed.empty()) out = trimmed;
    }
    return out;
}

// The line to show for a scenario: its own PASS/FAIL/MISSING line when it
// printed one, otherwise the last line it wrote.
std::string verdict_line_of(const std::string& text) {
    std::string best;
    std::istringstream stream(text);
    std::string line;
    while (std::getline(stream, line)) {
        const std::string trimmed = trim(line);
        if (starts_with(trimmed, "PASS ") || starts_with(trimmed, "FAIL ") ||
            starts_with(trimmed, "MISSING ")) {
            best = trimmed;
        }
    }
    return best.empty() ? last_line(text) : best;
}

int run_all(const std::vector<std::string>& args, const std::string& root, const std::string& self) {
    bool stop_on_fail = false;
    std::vector<std::string> wanted;
    for (const std::string& arg : args) {
        if (arg == "--stop-on-fail") {
            stop_on_fail = true;
        } else if (!starts_with(arg, "-")) {
            wanted.push_back(arg);
        }
    }
    const char* const order[] = {"s1", "s2", "s3", "s4", "s5"};
    std::vector<std::string> todo;
    for (const char* sid : order) {
        if (wanted.empty() ||
            std::find(wanted.begin(), wanted.end(), std::string(sid)) != wanted.end()) {
            todo.push_back(sid);
        }
    }

    std::cout << "RECAP-AODV — " << todo.size() << " سيناريو، بالترتيب\n\n";
    std::cout.flush();

    int worst = 0;
    std::vector<std::string> passed;
    std::vector<std::string> not_passed;
    for (const std::string& sid : todo) {
        char pattern[] = "/tmp/recap_test_out_XXXXXX";
        const int fd = ::mkstemp(pattern);
        const std::string capture = pattern;
        const double started = monotonic_s();
        pid_t pid = -1;
        if (fd >= 0) {
            pid = ::fork();
            if (pid == 0) {
                ::dup2(fd, STDOUT_FILENO);
                ::dup2(fd, STDERR_FILENO);
                ::execl(self.c_str(), self.c_str(), sid.c_str(), static_cast<char*>(nullptr));
                _exit(127);
            }
        }
        int status = 0;
        if (pid > 0) {
            ::waitpid(pid, &status, 0);
        }
        if (fd >= 0) ::close(fd);
        const double elapsed = monotonic_s() - started;

        std::string output;
        read_text(capture, output);
        if (fd >= 0) ::unlink(capture.c_str());

        const int code = WIFEXITED(status) ? WEXITSTATUS(status) : 1;
        const std::string verdict = read_verdict(root, sid);
        std::string line = verdict_line_of(output);
        if (line.empty()) {
            line = "FAIL " + sid + ": السيناريو خرج بـ " + std::to_string(code) +
                   " ومطبعش نتيجة — مفيش output";
        }
        std::cout << line << "   (" << fixed2(elapsed) << " ثانية)\n";
        std::cout.flush();

        if (code != 0) {
            const int level = (verdict == "MISSING_PREREQUISITES") ? 2 : 1;
            if (level > worst) worst = level;
            not_passed.push_back(sid);
            if (stop_on_fail) {
                std::cout << "\nوقفت عند " << sid << " (--stop-on-fail)\n";
                break;
            }
        } else {
            passed.push_back(sid);
        }
    }

    std::cout << "\n";
    std::cout << "الخلاصة: " << passed.size() << " من " << todo.size() << " نجحوا";
    if (!not_passed.empty()) std::cout << " — " << join(not_passed, ", ");
    std::cout << "\n";
    std::cout << "الأرقام والفحوصات في results/sN.txt و results/sN.json، واللوج المجمّع في results/sN_*.log\n";
    std::cout.flush();
    return worst;
}

void print_usage() {
    std::cout << "recap_test — RECAP-AODV tests (contract section 12), C++17.\n"
                 "\n"
                 "  ./build/recap_test s1                 # سيناريو واحد: s1 s2 s3 s4 s5\n"
                 "  ./build/recap_test all                # الخمسة بالترتيب\n"
                 "  ./build/recap_test all s2 s4          # بعضهم بس\n"
                 "  ./build/recap_test all --stop-on-fail\n"
                 "  ./build/recap_test metrics results/s1_baseline.log --src A --dest E\n"
                 "\n"
                 "كل سيناريو بيكتب results/sN.json و results/sN.txt و results/sN_<name>.log،\n"
                 "وبياخد المنافذ والجيران من القسم 4 والثوابت من القسم 7 واللوج من القسم 11.\n"
                 "لو ./build/recap_node أو config/node_*.json لسه مش موجودين بيطبع سطر واحد\n"
                 "بيقول الناقص ومين صاحبه ويخرج بكود 2. لو المتوقع مش حاصل بيطبع FAIL ويخرج 1.\n";
    std::cout.flush();
}

int main_entry(int argc, char** argv) {
    std::vector<std::string> args;
    for (int i = 1; i < argc; ++i) args.push_back(argv[i]);
    const std::string root = repo_root();
    if (args.empty()) {
        print_usage();
        return EXIT_PREREQ;
    }
    const std::string command = args[0];
    if (command == "--help" || command == "-h" || command == "help") {
        print_usage();
        return EXIT_PASS;
    }
    if (command == "metrics") {
        const std::vector<std::string> rest(args.begin() + 1, args.end());
        return metrics_command(rest, root);
    }
    if (command == "all") {
        const std::vector<std::string> rest(args.begin() + 1, args.end());
        return run_all(rest, root, executable_path());
    }
    Scenario* scenario = make_scenario(command);
    if (scenario == nullptr) {
        std::cout << "recap_test: مفيش سيناريو اسمه " << command << "\n\n";
        print_usage();
        return EXIT_PREREQ;
    }
    if (args.size() > 1 && (args[1] == "--help" || args[1] == "-h")) {
        std::cout << scenario->slug() << "\n";
        std::cout << "شغّله من جذر الريبو: ./build/recap_test " << command << "\n";
        std::cout << "بياخد المنافذ والجيران من القسم 4، والثوابت من القسم 7، واللوج من القسم 11.\n";
        delete scenario;
        return EXIT_PASS;
    }
    const int code = scenario->execute();
    delete scenario;
    return code;
}

}  // namespace recap_test

int main(int argc, char** argv) { return recap_test::main_entry(argc, argv); }
