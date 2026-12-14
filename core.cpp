// FinShield: financial records and encrypted local vault, C++17 / OpenSSL.
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#endif

using namespace std;
namespace fs = std::filesystem;
using Bytes = vector<unsigned char>;
constexpr size_t MAX_FILE = 16 * 1024 * 1024;
constexpr int KDF_ROUNDS = 600000;
constexpr int64_t MAX_AMOUNT = 1000000000000LL; // in kopecks
constexpr size_t MAX_RECORDS = 10000;
const string MAGIC = "FSV1";

struct Error : runtime_error { using runtime_error::runtime_error; };
struct Secret {
    array<unsigned char, 32> data{};
    Secret() = default;
    Secret(const Secret&) = delete;
    Secret& operator=(const Secret&) = delete;
    ~Secret() { clear(); }
    void clear() { OPENSSL_cleanse(data.data(), data.size()); }
};

string hexEncode(const string& s) {
    static const char* digits = "0123456789abcdef";
    string result; result.reserve(s.size() * 2);
    for (unsigned char c : s) { result += digits[c >> 4]; result += digits[c & 15]; }
    return result;
}
int hexDigit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    throw Error("PROTOCOL");
}
string hexDecode(const string& s) {
    if (s.size() % 2) throw Error("PROTOCOL");
    string result; result.reserve(s.size() / 2);
    for (size_t i = 0; i < s.size(); i += 2)
        result += static_cast<char>(hexDigit(s[i]) * 16 + hexDigit(s[i + 1]));
    return result;
}
vector<string> split(const string& s, char delimiter) {
    vector<string> result; size_t start = 0;
    for (;;) {
        size_t end = s.find(delimiter, start);
        result.push_back(s.substr(start, end == string::npos ? end : end - start));
        if (end == string::npos) return result;
        start = end + 1;
    }
}
int64_t number(const string& s) {
    int64_t x = 0;
    auto r = from_chars(s.data(), s.data() + s.size(), x);
    if (r.ec != errc{} || r.ptr != s.data() + s.size()) throw Error("INVALID");
    return x;
}
bool validDate(const string& s) {
    if (s.size() != 10 || s[4] != '-' || s[7] != '-') return false;
    for (size_t i = 0; i < s.size(); ++i)
        if (i != 4 && i != 7 && (s[i] < '0' || s[i] > '9')) return false;
    int y = stoi(s.substr(0, 4)), m = stoi(s.substr(5, 2)), d = stoi(s.substr(8, 2));
    if (y < 1900 || y > 9999 || m < 1 || m > 12) return false;
    int days[] = {31,28,31,30,31,30,31,31,30,31,30,31};
    if (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)) days[1] = 29;
    return d >= 1 && d <= days[m - 1];
}
void randomFill(unsigned char* p, size_t n) {
    if (RAND_bytes(p, static_cast<int>(n)) != 1) throw Error("CRYPTO");
}
void deriveKey(const string& password, const array<unsigned char, 16>& salt, Secret& key) {
    if (password.empty() || password.size() > 1024) throw Error("PASSWORD");
    if (PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
        salt.data(), static_cast<int>(salt.size()), KDF_ROUNDS, EVP_sha256(),
        static_cast<int>(key.data.size()), key.data.data()) != 1) throw Error("CRYPTO");
}

class Crypto {
    using Context = unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
    static void check(int result) { if (result != 1) throw Error("CRYPTO"); }
public:
    // Layout: magic (4), salt (16), nonce (12), tag (16), ciphertext.
    // The magic, salt and nonce are also authenticated as additional data.
    static Bytes encrypt(const string& plain, const Secret& key, const array<unsigned char,16>& salt) {
        if (plain.size() > MAX_FILE - 48) throw Error("LIMIT");
        Bytes header(MAGIC.begin(), MAGIC.end());
        header.insert(header.end(), salt.begin(), salt.end());
        array<unsigned char,12> nonce{}; randomFill(nonce.data(), nonce.size());
        header.insert(header.end(), nonce.begin(), nonce.end());
        Context ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
        if (!ctx) throw Error("CRYPTO");
        check(EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr));
        check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr));
        check(EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data.data(), nonce.data()));
        int n = 0, total = 0;
        check(EVP_EncryptUpdate(ctx.get(), nullptr, &n, header.data(), static_cast<int>(header.size())));
        Bytes ciphertext(plain.size() + 16);
        check(EVP_EncryptUpdate(ctx.get(), ciphertext.data(), &n,
            reinterpret_cast<const unsigned char*>(plain.data()), static_cast<int>(plain.size())));
        total = n;
        check(EVP_EncryptFinal_ex(ctx.get(), ciphertext.data() + total, &n)); total += n;
        array<unsigned char,16> tag{};
        check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, tag.data()));
        header.insert(header.end(), tag.begin(), tag.end());
        header.insert(header.end(), ciphertext.begin(), ciphertext.begin() + total);
        return header;
    }
    static string decrypt(const Bytes& file, const Secret& key) {
        Context ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
        if (!ctx) throw Error("CRYPTO");
        check(EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr));
        check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr));
        check(EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data.data(), file.data() + 20));
        int n = 0, total = 0;
        check(EVP_DecryptUpdate(ctx.get(), nullptr, &n, file.data(), 32));
        Bytes plain(file.size() - 48 + 16);
        check(EVP_DecryptUpdate(ctx.get(), plain.data(), &n, file.data() + 48, static_cast<int>(file.size() - 48)));
        total = n;
        array<unsigned char,16> tag{}; copy_n(file.data() + 32, 16, tag.data());
        check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, tag.data()));
        if (EVP_DecryptFinal_ex(ctx.get(), plain.data() + total, &n) != 1) {
            OPENSSL_cleanse(plain.data(), plain.size()); throw Error("AUTH");
        }
        total += n;
        string result(reinterpret_cast<char*>(plain.data()), static_cast<size_t>(total));
        OPENSSL_cleanse(plain.data(), plain.size());
        return result;
    }
};

struct Transaction {
    int64_t id = 0;
    string date, kind, category, note;
    int64_t amount = 0;
    void validate() const {
        if (id <= 0 || !validDate(date) || (kind != "I" && kind != "E") ||
            amount <= 0 || amount > MAX_AMOUNT || category.empty() || category.size() > 240 || note.size() > 2000)
            throw Error("INVALID");
    }
    string encode() const {
        return to_string(id) + '\t' + date + '\t' + kind + '\t' + to_string(amount) + '\t' + hexEncode(category) + '\t' + hexEncode(note);
    }
    static Transaction decode(const vector<string>& a) {
        if (a.size() != 6) throw Error("INVALID");
        Transaction t{number(a[0]), a[1], a[2], hexDecode(a[4]), hexDecode(a[5]), number(a[3])};
        t.validate(); return t;
    }
};

class Vault {
    fs::path path;
    Secret key;
    array<unsigned char,16> salt{};
    vector<Transaction> entries;
    bool unlocked = false;
    int64_t nextId = 1;
    void requireOpen() const { if (!unlocked) throw Error("LOCKED"); }
    static Bytes readFile(const fs::path& p) {
        error_code ec; auto n = fs::file_size(p, ec);
        if (ec || n < 48 || n > MAX_FILE) throw Error("FORMAT");
        ifstream input(p, ios::binary); Bytes b(static_cast<size_t>(n));
        if (!input.read(reinterpret_cast<char*>(b.data()), static_cast<streamsize>(b.size()))) throw Error("IO");
        if (!equal(MAGIC.begin(), MAGIC.end(), b.begin())) throw Error("FORMAT");
        return b;
    }
    static void writeFile(const fs::path& p, const Bytes& data) {
        error_code ec;
        if (!p.parent_path().empty()) fs::create_directories(p.parent_path(), ec);
        if (ec) throw Error("IO");
        array<unsigned char, 12> random{}; randomFill(random.data(), random.size());
        fs::path temp = p; temp += ".tmp-" + hexEncode(string(reinterpret_cast<char*>(random.data()), random.size()));
        try {
            ofstream out(temp, ios::binary | ios::trunc);
            out.write(reinterpret_cast<const char*>(data.data()), static_cast<streamsize>(data.size()));
            out.flush(); if (!out) throw Error("IO");
            out.close(); if (!out) throw Error("IO");
#ifdef _WIN32
            if (!MoveFileExW(temp.c_str(), p.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) throw Error("IO");
#else
            fs::permissions(temp, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace, ec);
            if (ec) throw Error("IO");
            fs::rename(temp, p, ec); if (ec) throw Error("IO");
#endif
        } catch (...) { fs::remove(temp, ec); throw; }
    }
    static string serialize(const vector<Transaction>& rows, int64_t next) {
        string s = "DATA1\n" + to_string(next) + '\n';
        for (const auto& t : rows) s += t.encode() + '\n';
        return s;
    }
    void save(const vector<Transaction>& rows, int64_t next) const {
        string plain = serialize(rows, next);
        try { auto b = Crypto::encrypt(plain, key, salt); OPENSSL_cleanse(plain.data(), plain.size()); writeFile(path, b); }
        catch (...) { OPENSSL_cleanse(plain.data(), plain.size()); throw; }
    }
    void parse(const string& plain) {
        auto lines = split(plain, '\n');
        if (lines.size() < 3 || lines[0] != "DATA1" || !lines.back().empty()) throw Error("FORMAT");
        nextId = number(lines[1]);
        if (nextId <= 0 || lines.size() - 3 > MAX_RECORDS) throw Error("FORMAT");
        vector<int64_t> ids;
        for (size_t i = 2; i + 1 < lines.size(); ++i) {
            auto t = Transaction::decode(split(lines[i], '\t'));
            if (t.id >= nextId) throw Error("FORMAT");
            ids.push_back(t.id); entries.push_back(move(t));
        }
        sort(ids.begin(), ids.end());
        if (adjacent_find(ids.begin(), ids.end()) != ids.end()) throw Error("FORMAT");
    }
public:
    void lock() {
        for (auto& t : entries) { OPENSSL_cleanse(t.note.data(), t.note.size()); OPENSSL_cleanse(t.category.data(), t.category.size()); }
        entries.clear(); key.clear(); salt.fill(0); unlocked = false; nextId = 1; path.clear();
    }
    ~Vault() { lock(); }
    void open(const string& file, const string& password, bool create) {
        lock();
        try {
            if (file.empty() || file.find('\0') != string::npos) throw Error("IO");
            path = fs::u8path(file);
            error_code ec; bool exists = fs::exists(path, ec); if (ec) throw Error("IO");
            if (create) {
                if (exists) throw Error("EXISTS");
                if (password.size() < 8) throw Error("PASSWORD");
                randomFill(salt.data(), salt.size()); deriveKey(password, salt, key); save(entries, nextId);
            } else {
                if (!exists) throw Error("MISSING");
                auto b = readFile(path); copy_n(b.data() + 4, salt.size(), salt.data());
                deriveKey(password, salt, key); string plain = Crypto::decrypt(b, key);
                try { parse(plain); } catch (...) { OPENSSL_cleanse(plain.data(), plain.size()); throw; }
                OPENSSL_cleanse(plain.data(), plain.size());
            }
            unlocked = true;
        } catch (...) { lock(); throw; }
    }
    void add(Transaction t) {
        requireOpen(); if (entries.size() >= MAX_RECORDS || nextId == numeric_limits<int64_t>::max()) throw Error("LIMIT");
        t.id = nextId; t.validate(); auto copy = entries; copy.push_back(move(t));
        save(copy, nextId + 1); entries.swap(copy); ++nextId;
    }
    void edit(const Transaction& t) {
        requireOpen(); t.validate(); auto copy = entries;
        auto it = find_if(copy.begin(), copy.end(), [&](const Transaction& row){return row.id == t.id;});
        if (it == copy.end()) throw Error("NOT_FOUND");
        *it = t; save(copy, nextId); entries.swap(copy);
    }
    void remove(int64_t id) {
        requireOpen(); auto copy = entries;
        auto it = find_if(copy.begin(), copy.end(), [&](const Transaction& row){return row.id == id;});
        if (it == copy.end()) throw Error("NOT_FOUND");
        copy.erase(it); save(copy, nextId); entries.swap(copy);
    }
    void list() const {
        requireOpen(); int64_t income = 0, expense = 0;
        for (const auto& t : entries) (t.kind == "I" ? income : expense) += t.amount;
        cout << "OK\t" << entries.size() << '\t' << income << '\t' << expense << '\n';
        for (const auto& t : entries) cout << t.encode() << '\n';
    }
};

#ifndef FINSHIELD_TEST
int main() {
    ios::sync_with_stdio(false); cin.tie(nullptr);
    Vault vault; string line;
    while (getline(cin, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        vector<string> a;
        try {
            if (line.size() > 65536) throw Error("PROTOCOL");
            a = split(line, '\t'); const string& cmd = a[0];
            if ((cmd == "CREATE" || cmd == "OPEN") && a.size() == 3) {
                string password = hexDecode(a[2]);
                try { vault.open(hexDecode(a[1]), password, cmd == "CREATE"); }
                catch (...) { OPENSSL_cleanse(password.data(), password.size()); throw; }
                OPENSSL_cleanse(password.data(), password.size()); cout << "OK\n";
            } else if (cmd == "LOCK" && a.size() == 1) { vault.lock(); cout << "OK\n"; }
            else if (cmd == "LIST" && a.size() == 1) vault.list();
            else if (cmd == "ADD" && a.size() == 6) {
                vector<string> fields = {"1", a[1], a[2], a[3], a[4], a[5]};
                vault.add(Transaction::decode(fields)); cout << "OK\n";
            } else if (cmd == "EDIT" && a.size() == 7) {
                vault.edit(Transaction::decode(vector<string>(a.begin()+1, a.end()))); cout << "OK\n";
            } else if (cmd == "DELETE" && a.size() == 2) { vault.remove(number(a[1])); cout << "OK\n"; }
            else if (cmd == "QUIT" && a.size() == 1) { cout << "OK\n" << flush; break; }
            else throw Error("PROTOCOL");
        } catch (const Error& e) { cout << "ERR\t" << e.what() << '\n'; }
        catch (const exception&) { cout << "ERR\tIO\n"; }
        for (auto& field : a) OPENSSL_cleanse(field.data(), field.size());
        OPENSSL_cleanse(line.data(), line.size());
        cout << flush;
    }
}
#endif
