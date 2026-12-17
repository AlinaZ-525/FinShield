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
#include <map>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace std;
namespace fs = std::filesystem;
using Bytes = vector<unsigned char>;

// КОНСТАНТЫ И ОБРАБОТКА ОШИБОК

constexpr size_t MAX_FILE = 16 * 1024 * 1024; // максимальный размер файла 16 МиБ
constexpr int KDF_ROUNDS = 600000; // число итераций получения ключа
constexpr int64_t MAX_AMOUNT = 1000000000000LL; // максимальная сумма в копейках
constexpr size_t MAX_RECORDS = 10000; // максимальное число операций
constexpr size_t MAX_CATEGORIES = 100; // число категорий каждого типа
const string MAGIC = "FSV1"; // сигнатура зашифрованного файла

// Собственное исключение на основе стандартного класса
struct Error : runtime_error {
    using runtime_error::runtime_error;
};

// Очистка чувствительных строк
void clean(string& s) {
    OPENSSL_cleanse(s.data(), s.size());
}

// ХРАНЕНИЕ КЛЮЧА

struct Secret {
    array<unsigned char, 32> data{}; // ключ длиной 256 бит
    Secret() = default;
    Secret(const Secret&) = delete; // запрет копирования ключа
    Secret& operator=(const Secret&) = delete;
    ~Secret() { clear(); } // деструктор очищает ключ

    void clear() {
        OPENSSL_cleanse(data.data(), data.size());
    }
};

// ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ

// Кодирование строки для передачи между C++ и Python, не шифрование
string hexEncode(const string& s) {
    const char* digits = "0123456789abcdef";
    string result;
    result.reserve(s.size() * 2);

    for (unsigned char c : s) {
        result += digits[c / 16];
        result += digits[c % 16];
    }

    return result;
}

// Преобразование одного шестнадцатеричного символа в число
int hexDigit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;

    throw Error("PROTOCOL");
}

// Восстановление исходной строки из пар шестнадцатеричных символов
string hexDecode(const string& s) {
    if (s.size() % 2 != 0) throw Error("PROTOCOL");

    string result;

    for (size_t i = 0; i < s.size(); i += 2) {
        result += static_cast<char>(
            hexDigit(s[i]) * 16 + hexDigit(s[i + 1])
        );
    }

    return result;
}

// Разделение строки с сохранением пустых полей
vector<string> split(const string& s, char delimiter) {
    vector<string> result;
    size_t start = 0;

    while (true) {
        size_t end = s.find(delimiter, start);

        if (end == string::npos) {
            result.push_back(s.substr(start));
            return result;
        } else {
            result.push_back(s.substr(start, end - start));
            start = end + 1;
        }
    }
}

// Преобразование строки в целое число с проверкой всех символов
int64_t number(const string& s) {
    int64_t x = 0;

    auto r = from_chars(s.data(), s.data() + s.size(), x);

    if (r.ec != errc{} || r.ptr != s.data() + s.size())
        throw Error("INVALID");

    return x;
}

// Проверка даты в формате ГГГГ-ММ-ДД
bool validDate(const string& s) {
    if (s.size() != 10 || s[4] != '-' || s[7] != '-')
        return false;

    for (size_t i = 0; i < s.size(); ++i) {
        if (i != 4 && i != 7 && (s[i] < '0' || s[i] > '9'))
            return false;
    }

    int y = stoi(s.substr(0, 4)); // год
    int m = stoi(s.substr(5, 2)); // месяц
    int d = stoi(s.substr(8, 2)); // день

    if (y < 1900 || y > 9999 || m < 1 || m > 12)
        return false;

    int days[] = {
        31, 28, 31, 30, 31, 30,
        31, 31, 30, 31, 30, 31
    };

    // Проверка високосного года
    if (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0))
        days[1] = 29;

    return d >= 1 && d <= days[m - 1];
}

// Генерация случайных байтов средствами OpenSSL
void randomFill(unsigned char* p, size_t n) {
    if (RAND_bytes(p, static_cast<int>(n)) != 1)
        throw Error("CRYPTO");
}

// Получение ключа из пароля и соли с помощью PBKDF2-HMAC-SHA256 (механизма получения криптографического ключа из пароля пользователя)
void deriveKey(const string& password,
               const array<unsigned char, 16>& salt,
               Secret& key) {

    if (password.empty() || password.size() > 1024)
        throw Error("PASSWORD");

    if (PKCS5_PBKDF2_HMAC(
        password.data(),
        static_cast<int>(password.size()),
        salt.data(),
        static_cast<int>(salt.size()),
        KDF_ROUNDS,
        EVP_sha256(),
        static_cast<int>(key.data.size()),
        key.data.data()) != 1) {

        throw Error("CRYPTO");
    }
}

// КРИПТОГРАФИЧЕСКАЯ ЗАЩИТА

class Crypto {
    // Умный указатель освобождает контекст OpenSSL автоматически
    using Context = unique_ptr<
        EVP_CIPHER_CTX,
        decltype(&EVP_CIPHER_CTX_free)
    >;

    static Context makeContext() {
        Context ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);

        if (!ctx) throw Error("CRYPTO");

        return ctx;
    }

    static void check(int result) {
        if (result != 1) throw Error("CRYPTO");
    }

public:

    // Шифрование с формированием заголовка FSV1, соли, nonce и тега
    static Bytes encrypt(const string& plain,
                         const Secret& key,
                         const array<unsigned char, 16>& salt) {

        if (plain.size() > MAX_FILE - 48)
            throw Error("LIMIT");

        Bytes header(MAGIC.begin(), MAGIC.end());
        header.insert(header.end(), salt.begin(), salt.end());

        array<unsigned char, 12> nonce{};

        // Новый nonce при каждом сохранении
        randomFill(nonce.data(), nonce.size());
        header.insert(header.end(), nonce.begin(), nonce.end());

        auto ctx = makeContext();

        check(EVP_EncryptInit_ex(
            ctx.get(), EVP_aes_256_gcm(),
            nullptr, nullptr, nullptr
        ));

        check(EVP_CIPHER_CTX_ctrl(
            ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr
        ));

        check(EVP_EncryptInit_ex(
            ctx.get(), nullptr, nullptr,
            key.data.data(), nonce.data()
        ));

        int n = 0;

        // Заголовок участвует в проверке подлинности как AAD
        check(EVP_EncryptUpdate(
            ctx.get(), nullptr, &n,
            header.data(), static_cast<int>(header.size())
        ));

        Bytes ciphertext(plain.size() + 16);

        check(EVP_EncryptUpdate(
            ctx.get(), ciphertext.data(), &n,
            reinterpret_cast<const unsigned char*>(plain.data()),
            static_cast<int>(plain.size())
        ));

        int total = n;

        check(EVP_EncryptFinal_ex(
            ctx.get(), ciphertext.data() + total, &n
        ));

        total += n;

        // Тег длиной 16 байтов для проверки целостности и подлинности
        array<unsigned char, 16> tag{};

        check(EVP_CIPHER_CTX_ctrl(
            ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, tag.data()
        ));

        header.insert(header.end(), tag.begin(), tag.end());
        header.insert(
            header.end(),
            ciphertext.begin(),
            ciphertext.begin() + total
        );

        return header;
    }

    // Расшифрование с обязательной проверкой тега
    static string decrypt(const Bytes& file, const Secret& key) {

        if (file.size() < 48 || file.size() > MAX_FILE)
            throw Error("FORMAT");

        auto ctx = makeContext();

        check(EVP_DecryptInit_ex(
            ctx.get(), EVP_aes_256_gcm(),
            nullptr, nullptr, nullptr
        ));

        check(EVP_CIPHER_CTX_ctrl(
            ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr
        ));

        check(EVP_DecryptInit_ex(
            ctx.get(), nullptr, nullptr,
            key.data.data(), file.data() + 20
        ));

        int n = 0;

        check(EVP_DecryptUpdate(
            ctx.get(), nullptr, &n, file.data(), 32
        ));

        Bytes plain(file.size() - 48 + 16);

        check(EVP_DecryptUpdate(
            ctx.get(), plain.data(), &n,
            file.data() + 48,
            static_cast<int>(file.size() - 48)
        ));

        int total = n;

        array<unsigned char, 16> tag{};
        copy_n(file.data() + 32, 16, tag.data());

        check(EVP_CIPHER_CTX_ctrl(
            ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, tag.data()
        ));

        // Неверный пароль или изменение файла приводят к отказу в доступе
        if (EVP_DecryptFinal_ex(
            ctx.get(), plain.data() + total, &n) != 1) {

            OPENSSL_cleanse(plain.data(), plain.size());
            throw Error("AUTH");
        }

        total += n;

        string result(
            reinterpret_cast<char*>(plain.data()),
            static_cast<size_t>(total)
        );

        OPENSSL_cleanse(plain.data(), plain.size());

        return result;
    }
};

// ФИНАНСОВАЯ ОПЕРАЦИЯ

struct Transaction {
    int64_t id = 0; // уникальный идентификатор
    string date, kind, category, note; // дата, тип, категория, комментарий
    int64_t amount = 0; // сумма в копейках без ошибок дробной арифметики

    // Константный метод проверяет поля, не изменяя объект
    void validate() const {
        if (id <= 0 ||
            !validDate(date) ||
            (kind != "I" && kind != "E") ||
            amount <= 0 ||
            amount > MAX_AMOUNT ||
            category.empty() ||
            category.size() > 240 ||
            note.size() > 2000) {

            throw Error("INVALID");
        }
    }

    // Сериализация объекта в строку для хранения и передачи
    string encode() const {
        return to_string(id) + '\t' +
               date + '\t' +
               kind + '\t' +
               to_string(amount) + '\t' +
               hexEncode(category) + '\t' +
               hexEncode(note);
    }

    // Восстановление объекта из отдельных полей
    static Transaction decode(const vector<string>& a) {

        if (a.size() != 6) throw Error("INVALID");

        Transaction t{
            number(a[0]),
            a[1],
            a[2],
            hexDecode(a[4]),
            hexDecode(a[5]),
            number(a[3])
        };

        t.validate();

        return t;
    }
};

// КАТЕГОРИИ

using Categories = map<string, vector<string>>; // тип операции связан со списком категории

Categories defaultCategories() {
    return {
        {"I", {
            "Зарплата",
            "Подработка",
            "Подарок",
            "Прочее"
        }},

        {"E", {
            "Продукты",
            "Транспорт",
            "Учёба",
            "Жильё",
            "Развлечения",
            "Здоровье",
            "Прочее"
        }}
    };
}

// ЗАЩИЩЁННОЕ ХРАНИЛИЩЕ

class Vault {
    // Закрытые поля демонстрируют инкапсуляцию
    fs::path path;
    Secret key;
    array<unsigned char, 16> salt{};
    vector<Transaction> entries;
    Categories categories;
    bool unlocked = false;
    int64_t nextId = 1;

    void requireOpen() const {
        if (!unlocked) throw Error("LOCKED");
    }

    // Чтение бинарного файла с проверкой размера и сигнатуры
    static Bytes readFile(const fs::path& p) {
        error_code ec;
        auto n = fs::file_size(p, ec);

        if (ec || n < 48 || n > MAX_FILE)
            throw Error("FORMAT");

        ifstream input(p, ios::binary);
        Bytes b(static_cast<size_t>(n));

        if (!input.read(
            reinterpret_cast<char*>(b.data()),
            static_cast<streamsize>(b.size()))) {

            throw Error("IO");
        }

        if (!equal(MAGIC.begin(), MAGIC.end(), b.begin()))
            throw Error("FORMAT");

        return b;
    }

    // Запись во временный файл перед заменой основного хранилища
    static void writeFile(const fs::path& p, const Bytes& data) {
        error_code ec;

        if (!p.parent_path().empty())
            fs::create_directories(p.parent_path(), ec);

        if (ec) throw Error("IO");

        array<unsigned char, 12> random{};
        randomFill(random.data(), random.size());

        fs::path temp = p;

        temp += ".tmp-" + hexEncode(
            string(reinterpret_cast<char*>(random.data()), random.size())
        );

        try {
            ofstream out(temp, ios::binary | ios::trunc);

            out.write(
                reinterpret_cast<const char*>(data.data()),
                static_cast<streamsize>(data.size())
            );

            out.close();

            if (!out) throw Error("IO");

            // Права 600 разрешают чтение и запись только владельцу
            fs::permissions(
                temp,
                fs::perms::owner_read | fs::perms::owner_write,
                fs::perm_options::replace,
                ec
            );

            if (ec) throw Error("IO");

            fs::rename(temp, p, ec);

            if (ec) throw Error("IO");

        } catch (...) {
            fs::remove(temp, ec);
            throw;
        }
    }

    // Сериализация операций и категорий в формат DATA2
    static string serialize(const vector<Transaction>& rows,
                            int64_t next,
                            const Categories& cats) {

        string s = "DATA2\n" + to_string(next) + '\n';

        for (const auto& pair : cats) {
            for (const auto& name : pair.second)
                s += "C\t" + pair.first + '\t' + hexEncode(name) + '\n';
        }

        for (const auto& t : rows)
            s += t.encode() + '\n';

        return s;
    }

    // Общий метод шифрования и сохранения всех изменений
    void save(const vector<Transaction>& rows,
              int64_t next,
              const Categories& cats) const {

        string plain = serialize(rows, next, cats);
        Bytes encrypted;

        try {
            encrypted = Crypto::encrypt(plain, key, salt);
        } catch (...) {
            clean(plain);
            throw;
        }

        clean(plain);
        writeFile(path, encrypted);
    }

    // Проверка названия и отсутствия дубликата в списке категорий
    static bool validCategory(const vector<string>& names,
                              const string& name) {

        return !name.empty() &&
               name.size() <= 240 &&
               find(names.begin(), names.end(), name) == names.end();
    }

    // Восстановление финансовых операций и категорий из файла
    void parse(const string& plain) {
        auto lines = split(plain, '\n');

        if (lines.size() < 3 ||
            lines[0] != "DATA2" ||
            !lines.back().empty()) {

            throw Error("FORMAT");
        }

        nextId = number(lines[1]);

        if (nextId <= 0) throw Error("FORMAT");

        size_t start = 2;

        categories = {
            {"I", {}},
            {"E", {}}
        };

        while (start + 1 < lines.size() &&
               lines[start].rfind("C\t", 0) == 0) {

            auto f = split(lines[start], '\t');
            ++start;

            if (f.size() != 3 || !categories.count(f[1]))
                throw Error("FORMAT");

            string name = hexDecode(f[2]);
            auto& names = categories.at(f[1]);

            if (names.size() >= MAX_CATEGORIES ||
                !validCategory(names, name)) {

                throw Error("FORMAT");
            }

            names.push_back(name);
        }

        if (categories.at("I").empty() ||
            categories.at("E").empty()) {

            throw Error("FORMAT");
        }

        if (lines.size() - start - 1 > MAX_RECORDS)
            throw Error("FORMAT");

        vector<int64_t> ids;

        for (size_t i = start; i + 1 < lines.size(); ++i) {
            auto t = Transaction::decode(split(lines[i], '\t'));

            if (t.id >= nextId) throw Error("FORMAT");

            ids.push_back(t.id);
            entries.push_back(move(t));
        }

        // Сортировка и проверка повторяющихся идентификаторов за O(N log N)
        sort(ids.begin(), ids.end());

        if (adjacent_find(ids.begin(), ids.end()) != ids.end())
            throw Error("FORMAT");
    }

    // Последовательный поиск операции за O(N), общий для изменения и удаления
    static size_t findIndex(const vector<Transaction>& rows, int64_t id) {

        for (size_t i = 0; i < rows.size(); ++i) {
            if (rows[i].id == id)
                return i;
        }

        throw Error("NOT_FOUND");
    }

    // Принимаем обновлённый список только после успешной записи на диск
    void commitRows(vector<Transaction>& rows, int64_t next) {
        save(rows, next, categories);
        entries.swap(rows);
        nextId = next;
    }

public:

    // БЛОКИРОВКА ХРАНИЛИЩА

    void lock() {
        for (auto& t : entries) {
            clean(t.note);
            clean(t.category);
        }

        entries.clear();

        for (auto& pair : categories) {
            for (auto& name : pair.second)
                clean(name);
        }

        categories.clear();
        key.clear();
        salt.fill(0);
        unlocked = false;
        nextId = 1;
        path.clear();
    }

    ~Vault() { lock(); }

    // СОЗДАНИЕ И ОТКРЫТИЕ ХРАНИЛИЩА

    void open(const string& file,
              const string& password,
              bool create) {

        lock();

        try {
            if (file.empty() || file.find('\0') != string::npos)
                throw Error("IO");

            path = fs::u8path(file);

            error_code ec;
            bool exists = fs::exists(path, ec);

            if (ec) throw Error("IO");

            if (create) {
                if (exists) throw Error("EXISTS");
                if (password.size() < 8) throw Error("PASSWORD");

                categories = defaultCategories();

                randomFill(salt.data(), salt.size());
                deriveKey(password, salt, key);
                save(entries, nextId, categories);

            } else {
                if (!exists) throw Error("MISSING");

                auto b = readFile(path);

                copy_n(b.data() + 4, salt.size(), salt.data());

                deriveKey(password, salt, key);

                string plain = Crypto::decrypt(b, key);

                try {
                    parse(plain);
                } catch (...) {
                    clean(plain);
                    throw;
                }

                clean(plain);
            }

            unlocked = true;

        } catch (...) {
            lock();
            throw;
        }
    }

    // ДОБАВЛЕНИЕ ФИНАНСОВОЙ ОПЕРАЦИИ

    void add(Transaction t) {
        requireOpen();

        if (entries.size() >= MAX_RECORDS ||
            nextId == numeric_limits<int64_t>::max()) {

            throw Error("LIMIT");
        }

        t.id = nextId;
        t.validate();

        auto rows = entries;
        rows.push_back(move(t));

        commitRows(rows, nextId + 1);
    }

    // РЕДАКТИРОВАНИЕ ФИНАНСОВОЙ ОПЕРАЦИИ

    void edit(const Transaction& t) {
        requireOpen();
        t.validate();

        auto rows = entries;

        rows[findIndex(rows, t.id)] = t;

        commitRows(rows, nextId);
    }

    // УДАЛЕНИЕ ФИНАНСОВОЙ ОПЕРАЦИИ

    void remove(int64_t id) {
        requireOpen();

        auto rows = entries;

        rows.erase(rows.begin() + findIndex(rows, id));

        commitRows(rows, nextId);
    }

    // УПРАВЛЕНИЕ КАТЕГОРИЯМИ

    void changeCategory(const string& action,
                        const string& kind,
                        const string& oldName,
                        const string& newName) {

        requireOpen();

        auto cats = categories;

        if (!cats.count(kind))
            throw Error("INVALID");

        auto& names = cats.at(kind);

        if (action == "CATADD" || action == "CATRENAME") {
            if (!validCategory(names, newName))
                throw Error("INVALID");
        }

        if (action == "CATADD") {

            if (names.size() >= MAX_CATEGORIES)
                throw Error("LIMIT");

            names.push_back(newName);

        } else {

            auto it = find(names.begin(), names.end(), oldName);

            if (it == names.end())
                throw Error("NOT_FOUND");

            if (action == "CATRENAME") {
                *it = newName;

            } else if (action == "CATDELETE" && names.size() > 1) {
                names.erase(it);

            } else {
                throw Error("INVALID");
            }
        }

        // Меняем справочник, не затрагивая старые финансовые записи
        save(entries, nextId, cats);
        categories.swap(cats);
    }

    const Categories& getCategories() const {
        requireOpen();
        return categories;
    }

    // ВЫВОД КАТЕГОРИЙ И ФИНАНСОВЫХ ИТОГОВ

    void listCategories() const {
        requireOpen();

        cout << "OK";

        for (const auto& pair : categories) {
            for (const auto& name : pair.second)
                cout << '\t' << pair.first << ':' << hexEncode(name);
        }

        cout << '\n';
    }

    void list() const {
        requireOpen();

        int64_t income = 0, expense = 0;

        // Подсчёт доходов и расходов за O(N)
        for (const auto& t : entries) {
            if (t.kind == "I")
                income += t.amount;
            else
                expense += t.amount;
        }

        cout << "OK\t"
             << entries.size() << '\t'
             << income << '\t'
             << expense << '\n';

        for (const auto& t : entries)
            cout << t.encode() << '\n';
    }
};

#ifndef FINSHIELD_TEST

// ОБРАБОТКА КОМАНД ОТ PYTHON

// Возвращаем false при завершении работы, иначе продолжаем цикл
bool processCommand(Vault& vault, const vector<string>& a) {

    const string& cmd = a[0];

    if ((cmd == "CREATE" || cmd == "OPEN") && a.size() == 3) {

        string password = hexDecode(a[2]);

        try {
            vault.open(
                hexDecode(a[1]),
                password,
                cmd == "CREATE"
            );
        } catch (...) {
            clean(password);
            throw;
        }

        clean(password);

    } else if (cmd == "LOCK" && a.size() == 1) {

        vault.lock();

    } else if (cmd == "LIST" && a.size() == 1) {

        vault.list();
        return true;

    } else if (cmd == "CATEGORIES" && a.size() == 1) {

        vault.listCategories();
        return true;

    } else if (cmd == "CATADD" && a.size() == 3) {

        vault.changeCategory(cmd, a[1], "", hexDecode(a[2]));

    } else if (cmd == "CATRENAME" && a.size() == 4) {

        vault.changeCategory(
            cmd, a[1], hexDecode(a[2]), hexDecode(a[3])
        );

    } else if (cmd == "CATDELETE" && a.size() == 3) {

        vault.changeCategory(cmd, a[1], hexDecode(a[2]), "");

    } else if (cmd == "ADD" && a.size() == 6) {

        vector<string> fields = {
            "1", a[1], a[2], a[3], a[4], a[5]
        };

        vault.add(Transaction::decode(fields));

    } else if (cmd == "EDIT" && a.size() == 7) {

        vault.edit(
            Transaction::decode(
                vector<string>(a.begin() + 1, a.end())
            )
        );

    } else if (cmd == "DELETE" && a.size() == 2) {

        vault.remove(number(a[1]));

    } else if (cmd == "QUIT" && a.size() == 1) {

        vault.lock();
        cout << "OK\n";
        return false;

    } else {

        throw Error("PROTOCOL");
    }

    cout << "OK\n";

    return true;
}

// ГЛАВНАЯ ФУНКЦИЯ

int main() {
    ios::sync_with_stdio(false);
    cin.tie(nullptr);

    Vault vault;
    string line;
    bool running = true;

    // Python передаёт команды через stdin, ядро отвечает через stdout
    while (running && getline(cin, line)) {

        if (!line.empty() && line.back() == '\r')
            line.pop_back();

        vector<string> fields;

        try {
            if (line.size() > 65536)
                throw Error("PROTOCOL");

            fields = split(line, '\t');

            running = processCommand(vault, fields);

        } catch (const Error& e) {

            cout << "ERR\t" << e.what() << '\n';

        } catch (const exception&) {

            cout << "ERR\tIO\n";
        }

        for (auto& field : fields)
            clean(field);

        clean(line);

        cout << flush;
    }

    return 0;
}

#endif
