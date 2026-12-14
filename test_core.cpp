#define FINSHIELD_TEST
#include "core.cpp"
#include <iterator>

using namespace std;

void require(bool condition, const string& message) {
    if (!condition)
        throw runtime_error(message);
}

template <typename Function>
void expectError(const string& code, Function action) {
    try {
        action();
    } catch (const Error& e) {
        require(string(e.what()) == code,
                "Expected " + code + ", received " + e.what());
        return;
    }

    throw runtime_error("Expected error: " + code);
}

class TempDirectory {
public:
    fs::path path;

    TempDirectory() {
        array<unsigned char, 16> random{};
        randomFill(random.data(), random.size());

        path = fs::temp_directory_path() /
            ("finshield-test-" +
             hexEncode(string(
                 reinterpret_cast<char*>(random.data()),
                 random.size())));

        require(fs::create_directory(path),
                "Temporary directory creation failed");
    }

    ~TempDirectory() {
        error_code ec;
        fs::remove_all(path, ec);
    }
};

string readBytes(const fs::path& path) {
    ifstream in(path, ios::binary);
    require(bool(in), "Cannot read vault");

    return string(
        istreambuf_iterator<char>(in),
        istreambuf_iterator<char>());
}

void writeBytes(const fs::path& path,
                const string& data) {
    ofstream out(path, ios::binary | ios::trunc);

    out.write(data.data(),
              static_cast<streamsize>(data.size()));

    out.close();
    require(bool(out), "Cannot write vault");
}

string snapshot(const Vault& vault) {
    ostringstream out;
    auto* old = cout.rdbuf(out.rdbuf());

    try {
        vault.list();
    } catch (...) {
        cout.rdbuf(old);
        throw;
    }

    cout.rdbuf(old);
    return out.str();
}

void checkRows(const Vault& vault,
               const vector<Transaction>& rows,
               int64_t income,
               int64_t expense) {

    string expected =
        "OK\t" + to_string(rows.size()) + '\t' +
        to_string(income) + '\t' +
        to_string(expense) + '\n';

    for (const auto& row : rows)
        expected += row.encode() + '\n';

    require(snapshot(vault) == expected,
            "Records or totals mismatch");
}

int main() {
    try {
        TempDirectory temp;

        const auto file =
            temp.path / fs::u8path(u8"тест.ftr");

        const string path = file.u8string();
        const string password = "Strong-demo-2026!";

        Vault vault;

        // Тест 1. Создание хранилища и контроль доступа

        expectError("LOCKED", [&] {
            snapshot(vault);
        });

        expectError("PASSWORD", [&] {
            vault.open(path, "short", true);
        });

        vault.open(path, password, true);

        checkRows(vault, {}, 0, 0);

        cout << "PASS: vault creation and access control\n";

        // Тест 2. Добавление финансовых операций

        Transaction income{
            1,
            "2026-12-14",
            "I",
            u8"Зарплата",
            u8"Секретный комментарий",
            1250000
        };

        Transaction expense{
            2,
            "2026-12-14",
            "E",
            u8"Продукты",
            "",
            34055
        };

        vault.add(income);
        string first = readBytes(file);

        vault.add(expense);
        string second = readBytes(file);

        checkRows(vault, {income, expense},
                  1250000, 34055);

        // Проверка шифрования и случайного nonce

        require(first.size() >= 48 &&
                second.size() >= 48,
                "Invalid header");

        require(first.substr(20, 12) !=
                second.substr(20, 12),
                "Nonce reused");

        require(
            second.find("1250000") == string::npos &&
            second.find(hexEncode(income.note)) == string::npos &&
            second.find(income.note) == string::npos,
            "Plaintext found"
        );

        cout << "PASS: adding, totals, ciphertext and nonce\n";

        // Тест 3. Проверка некорректных данных

        auto invalid = expense;
        invalid.date = "2026-02-30";

        expectError("INVALID", [&] {
            vault.add(invalid);
        });

        invalid = expense;
        invalid.amount = -20;

        expectError("INVALID", [&] {
            vault.add(invalid);
        });

        checkRows(vault, {income, expense},
                  1250000, 34055);

        cout << "PASS: input validation\n";

        // Тест 4. Редактирование и авторизация

        expense.date = "2026-12-13";
        expense.amount = 44055;
        expense.category = u8"Транспорт";
        expense.note = u8"Поездка";

        vault.edit(expense);

        checkRows(vault, {income, expense},
                  1250000, 44055);

        vault.lock();

        expectError("LOCKED", [&] {
            snapshot(vault);
        });

        expectError("AUTH", [&] {
            vault.open(path, "wrong", false);
        });

        vault.open(path, password, false);

        checkRows(vault, {income, expense},
                  1250000, 44055);

        cout << "PASS: editing, wrong password, UTF-8 and persistence\n";

        // Тест 5. Контроль целостности хранилища

        vault.remove(1);

        checkRows(vault, {expense}, 0, 44055);

        vault.lock();

        string original = readBytes(file);
        string damaged = original;

        damaged.back() ^= 1;

        writeBytes(file, damaged);

        expectError("AUTH", [&] {
            vault.open(path, password, false);
        });

        expectError("LOCKED", [&] {
            snapshot(vault);
        });

        // Восстановление исходного файла

        writeBytes(file, original);
        vault.open(path, password, false);

        checkRows(vault, {expense}, 0, 44055);

        cout << "PASS: tamper detection and recovery from backup\n";

        // Тест 6. Удаление и запрет перезаписи

        vault.remove(2);
        vault.lock();
        vault.open(path, password, false);

        checkRows(vault, {}, 0, 0);

        expectError("EXISTS", [&] {
            vault.open(path, password, true);
        });

        cout << "PASS: deletion and overwrite prevention\n";

        cout << "All tests passed.\n";

        return 0;

    } catch (const exception& e) {
        cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
}
