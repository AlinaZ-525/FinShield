#define FINSHIELD_TEST
#include "core.cpp"
#include <cstdlib>

// ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ

// Проверка выполнения заданного условия
void require(bool condition, const string& message) {
    if (!condition)
        throw runtime_error(message);
}

// Шаблон функции для проверки ожидаемых исключений
template <typename Function>
void expectError(const string& code, Function action) {
    try {
        action();
    } catch (const Error& e) {
        require(
            string(e.what()) == code,
            "Unexpected error: " + string(e.what())
        );
        return;
    }

    throw runtime_error("Expected error: " + code);
}

// ВРЕМЕННЫЙ КАТАЛОГ

class TempDirectory {
    fs::path path;

public:
    // Конструктор создаёт временный каталог в Linux
    TempDirectory() {
        string pattern = (
            fs::temp_directory_path() / "finshield-tests-XXXXXX"
        ).string();

        char* result = mkdtemp(pattern.data());

        if (result == nullptr)
            throw runtime_error("Cannot create temporary directory");

        path = result;
    }

    // Деструктор удаляет временные тестовые файлы
    ~TempDirectory() {
        error_code ec;
        fs::remove_all(path, ec);
    }

    // Получение пути к временному каталогу
    const fs::path& getPath() const {
        return path;
    }
};

// РАБОТА С ТЕСТОВЫМИ ФАЙЛАМИ

// Чтение содержимого бинарного файла
Bytes readBytes(const fs::path& path) {
    ifstream input(path, ios::binary);

    require(input.is_open(), "Cannot open file");

    Bytes data(fs::file_size(path));

    if (!input.read(
        reinterpret_cast<char*>(data.data()),
        static_cast<streamsize>(data.size()))) {

        throw runtime_error("Cannot read file");
    }

    return data;
}

// Запись бинарных данных в тестовый файл
void writeBytes(const fs::path& path, const Bytes& data) {
    ofstream output(path, ios::binary | ios::trunc);

    require(output.is_open(), "Cannot create file");

    output.write(
        reinterpret_cast<const char*>(data.data()),
        static_cast<streamsize>(data.size())
    );

    output.close();

    require(static_cast<bool>(output), "Cannot write file");
}

// ПРОВЕРКА ФИНАНСОВЫХ ОПЕРАЦИЙ

// Получение результата метода list в виде строки
string snapshot(const Vault& vault) {
    ostringstream output;

    // Временно перенаправляем стандартный поток вывода
    auto* previous = cout.rdbuf(output.rdbuf());

    try {
        vault.list();
    } catch (...) {
        cout.rdbuf(previous);
        throw;
    }

    // Восстанавливаем стандартный поток вывода
    cout.rdbuf(previous);

    return output.str();
}

// Сравнение фактических операций и итогов с ожидаемыми
void checkRows(const Vault& vault,
               const vector<Transaction>& expected,
               int64_t income,
               int64_t expense) {

    string result = "OK\t" +
                    to_string(expected.size()) + '\t' +
                    to_string(income) + '\t' +
                    to_string(expense) + '\n';

    for (const auto& row : expected)
        result += row.encode() + '\n';

    require(
        snapshot(vault) == result,
        "Incorrect transactions or totals"
    );
}

// Проверка существования категории
bool hasCategory(const Vault& vault,
                 const string& kind,
                 const string& name) {

    const auto& names = vault.getCategories().at(kind);

    return find(names.begin(), names.end(), name) != names.end();
}

// ГЛАВНАЯ ФУНКЦИЯ ТЕСТИРОВАНИЯ

int main() {
    try {
        TempDirectory directory;

        fs::path file = directory.getPath() / "test.ftr";
        fs::path backup = directory.getPath() / "backup.ftr";
        fs::path damaged = directory.getPath() / "damaged.ftr";

        // Пароль используется исключительно в автоматических тестах
        const string password = "FinShield-Test-2026";

        Vault vault;

        // ТЕСТ 1 — СОЗДАНИЕ И БЛОКИРОВКА ХРАНИЛИЩА

        // Создаём новое пустое хранилище
        vault.open(file.string(), password, true);

        require(fs::exists(file), "Vault was not created");

        // Проверяем отсутствие финансовых операций
        checkRows(vault, {}, 0, 0);

        // Проверяем наличие стандартных категорий
        require(
            hasCategory(vault, "I", "Зарплата"),
            "Income category is missing"
        );

        require(
            hasCategory(vault, "E", "Продукты"),
            "Expense category is missing"
        );

        vault.lock();

        // Заблокированное хранилище не должно выдавать данные
        expectError("LOCKED", [&]() {
            vault.list();
        });

        expectError("LOCKED", [&]() {
            vault.getCategories();
        });

        // Повторное открытие хранилища
        vault.open(file.string(), password, false);

        checkRows(vault, {}, 0, 0);

        cout << "PASS 1: vault creation and access control\n";

        // ТЕСТ 2 — ДОБАВЛЕНИЕ ОПЕРАЦИЙ И РАСЧЁТ ИТОГОВ

        Transaction income{
            1,
            "2026-12-10",
            "I",
            "Зарплата",
            "Основной доход",
            5000000
        };

        Transaction expense{
            2,
            "2026-12-11",
            "E",
            "Продукты",
            "Контрольная запись о покупке продуктов",
            350000
        };

        // Сохраняем содержимое файла до изменения
        Bytes before = readBytes(file);

        vault.add(income);
        vault.add(expense);

        // Доход 50 000 рублей, расход 3 500 рублей
        checkRows(
            vault,
            {income, expense},
            5000000,
            350000
        );

        Bytes after = readBytes(file);

        require(
            after.size() >= 48,
            "Invalid encrypted file size"
        );

        // Проверяем изменение nonce после сохранения
        require(
            !equal(
                before.begin() + 20,
                before.begin() + 32,
                after.begin() + 20
            ),
            "Nonce was not changed"
        );

        // Проверяем отсутствие контрольной записи
        // в открытом и шестнадцатеричном представлении
        string encrypted(after.begin(), after.end());

        require(
            encrypted.find(expense.note) == string::npos,
            "Plaintext was found in the file"
        );

        require(
            encrypted.find(hexEncode(expense.note)) == string::npos,
            "Encoded plaintext was found in the file"
        );

        cout << "PASS 2: adding, totals, encryption and nonce\n";

        // ТЕСТ 3 — ПРОВЕРКА ВХОДНЫХ ДАННЫХ

        Transaction invalid = expense;

        // Несуществующая календарная дата
        invalid.date = "2026-02-30";

        expectError("INVALID", [&]() {
            vault.add(invalid);
        });

        // Отрицательная сумма
        invalid = expense;
        invalid.amount = -500;

        expectError("INVALID", [&]() {
            vault.add(invalid);
        });

        // Нулевая сумма
        invalid.amount = 0;

        expectError("INVALID", [&]() {
            vault.add(invalid);
        });

        // Недопустимый тип операции
        invalid = expense;
        invalid.kind = "X";

        expectError("INVALID", [&]() {
            vault.add(invalid);
        });

        // Пустая категория
        invalid = expense;
        invalid.category = "";

        expectError("INVALID", [&]() {
            vault.add(invalid);
        });

        // Слишком короткий пароль
        Vault anotherVault;

        expectError("PASSWORD", [&]() {
            anotherVault.open(
                (directory.getPath() / "invalid.ftr").string(),
                "123",
                true
            );
        });

        // Некорректные операции не должны изменять хранилище
        checkRows(
            vault,
            {income, expense},
            5000000,
            350000
        );

        cout << "PASS 3: input validation\n";

        // ТЕСТ 4 — РЕДАКТИРОВАНИЕ И УПРАВЛЕНИЕ КАТЕГОРИЯМИ

        // Изменяем расход с 3 500 до 4 000 рублей
        expense.amount = 400000;

        vault.edit(expense);

        checkRows(
            vault,
            {income, expense},
            5000000,
            400000
        );

        // Добавляем пользовательскую категорию
        vault.changeCategory(
            "CATADD", "E", "", "Техника"
        );

        require(
            hasCategory(vault, "E", "Техника"),
            "Category was not added"
        );

        // Повторное добавление той же категории запрещено
        expectError("INVALID", [&]() {
            vault.changeCategory(
                "CATADD", "E", "", "Техника"
            );
        });

        // Переименовываем категорию
        vault.changeCategory(
            "CATRENAME", "E", "Техника", "Электроника"
        );

        require(
            hasCategory(vault, "E", "Электроника"),
            "Category was not renamed"
        );

        require(
            !hasCategory(vault, "E", "Техника"),
            "Old category still exists"
        );

        // Удаляем пользовательскую категорию
        vault.changeCategory(
            "CATDELETE", "E", "Электроника", ""
        );

        require(
            !hasCategory(vault, "E", "Электроника"),
            "Category was not deleted"
        );

        // Переименование категории не изменяет старые операции
        vault.changeCategory(
            "CATRENAME", "E", "Продукты", "Покупки"
        );

        checkRows(
            vault,
            {income, expense},
            5000000,
            400000
        );

        // Проверяем запрет удаления последней категории
        auto names = vault.getCategories().at("I");

        for (size_t i = 1; i < names.size(); ++i) {
            vault.changeCategory(
                "CATDELETE", "I", names[i], ""
            );
        }

        expectError("INVALID", [&]() {
            vault.changeCategory(
                "CATDELETE", "I", names[0], ""
            );
        });

        cout << "PASS 4: editing and category management\n";

        // ТЕСТ 5 — ПАРОЛЬ И ЦЕЛОСТНОСТЬ ХРАНИЛИЩА

        vault.lock();

        // Проверяем отказ при неправильном пароле
        expectError("AUTH", [&]() {
            vault.open(
                file.string(),
                "WrongPassword",
                false
            );
        });

        // После ошибки хранилище должно оставаться закрытым
        expectError("LOCKED", [&]() {
            vault.list();
        });

        // Открываем хранилище с правильным паролем
        vault.open(file.string(), password, false);

        checkRows(
            vault,
            {income, expense},
            5000000,
            400000
        );

        // Проверяем сохранение пользовательских категорий
        require(
            hasCategory(vault, "E", "Покупки"),
            "Category was not saved"
        );

        // Создаём отдельную повреждённую копию файла
        Bytes changed = readBytes(file);

        // Изменяем последний байт зашифрованных данных
        changed.back() ^= 1;

        writeBytes(damaged, changed);

        // Проверка тега должна обнаружить изменение файла
        expectError("AUTH", [&]() {
            anotherVault.open(
                damaged.string(),
                password,
                false
            );
        });

        // Оригинальное хранилище не изменялось
        checkRows(
            vault,
            {income, expense},
            5000000,
            400000
        );

        cout << "PASS 5: password, persistence and tamper detection\n";

        // ТЕСТ 6 — РЕЗЕРВНАЯ КОПИЯ И УДАЛЕНИЕ ОПЕРАЦИЙ

        // Создаём копию зашифрованного файла
        require(
            fs::copy_file(file, backup),
            "Backup was not created"
        );

        require(
            readBytes(file) == readBytes(backup),
            "Backup differs from original"
        );

        // Проверяем возможность открытия резервной копии
        anotherVault.open(
            backup.string(),
            password,
            false
        );

        checkRows(
            anotherVault,
            {income, expense},
            5000000,
            400000
        );

        anotherVault.lock();

        // Удаляем доход из основного хранилища
        vault.remove(income.id);

        checkRows(
            vault,
            {expense},
            0,
            400000
        );

        // Повторное удаление несуществующей операции
        expectError("NOT_FOUND", [&]() {
            vault.remove(income.id);
        });

        // Запрещаем создание хранилища поверх существующего файла
        expectError("EXISTS", [&]() {
            anotherVault.open(
                file.string(),
                password,
                true
            );
        });

        // Проверяем сохранение удалённой операции после перезапуска
        vault.lock();
        vault.open(file.string(), password, false);

        checkRows(
            vault,
            {expense},
            0,
            400000
        );

        // Проверяем, что резервная копия сохранила прежние данные
        anotherVault.open(
            backup.string(),
            password,
            false
        );

        checkRows(
            anotherVault,
            {income, expense},
            5000000,
            400000
        );

        vault.lock();
        anotherVault.lock();

        cout << "PASS 6: backup, deletion and overwrite prevention\n";

        cout << "\nAll tests passed.\n";

        return 0;

    } catch (const exception& e) {
        cerr << "\nFAIL: " << e.what() << '\n';

        return 1;
    }
}
