import os
import sys
import time
import shutil
import fcntl
import subprocess
import tkinter as tk

from tkinter import ttk, messagebox, filedialog, simpledialog
from pathlib import Path
from datetime import date
from decimal import Decimal, InvalidOperation
from collections import defaultdict


# ЦВЕТОВАЯ ПАЛИТРА

BG = '#F1F5F9'
WHITE = '#FFFFFF'
NAV = '#14243B'
NAV2 = '#203550'
INK = '#182B44'
MUTED = '#64748B'
LINE = '#DFE7F0'
BLUE = '#345DE6'
GREEN = '#087F66'
RED = '#BD4355'

FONT = 'Arial'


# СООБЩЕНИЯ ОБ ОШИБКАХ

# Словарь связывает код ошибки C++ с сообщением для пользователя
ERRORS = {
    'AUTH': 'Неверный пароль или файл был изменён',
    'FORMAT': 'Формат файла повреждён или не поддерживается',
    'PASSWORD': 'Недопустимая длина пароля',
    'INVALID': 'Проверьте значения полей',
    'LIMIT': 'Достигнут допустимый лимит',
    'IO': 'Не удалось прочитать или сохранить данные',
    'EXISTS': 'Хранилище уже существует',
    'MISSING': 'Файл хранилища не найден',
    'LOCKED': 'Хранилище заблокировано',
    'NOT_FOUND': 'Запись не найдена',
    'CRYPTO': 'Ошибка криптографической библиотеки',
    'PROTOCOL': 'Ошибка взаимодействия с ядром'
}


# Собственный класс исключения
class CoreError(Exception):
    pass


# ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ

# Кодирование строки для передачи в C++
def hx(value):
    return str(value).encode('utf-8').hex()


# Обратное преобразование строки
def unhx(value):
    return bytes.fromhex(value).decode('utf-8')


# Преобразование копеек в рубли для отображения
def money(cents):
    sign = ''

    if cents < 0:
        sign = '−'

    whole, fraction = divmod(abs(cents), 100)

    result = f'{whole:,}'.replace(',', ' ')

    return f'{sign}{result},{fraction:02d} ₽'


# Определение каталога программы
def resource_directory():
    if hasattr(sys, '_MEIPASS'):
        return Path(sys._MEIPASS)

    return Path(__file__).resolve().parent


# ВЗАИМОДЕЙСТВИЕ С ЯДРОМ C++

class Core:

    def __init__(self):
        base = resource_directory()

        # Возможные расположения исполняемого ядра
        candidates = [
            base / 'finshield_core',
            base / 'build' / 'finshield_core',
            base / 'build' / 'Release' / 'finshield_core'
        ]

        executable = None

        for path in candidates:
            if path.is_file():
                executable = path
                break

        if executable is None:
            raise CoreError('Исполняемое ядро finshield_core не найдено')

        # Запуск C++ в качестве дочернего процесса
        self.proc = subprocess.Popen(
            [str(executable)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding='ascii',
            bufsize=1
        )

    # Отправка команды ядру и получение ответа
    def cmd(self, *args):
        try:
            command = '\t'.join(map(str, args)) + '\n'

            self.proc.stdin.write(command)
            self.proc.stdin.flush()

            line = self.proc.stdout.readline()

        except (OSError, ValueError):
            raise CoreError('Связь с ядром прервана')

        if not line:
            raise CoreError('Ядро завершило работу')

        parts = line.rstrip('\r\n').split('\t')

        if parts[0] != 'OK':
            code = 'IO'

            if len(parts) > 1:
                code = parts[1]

            raise CoreError(
                ERRORS.get(code, 'Ошибка ядра: ' + code)
            )

        return parts[1:]

    # Получение финансовых операций и итоговых сумм
    def records(self):
        count, income, expense = map(int, self.cmd('LIST'))

        rows = []

        for _ in range(count):
            line = self.proc.stdout.readline()

            if not line:
                raise CoreError('Неполный ответ ядра')

            i, d, k, a, c, n = line.rstrip('\r\n').split('\t')

            rows.append({
                'id': int(i),
                'date': d,
                'kind': k,
                'amount': int(a),
                'category': unhx(c),
                'note': unhx(n)
            })

        return rows, income, expense

    # Получение справочника категорий
    def categories(self):
        result = {
            'I': [],
            'E': []
        }

        for item in self.cmd('CATEGORIES'):
            kind, name = item.split(':', 1)

            result[kind].append(unhx(name))

        return result

    # Завершение дочернего процесса
    def close(self):
        if self.proc.poll() is None:
            try:
                self.cmd('QUIT')
                self.proc.wait(timeout=2)

            except Exception:
                self.proc.kill()
                self.proc.wait()

        self.proc.stdin.close()
        self.proc.stdout.close()


# БЛОКИРОВКА ФАЙЛА

# Предотвращение одновременной работы двух экземпляров графического интерфейса с одним хранилищем
class InstanceLock:

    def __init__(self, path):
        path.parent.mkdir(parents=True, exist_ok=True)

        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        self.file = os.fdopen(fd, 'a+b')

        try:
            fcntl.flock(
                self.file.fileno(),
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )

        except OSError:
            self.file.close()

            raise CoreError(
                'Это хранилище уже открыто в другом окне'
            )

    def close(self):
        self.file.close()


# ГЛАВНЫЙ КЛАСС ПРИЛОЖЕНИЯ

class App:

    def __init__(self, root, vault_path):
        self.root = root
        self.path = vault_path.expanduser().resolve()

        self.instance = InstanceLock(
            self.path.with_suffix('.lock')
        )

        try:
            self.core = Core()

        except Exception:
            self.instance.close()
            raise

        self.rows = []
        self.categories = {'I': [], 'E': []}

        self.unlocked = False
        self.dialog = None
        self.page = 'overview'

        self.last = time.monotonic()

        # Настройка главного окна
        root.title('FinShield — защищённый финансовый трекер')
        root.geometry('1160x740')
        root.minsize(1000, 670)
        root.configure(bg=BG)

        # Установка иконки при наличии файла
        try:
            self.icon = tk.PhotoImage(
                file=str(resource_directory() / 'finshield.png')
            )

            root.iconphoto(True, self.icon)

        except tk.TclError:
            pass

        root.protocol('WM_DELETE_WINDOW', self.close)

        # Отслеживание действий пользователя
        root.bind_all('<KeyPress>', self.activity, add='+')
        root.bind_all('<ButtonPress>', self.activity, add='+')

        self.styles()
        self.login()

        # Проверка бездействия каждые 10 секунд
        root.after(10000, self.idle)

    # НАСТРОЙКА ВНЕШНЕГО ВИДА

    def styles(self):
        style = ttk.Style(self.root)
        style.theme_use('clam')

        style.configure(
            'Treeview',
            background=WHITE,
            fieldbackground=WHITE,
            foreground=INK,
            font=(FONT, 10),
            rowheight=36,
            borderwidth=0
        )

        style.configure(
            'Treeview.Heading',
            background='#EAF0F7',
            foreground=MUTED,
            font=(FONT, 10, 'bold'),
            relief='flat',
            padding=8
        )

        style.map(
            'Treeview',
            background=[('selected', '#DCE5FF')],
            foreground=[('selected', INK)]
        )

        style.configure(
            'TCombobox',
            padding=7,
            foreground=INK,
            fieldbackground=WHITE
        )

    # Общий метод создания текстовых надписей
    def label(self, parent, text, size=11,
              color=INK, bold=False, bg=WHITE, **kwargs):

        weight = 'normal'

        if bold:
            weight = 'bold'

        return tk.Label(
            parent,
            text=text,
            font=(FONT, size, weight),
            fg=color,
            bg=bg,
            **kwargs
        )

    # Общий метод создания кнопок
    def button(self, parent, text, command,
               style='primary', **kwargs):

        colors = {
            'primary': (BLUE, WHITE, '#274AC3'),
            'secondary': ('#E9EEFF', BLUE, '#DCE5FF'),
            'danger': ('#FDECF0', RED, '#F9DBE2'),
            'nav': (NAV, '#C1CDE0', NAV2),
            'navactive': (NAV2, WHITE, '#2A4465'),
            'outline': ('#E8EEF5', INK, '#DCE5EE')
        }

        bg, fg, active = colors[style]

        return tk.Button(
            parent,
            text=text,
            command=command,
            bg=bg,
            fg=fg,
            activebackground=active,
            activeforeground=fg,
            font=(FONT, 10, 'bold'),
            relief='flat',
            bd=0,
            padx=15,
            pady=10,
            cursor='hand2',
            **kwargs
        )

    # Общий метод создания полей ввода
    def entry(self, parent, variable=None, show=''):
        return tk.Entry(
            parent,
            textvariable=variable,
            show=show,
            font=(FONT, 12),
            bg=WHITE,
            fg=INK,
            insertbackground=INK,
            relief='flat',
            highlightthickness=1,
            highlightbackground=LINE,
            highlightcolor=BLUE
        )

    # Удаление элементов предыдущей страницы
    def clear(self):
        for widget in self.root.winfo_children():
            widget.destroy()

    # АВТОМАТИЧЕСКАЯ БЛОКИРОВКА

    def activity(self, event=None):
        self.last = time.monotonic()

    def idle(self):
        elapsed = time.monotonic() - self.last

        if self.unlocked and elapsed >= 300:
            self.lock()

        self.root.after(10000, self.idle)

    # ОКНО АВТОРИЗАЦИИ

    def login(self):
        self.clear()

        self.unlocked = False
        self.rows = []
        self.categories = {'I': [], 'E': []}
        self.dialog = None

        left = tk.Frame(
            self.root,
            bg=NAV,
            width=400
        )

        left.pack(side='left', fill='y')
        left.pack_propagate(False)

        self.label(
            left, '◆ FinShield', 23, WHITE, True, NAV
        ).pack(anchor='w', padx=35, pady=(65, 24))

        self.label(
            left,
            'Финансы под\nвашим контролем',
            25, WHITE, True, NAV,
            justify='left'
        ).pack(anchor='w', padx=35, pady=(12, 16))

        self.label(
            left,
            'Локальный финансовый трекер\nс шифрованием операций',
            13, '#B2C4E0', False, NAV,
            justify='left'
        ).pack(anchor='w', padx=35)

        for text in [
            '01   AES-256-GCM',
            '02   PBKDF2-HMAC-SHA256',
            '03   Без передачи данных в сеть'
        ]:
            self.label(
                left, text, 11, '#C6D5E8', False, NAV
            ).pack(anchor='w', padx=35, pady=(30, 0))

        self.label(
            left, 'FINSHIELD 1.1 / LINUX',
            9, '#849CB8', True, NAV
        ).pack(side='bottom', anchor='w', padx=35, pady=28)

        right = tk.Frame(self.root, bg=BG)
        right.pack(side='left', fill='both', expand=True)

        card = tk.Frame(
            right,
            bg=WHITE,
            highlightthickness=1,
            highlightbackground=LINE,
            padx=30,
            pady=25
        )

        card.place(relx=0.5, rely=0.5, anchor='center', width=500)

        # Если файла нет, отображаем форму создания
        create = not self.path.exists()

        self.label(
            card, 'ЛОКАЛЬНОЕ ХРАНИЛИЩЕ', 10, BLUE, True
        ).pack(anchor='w')

        self.label(
            card, self.path.name, 10, MUTED, wraplength=410
        ).pack(anchor='w', pady=(4, 8))

        choices = tk.Frame(card, bg=WHITE)
        choices.pack(fill='x')

        self.button(
            choices,
            'Создать другое',
            lambda: self.choose_vault(True),
            'outline'
        ).pack(side='left')

        self.button(
            choices,
            'Открыть файл',
            lambda: self.choose_vault(False),
            'outline'
        ).pack(side='left', padx=6)

        if create:
            title = 'Создание хранилища'
            description = 'Придумайте надёжный пароль'
            button_text = 'Создать хранилище'

        else:
            title = 'С возвращением'
            description = 'Введите пароль для доступа к операциям'
            button_text = 'Разблокировать'

        self.label(
            card, title, 22, bold=True
        ).pack(anchor='w', pady=(15, 8))

        self.label(
            card, description, 10, MUTED
        ).pack(anchor='w', pady=(0, 20))

        password = tk.StringVar()
        confirm = tk.StringVar()

        self.label(
            card, 'Мастер-пароль', 10, bold=True
        ).pack(anchor='w', pady=(0, 6))

        password_entry = self.entry(card, password, '●')
        password_entry.pack(fill='x', ipady=10)
        password_entry.focus_set()

        if create:
            self.label(
                card, 'Повторите пароль', 10, bold=True
            ).pack(anchor='w', pady=(14, 6))

            self.entry(
                card, confirm, '●'
            ).pack(fill='x', ipady=10)

        show_password = tk.BooleanVar(value=False)

        # Переключение видимости символов пароля
        def toggle():
            symbol = '●'

            if show_password.get():
                symbol = ''

            for widget in card.winfo_children():
                if isinstance(widget, tk.Entry):
                    widget.config(show=symbol)

        tk.Checkbutton(
            card,
            text='Показать пароль',
            variable=show_password,
            command=toggle,
            bg=WHITE,
            fg=MUTED,
            activebackground=WHITE,
            font=(FONT, 10)
        ).pack(anchor='w', pady=8)

        status = self.label(
            card, '', 10, RED,
            wraplength=400,
            justify='left'
        )

        status.pack(anchor='w', fill='x')

        # Проверка пароля и отправка команды ядру
        def enter():
            value = password.get()

            if not value:
                status.config(text='Введите пароль')
                return

            if create:
                if len(value) < 8:
                    status.config(
                        text='Пароль должен содержать не менее 8 символов'
                    )
                    return

                if value != confirm.get():
                    status.config(text='Пароли не совпадают')
                    return

            command = 'OPEN'

            if create:
                command = 'CREATE'

            try:
                self.core.cmd(
                    command,
                    hx(str(self.path)),
                    hx(value)
                )

            except CoreError as error:
                status.config(text=str(error))
                password.set('')
                confirm.set('')
                password_entry.focus_set()
                return

            password.set('')
            confirm.set('')

            self.unlocked = True
            self.activity()
            self.page = 'overview'

            self.dashboard()

        self.button(
            card, button_text, enter
        ).pack(fill='x', pady=(12, 12))

        self.label(
            card,
            'Пароль не хранится в файле\n'
            'Восстановление забытого пароля не предусмотрено',
            9, MUTED,
            justify='left'
        ).pack(anchor='w')

        for widget in card.winfo_children():
            if isinstance(widget, tk.Entry):
                widget.bind('<Return>', lambda event: enter())

    # ВЫБОР ХРАНИЛИЩА

    def choose_vault(self, create):
        options = {
            'parent': self.root,
            'initialdir': str(self.path.parent),
            'filetypes': [
                ('Хранилище FinShield', '*.ftr'),
                ('Все файлы', '*')
            ]
        }

        if create:
            name = filedialog.asksaveasfilename(
                title='Создать новое хранилище',
                defaultextension='.ftr',
                **options
            )

        else:
            name = filedialog.askopenfilename(
                title='Открыть хранилище',
                **options
            )

        if name:
            self.switch_vault(Path(name), create)

    # Переключение между файлами хранилищ
    def switch_vault(self, path, create):
        path = path.expanduser().resolve()

        if create and path.exists():
            messagebox.showerror(
                'FinShield',
                'Файл уже существует, выберите другое имя',
                parent=self.root
            )
            return

        if not create and not path.is_file():
            messagebox.showerror(
                'FinShield',
                'Файл не найден',
                parent=self.root
            )
            return

        if path == self.path:
            if self.unlocked:
                self.lock()
            else:
                self.login()
            return

        try:
            new_lock = InstanceLock(
                path.with_suffix('.lock')
            )

        except (CoreError, OSError) as error:
            messagebox.showerror(
                'FinShield', str(error), parent=self.root
            )
            return

        # Сначала закрываем прежний сеанс
        try:
            self.core.cmd('LOCK')

        except CoreError as error:
            new_lock.close()

            messagebox.showerror(
                'FinShield', str(error), parent=self.root
            )
            return

        self.instance.close()

        self.instance = new_lock
        self.path = path

        self.login()

    # РЕЗЕРВНОЕ КОПИРОВАНИЕ

    def backup(self):
        if not self.unlocked:
            return

        name = filedialog.asksaveasfilename(
            parent=self.root,
            title='Сохранить резервную копию',
            initialfile=self.path.stem + '-backup.ftr',
            defaultextension='.ftr',
            filetypes=[('Хранилище FinShield', '*.ftr')]
        )

        if not name or not self.unlocked:
            return

        destination = Path(name).expanduser().resolve()

        try:
            self.copy_backup(destination)

        except (OSError, ValueError) as error:
            messagebox.showerror(
                'Резервная копия',
                str(error),
                parent=self.root
            )
            return

        messagebox.showinfo(
            'Резервная копия',
            'Копия успешно сохранена\n'
            'Для открытия потребуется прежний пароль',
            parent=self.root
        )

    # Копирование зашифрованного файла без расшифрования
    def copy_backup(self, destination):
        if not self.unlocked:
            raise ValueError('Хранилище заблокировано')

        if destination.resolve() == self.path:
            raise ValueError('Выберите другой файл')

        created = False

        try:
            with self.path.open('rb') as source:

                # O_EXCL запрещает перезапись существующего файла (права 600 разрешают доступ только владельцу)
                fd = os.open(
                    destination,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o600
                )

                created = True

                with os.fdopen(fd, 'wb') as target:
                    shutil.copyfileobj(source, target)

                    target.flush()
                    os.fsync(target.fileno())

        except Exception:
            if created:
                destination.unlink(missing_ok=True)

            raise

    # БЛОКИРОВКА И ЗАВЕРШЕНИЕ РАБОТЫ

    def lock(self):
        if not self.unlocked:
            return

        if self.dialog and self.dialog.winfo_exists():
            self.dialog.destroy()

        try:
            self.core.cmd('LOCK')

        except CoreError:
            self.close()
            return

        self.login()

    def close(self):
        try:
            self.core.close()

        finally:
            self.instance.close()
            self.root.destroy()

    # ГЛАВНОЕ ОКНО

    def dashboard(self):
        try:
            self.rows, income, expense = self.core.records()
            self.categories = self.core.categories()

        except CoreError as error:
            messagebox.showerror(
                'FinShield', str(error), parent=self.root
            )

            self.lock()
            return

        self.clear()
        self.dialog = None

        side = tk.Frame(self.root, bg=NAV, width=220)
        side.pack(side='left', fill='y')
        side.pack_propagate(False)

        self.label(
            side, '◆ FinShield', 19, WHITE, True, NAV
        ).pack(anchor='w', padx=20, pady=(30, 4))

        self.label(
            side, 'ЛИЧНЫЕ ФИНАНСЫ', 9,
            '#91A7C3', True, NAV
        ).pack(anchor='w', padx=23, pady=(0, 35))

        # Список разделов бокового меню
        pages = [
            ('overview', 'Обзор'),
            ('transactions', 'Все операции'),
            ('categories', 'Категории'),
            ('security', 'Безопасность')
        ]

        for name, caption in pages:
            style = 'nav'

            if self.page == name:
                style = 'navactive'

            self.button(
                side,
                caption,
                lambda n=name: self.navigate(n),
                style,
                anchor='w'
            ).pack(fill='x', padx=12, pady=3)

        bottom = tk.Frame(side, bg=NAV)
        bottom.pack(
            side='bottom', fill='x', padx=12, pady=16
        )

        self.label(
            bottom, '● Хранилище открыто',
            10, '#7ADDBE', False, NAV
        ).pack(anchor='w', padx=9, pady=(0, 10))

        self.button(
            bottom, 'Резервная копия',
            self.backup, 'nav', anchor='w'
        ).pack(fill='x')

        self.button(
            bottom, 'Сменить хранилище',
            self.lock, 'nav', anchor='w'
        ).pack(fill='x')

        self.button(
            bottom, 'Заблокировать',
            self.lock, 'navactive', anchor='w'
        ).pack(fill='x')

        main = tk.Frame(self.root, bg=BG)

        main.pack(
            side='left',
            fill='both',
            expand=True,
            padx=25,
            pady=21
        )

        if self.page == 'security':
            self.security(main)
            return

        if self.page == 'categories':
            self.category_page(main)
            return

        head = tk.Frame(main, bg=BG)
        head.pack(fill='x')

        title = 'Все операции'

        if self.page == 'overview':
            title = 'Финансовый обзор'

        self.label(
            head, title, 23, INK, True, BG
        ).pack(side='left')

        self.button(
            head,
            '＋ Новая операция',
            self.edit_dialog
        ).pack(side='right')

        if self.page == 'overview':
            self.summary(main, income, expense)
            self.charts(main, income, expense)

        self.table(main)

    # Переключение разделов приложения
    def navigate(self, page):
        self.page = page
        self.dashboard()

    # КАРТОЧКИ ФИНАНСОВЫХ ПОКАЗАТЕЛЕЙ

    def summary(self, parent, income, expense):
        cards = tk.Frame(parent, bg=BG)
        cards.pack(fill='x', pady=(19, 15))

        indicators = [
            ('ОБЩИЙ БАЛАНС', income - expense, INK),
            ('ДОХОДЫ', income, GREEN),
            ('РАСХОДЫ', expense, RED)
        ]

        for i, (title, value, color) in enumerate(indicators):
            cards.columnconfigure(i, weight=1, uniform='cards')

            box = tk.Frame(
                cards,
                bg=WHITE,
                highlightthickness=1,
                highlightbackground=LINE,
                padx=16,
                pady=12
            )

            box.grid(
                row=0, column=i,
                sticky='nsew', padx=5
            )

            self.label(
                box, title, 9, MUTED, True
            ).pack(anchor='w')

            font_size = 19

            if abs(value) >= 10000000000:
                font_size = 12

            self.label(
                box, money(value), font_size, color, True
            ).pack(anchor='w', pady=8)

    # СОЗДАНИЕ ДИАГРАММ

    def charts(self, parent, income, expense):
        charts = tk.Frame(parent, bg=BG)
        charts.pack(fill='x', pady=(0, 15))

        charts.columnconfigure(0, weight=1, uniform='chart')
        charts.columnconfigure(1, weight=1, uniform='chart')

        flow = tk.Frame(
            charts, bg=WHITE, padx=15, pady=10,
            highlightthickness=1,
            highlightbackground=LINE
        )

        flow.grid(row=0, column=0, sticky='nsew', padx=5)

        categories = tk.Frame(
            charts, bg=WHITE, padx=15, pady=10,
            highlightthickness=1,
            highlightbackground=LINE
        )

        categories.grid(row=0, column=1, sticky='nsew', padx=5)

        self.label(
            flow, 'Денежный поток', 12, bold=True
        ).pack(anchor='w')

        canvas = tk.Canvas(
            flow, bg=WHITE, height=100,
            highlightthickness=0
        )

        canvas.pack(fill='x')

        canvas.bind(
            '<Configure>',
            lambda event: self.draw_flow(
                canvas, income, expense
            )
        )

        self.label(
            categories, 'Структура расходов', 12, bold=True
        ).pack(anchor='w')

        canvas2 = tk.Canvas(
            categories, bg=WHITE, height=100,
            highlightthickness=0
        )

        canvas2.pack(fill='x')

        canvas2.bind(
            '<Configure>',
            lambda event: self.draw_categories(canvas2)
        )

    # Полосы доходов и расходов
    def draw_flow(self, canvas, income, expense):
        canvas.delete('all')

        width = max(canvas.winfo_width(), 180)
        maximum = max(income, expense, 1)

        values = [
            ('Доходы', income, GREEN),
            ('Расходы', expense, RED)
        ]

        for i, (label, value, color) in enumerate(values):
            y = 8 + i * 43

            canvas.create_text(
                0, y,
                anchor='nw',
                text=label,
                font=(FONT, 9),
                fill=MUTED
            )

            canvas.create_text(
                width - 2, y,
                anchor='ne',
                text=money(value),
                font=(FONT, 9, 'bold'),
                fill=INK
            )

            canvas.create_rectangle(
                0, y + 20,
                width - 2, y + 29,
                fill='#E9EFF6',
                outline=''
            )

            if value > 0:
                length = (width - 2) * value / maximum

                canvas.create_rectangle(
                    0, y + 20,
                    max(2, length), y + 29,
                    fill=color,
                    outline=''
                )

    # Кольцевая диаграмма расходов
    def draw_categories(self, canvas):
        canvas.delete('all')

        width = max(canvas.winfo_width(), 180)
        height = canvas.winfo_height()

        # Словарь для суммирования расходов по категориям
        data = defaultdict(int)

        for row in self.rows:
            if row['kind'] == 'E':
                data[row['category']] += row['amount']

        if not data:
            canvas.create_text(
                width / 2, height / 2,
                text='Пока нет расходов',
                fill=MUTED,
                font=(FONT, 10)
            )
            return

        total = sum(data.values())

        colors = [
            BLUE,
            '#1CA59B',
            '#E6A248',
            '#9A76DB'
        ]

        # Сортировка категорий по убыванию расходов
        top = sorted(
            data.items(),
            key=lambda item: -item[1]
        )

        groups = top[:3]

        if len(top) > 3:
            other = sum(item[1] for item in top[3:])
            groups.append(('Остальные', other))

        start = 0
        diameter = min(80, height - 8)

        for i, (name, value) in enumerate(groups):

            # Угол сектора пропорционален доле расходов
            angle = 360 * value / total

            if len(groups) == 1:
                canvas.create_oval(
                    2, 3,
                    2 + diameter, 3 + diameter,
                    fill=colors[i],
                    outline=''
                )

            else:
                canvas.create_arc(
                    2, 3,
                    2 + diameter, 3 + diameter,
                    start=start,
                    extent=angle,
                    fill=colors[i],
                    outline=WHITE,
                    width=1
                )

            start += angle

            y = 5 + i * 21
            x = diameter + 14

            canvas.create_rectangle(
                x, y + 3,
                x + 9, y + 12,
                fill=colors[i],
                outline=''
            )

            short_name = name

            if len(name) > 18:
                short_name = name[:15] + '…'

            canvas.create_text(
                x + 16, y,
                anchor='nw',
                text=short_name,
                font=(FONT, 9),
                fill=INK
            )

            canvas.create_text(
                width - 2, y,
                anchor='ne',
                text=f'{value / total:.0%}',
                font=(FONT, 9, 'bold'),
                fill=MUTED
            )

        # Белый круг в центре превращает диаграмму в кольцевую
        canvas.create_oval(
            2 + diameter * 0.24,
            3 + diameter * 0.24,
            2 + diameter * 0.76,
            3 + diameter * 0.76,
            fill=WHITE,
            outline=''
        )

    # ТАБЛИЦА ФИНАНСОВЫХ ОПЕРАЦИЙ

    def table(self, parent):
        panel = tk.Frame(
            parent,
            bg=WHITE,
            highlightthickness=1,
            highlightbackground=LINE,
            padx=14,
            pady=12
        )

        panel.pack(fill='both', expand=True)

        head = tk.Frame(panel, bg=WHITE)
        head.pack(fill='x', pady=(0, 8))

        self.label(
            head, 'История операций', 13, bold=True
        ).pack(side='left')

        self.button(
            head, 'Удалить',
            self.delete_selected, 'danger'
        ).pack(side='right', padx=5)

        self.button(
            head, 'Изменить',
            self.edit_selected, 'outline'
        ).pack(side='right')

        toolbar = tk.Frame(panel, bg=WHITE)
        toolbar.pack(fill='x', pady=(0, 10))

        self.search = tk.StringVar()
        self.filter = tk.StringVar(value='Все')

        self.label(
            toolbar, 'Поиск:', 10, MUTED
        ).pack(side='left', padx=(0, 5))

        search_entry = self.entry(toolbar, self.search)

        search_entry.pack(
            side='left', fill='x',
            expand=True, ipady=6
        )

        combo = ttk.Combobox(
            toolbar,
            textvariable=self.filter,
            values=['Все', 'Доходы', 'Расходы'],
            state='readonly',
            width=12
        )

        combo.pack(side='right', padx=5)

        body = tk.Frame(panel, bg=WHITE)
        body.pack(fill='both', expand=True)

        self.tree = ttk.Treeview(
            body,
            columns=('date', 'kind', 'cat', 'note', 'amount'),
            show='headings',
            selectmode='browse'
        )

        columns = [
            ('date', 'Дата', 100),
            ('kind', 'Тип', 85),
            ('cat', 'Категория', 120),
            ('note', 'Комментарий', 230),
            ('amount', 'Сумма', 135)
        ]

        for column, heading, width in columns:
            anchor = 'w'

            if column == 'amount':
                anchor = 'e'

            self.tree.heading(
                column, text=heading, anchor=anchor
            )

            self.tree.column(
                column,
                width=width,
                minwidth=60,
                anchor=anchor,
                stretch=column in ('note', 'cat')
            )

        scrollbar = ttk.Scrollbar(
            body,
            orient='vertical',
            command=self.tree.yview
        )

        self.tree.configure(yscrollcommand=scrollbar.set)

        scrollbar.pack(side='right', fill='y')

        self.tree.pack(
            side='left', fill='both', expand=True
        )

        self.tree.tag_configure('I', foreground=GREEN)
        self.tree.tag_configure('E', foreground=INK)

        self.tree.bind(
            '<Double-1>',
            self.double_click
        )

        self.table_status = self.label(panel, '', 9, MUTED)

        self.table_status.pack(anchor='w', pady=(6, 0))

        self.search.trace_add(
            'write', lambda *_: self.populate()
        )

        combo.bind(
            '<<ComboboxSelected>>',
            lambda event: self.populate()
        )

        self.populate()

    def double_click(self, event):
        if self.tree.identify_row(event.y):
            self.edit_selected()

    # ПОИСК И ФИЛЬТРАЦИЯ

    def populate(self):
        self.tree.delete(*self.tree.get_children())

        query = self.search.get().strip().casefold()

        kinds = {
            'Доходы': 'I',
            'Расходы': 'E'
        }

        kind = kinds.get(self.filter.get())

        count = 0

        # Сортировка операций по дате и идентификатору
        rows = sorted(
            self.rows,
            key=lambda row: (row['date'], row['id']),
            reverse=True
        )

        for row in rows:

            if kind and row['kind'] != kind:
                continue

            text = (
                row['category'] + ' ' +
                row['note'] + ' ' +
                row['date']
            ).casefold()

            if query and query not in text:
                continue

            operation = 'Расход'
            sign = '−'

            if row['kind'] == 'I':
                operation = 'Доход'
                sign = '+'

            self.tree.insert(
                '',
                'end',
                iid=str(row['id']),
                values=(
                    row['date'],
                    operation,
                    row['category'],
                    row['note'],
                    sign + money(row['amount'])
                ),
                tags=(row['kind'],)
            )

            count += 1

        self.table_status.config(
            text=f'Показано операций: {count} из {len(self.rows)}'
        )

    # Получение выбранной операции по её идентификатору
    def selected(self):
        ids = self.tree.selection()

        if not ids:
            messagebox.showinfo(
                'Операции',
                'Выберите операцию в таблице',
                parent=self.root
            )
            return None

        operation_id = int(ids[0])

        for row in self.rows:
            if row['id'] == operation_id:
                return row

        return None

    # РЕДАКТИРОВАНИЕ И УДАЛЕНИЕ

    def edit_selected(self):
        row = self.selected()

        if row:
            self.edit_dialog(row)

    def delete_selected(self):
        row = self.selected()

        if not row:
            return

        answer = messagebox.askyesno(
            'Удаление',
            'Удалить выбранную операцию?',
            parent=self.root
        )

        if not answer or not self.unlocked:
            return

        try:
            self.core.cmd('DELETE', row['id'])
            self.dashboard()

        except CoreError as error:
            messagebox.showerror(
                'Ошибка', str(error), parent=self.root
            )

    # ФОРМА ДОБАВЛЕНИЯ И РЕДАКТИРОВАНИЯ

    def edit_dialog(self, row=None):
        if self.dialog and self.dialog.winfo_exists():
            self.dialog.lift()
            return

        dialog = tk.Toplevel(self.root)
        self.dialog = dialog

        dialog.title('Финансовая операция')
        dialog.geometry('440x540')
        dialog.resizable(False, False)
        dialog.configure(bg=WHITE)
        dialog.transient(self.root)
        dialog.grab_set()

        panel = tk.Frame(
            dialog, bg=WHITE, padx=25, pady=20
        )

        panel.pack(fill='both', expand=True)

        title = 'Новая операция'
        operation_kind = 'E'
        operation_date = date.today().isoformat()
        operation_category = self.categories['E'][0]
        operation_amount = ''
        operation_note = ''

        # При редактировании заполняем поля прежними значениями
        if row:
            title = 'Редактирование'
            operation_kind = row['kind']
            operation_date = row['date']
            operation_category = row['category']
            operation_note = row['note']

            whole, fraction = divmod(row['amount'], 100)

            operation_amount = f'{whole}.{fraction:02d}'

        self.label(
            panel, title, 20, bold=True
        ).pack(anchor='w', pady=(0, 12))

        kind = tk.StringVar(value=operation_kind)
        dt = tk.StringVar(value=operation_date)
        category = tk.StringVar(value=operation_category)
        amount = tk.StringVar(value=operation_amount)
        note = tk.StringVar(value=operation_note)

        # Общий метод создания подписанного поля ввода
        def field(text, variable):
            self.label(
                panel, text, 10, bold=True
            ).pack(anchor='w', pady=(9, 4))

            entry = self.entry(panel, variable)
            entry.pack(fill='x', ipady=7)

            return entry

        self.label(
            panel, 'Тип операции', 10, bold=True
        ).pack(anchor='w')

        radio = tk.Frame(panel, bg=WHITE)
        radio.pack(fill='x', pady=5)

        for value, text in [('I', 'Доход'), ('E', 'Расход')]:
            tk.Radiobutton(
                radio,
                text=text,
                variable=kind,
                value=value,
                bg=WHITE,
                fg=INK,
                activebackground=WHITE,
                font=(FONT, 11)
            ).pack(side='left', padx=(0, 20))

        amount_entry = field('Сумма, ₽', amount)

        field('Дата (ГГГГ-ММ-ДД)', dt)

        self.label(
            panel, 'Категория', 10, bold=True
        ).pack(anchor='w', pady=(9, 4))

        names = list(self.categories[kind.get()])

        # Сохраняем возможность редактировать старую категорию
        if row and row['category'] not in names:
            names.append(row['category'])

        combo = ttk.Combobox(
            panel,
            textvariable=category,
            values=names,
            state='readonly'
        )

        combo.pack(fill='x')

        # Обновление категорий при смене типа операции
        def change(*args):
            names = list(self.categories[kind.get()])

            combo.config(values=names)
            category.set(names[0])

        kind.trace_add('write', change)

        field('Комментарий (необязательно)', note)

        error_label = self.label(
            panel, '', 9, RED,
            wraplength=380,
            justify='left'
        )

        error_label.pack(anchor='w', pady=(5, 0))

        # Проверка данных и сохранение операции
        def save():
            if not self.unlocked:
                return

            try:
                raw = amount.get().strip()
                raw = raw.replace(' ', '').replace(',', '.')

                if not raw or len(raw) > 24:
                    raise ValueError()

                # Decimal используется для точных денежных расчётов
                value = Decimal(raw)

                if not value.is_finite():
                    raise ValueError()

                if value <= 0 or value > Decimal('10000000000'):
                    raise ValueError()

                cents = value * 100

                # Допускается не более двух дробных знаков
                if cents != cents.to_integral_value():
                    raise ValueError()

                cents = int(cents)

                day = dt.get().strip()

                if date.fromisoformat(day).isoformat() != day:
                    raise ValueError()

                if not category.get().strip():
                    raise ValueError()

                fields = (
                    day,
                    kind.get(),
                    cents,
                    hx(category.get().strip()),
                    hx(note.get().strip())
                )

                if row:
                    self.core.cmd(
                        'EDIT', row['id'], *fields
                    )

                else:
                    self.core.cmd('ADD', *fields)

            except (ValueError, InvalidOperation):
                error_label.config(
                    text='Проверьте дату, категорию и сумму'
                )
                return

            except CoreError as error:
                error_label.config(text=str(error))
                return

            dialog.destroy()
            self.dashboard()

        buttons = tk.Frame(panel, bg=WHITE)
        buttons.pack(side='bottom', fill='x')

        self.button(
            buttons, 'Отмена',
            dialog.destroy, 'outline'
        ).pack(side='right', padx=(8, 0))

        self.button(
            buttons, 'Сохранить', save
        ).pack(side='right')

        amount_entry.focus_set()

        dialog.bind('<Escape>', lambda event: dialog.destroy())
        dialog.bind('<Return>', lambda event: save())

    # УПРАВЛЕНИЕ КАТЕГОРИЯМИ

    def category_page(self, parent):
        self.label(
            parent, 'Категории', 23, INK, True, BG
        ).pack(anchor='w')

        self.label(
            parent,
            'Управление категориями текущего хранилища\n'
            'Ранее сохранённые операции не изменяются',
            10, MUTED, False, BG,
            justify='left'
        ).pack(anchor='w', pady=(5, 18))

        panels = tk.Frame(parent, bg=BG)
        panels.pack(fill='both', expand=True)

        self.category_panel(panels, 'I', 'Доходы')
        self.category_panel(panels, 'E', 'Расходы')

    # Общая форма управления категориями одного типа
    def category_panel(self, parent, kind, title):
        panel = tk.Frame(
            parent,
            bg=WHITE,
            padx=15,
            pady=15,
            highlightthickness=1,
            highlightbackground=LINE
        )

        panel.pack(
            side='left',
            fill='both',
            expand=True,
            padx=6
        )

        self.label(
            panel, title, 16, bold=True
        ).pack(anchor='w', pady=(0, 12))

        body = tk.Frame(panel, bg=WHITE)
        body.pack(fill='both', expand=True)

        names = tk.Listbox(
            body,
            font=(FONT, 12),
            fg=INK,
            bg=WHITE,
            relief='flat',
            selectbackground=BLUE,
            exportselection=False
        )

        scrollbar = ttk.Scrollbar(
            body,
            orient='vertical',
            command=names.yview
        )

        names.config(yscrollcommand=scrollbar.set)

        scrollbar.pack(side='right', fill='y')

        names.pack(
            side='left', fill='both', expand=True
        )

        for name in self.categories[kind]:
            names.insert('end', name)

        actions = [
            ('Добавить', 'CATADD', 'primary'),
            ('Переименовать', 'CATRENAME', 'outline'),
            ('Удалить', 'CATDELETE', 'danger')
        ]

        for text, action, style in actions:
            self.button(
                panel,
                text,
                lambda a=action: self.change_category(
                    a, kind, names
                ),
                style
            ).pack(fill='x', pady=4)

    # Добавление, переименование и удаление категорий
    def change_category(self, action, kind, names):
        if not self.unlocked:
            return

        selected = names.curselection()
        old_name = ''
        new_name = ''

        if selected:
            old_name = names.get(selected[0])

        if action != 'CATADD' and not old_name:
            messagebox.showinfo(
                'Категории',
                'Выберите категорию',
                parent=self.root
            )
            return

        if action == 'CATDELETE':

            if len(self.categories[kind]) <= 1:
                messagebox.showerror(
                    'Категории',
                    'Нельзя удалить последнюю категорию',
                    parent=self.root
                )
                return

            answer = messagebox.askyesno(
                'Категории',
                'Удалить выбранную категорию?\n'
                'Старые операции не изменятся',
                parent=self.root
            )

            if not answer:
                return

        else:
            initial = ''

            if action == 'CATRENAME':
                initial = old_name

            new_name = simpledialog.askstring(
                'Категория',
                'Введите название категории:',
                initialvalue=initial,
                parent=self.root
            )

            if new_name is None or not self.unlocked:
                return

            new_name = new_name.strip()

            if action == 'CATRENAME' and new_name == old_name:
                return

            if (
                not new_name or
                len(new_name.encode('utf-8')) > 240 or
                any(c in new_name for c in '\r\n\t')
            ):
                messagebox.showerror(
                    'Категории',
                    'Введите корректное название',
                    parent=self.root
                )
                return

            # Проверка отсутствия одинаковых названий
            for name in self.categories[kind]:

                if action == 'CATRENAME' and name == old_name:
                    continue

                if name.casefold() == new_name.casefold():
                    messagebox.showerror(
                        'Категории',
                        'Такая категория уже существует',
                        parent=self.root
                    )
                    return

        if not self.unlocked:
            return

        try:
            if action == 'CATADD':
                self.core.cmd(
                    action, kind, hx(new_name)
                )

            elif action == 'CATRENAME':
                self.core.cmd(
                    action, kind,
                    hx(old_name), hx(new_name)
                )

            elif action == 'CATDELETE':
                self.core.cmd(
                    action, kind, hx(old_name)
                )

            self.dashboard()

        except CoreError as error:
            messagebox.showerror(
                'Категории', str(error), parent=self.root
            )

    # РАЗДЕЛ БЕЗОПАСНОСТИ

    def security(self, parent):
        self.label(
            parent, 'Безопасность', 23, INK, True, BG
        ).pack(anchor='w')

        self.label(
            parent,
            'Механизмы защиты локального хранилища',
            10, MUTED, False, BG
        ).pack(anchor='w', pady=(5, 20))

        information = [
            (
                'AES-256-GCM',
                'Шифрование финансовых данных и проверка '
                'их подлинности и целостности'
            ),
            (
                'PBKDF2-HMAC-SHA256',
                'Получение ключа из мастер-пароля '
                'с использованием соли и 600 000 итераций'
            ),
            (
                'Автоматическая блокировка',
                'После пяти минут бездействия '
                'для доступа потребуется повторный ввод пароля'
            ),
            (
                'Локальное хранение',
                'Программа не передаёт данные через интернет '
                'и не использует удалённые серверы'
            ),
            (
                'Резервное копирование',
                'Резервная копия сохраняется в зашифрованном виде '
                'и открывается с помощью исходного пароля'
            )
        ]

        for title, description in information:
            card = tk.Frame(
                parent,
                bg=WHITE,
                padx=17,
                pady=12,
                highlightthickness=1,
                highlightbackground=LINE
            )

            card.pack(fill='x', pady=(0, 10))

            self.label(
                card, title, 13, bold=True
            ).pack(anchor='w')

            self.label(
                card, description, 10, MUTED,
                wraplength=690,
                justify='left'
            ).pack(anchor='w', pady=(6, 0))

        self.label(
            parent,
            'Файл хранилища: ' + str(self.path),
            9, MUTED, False, BG,
            wraplength=720,
            justify='left'
        ).pack(anchor='w', pady=10)

        self.button(
            parent,
            'Заблокировать сейчас',
            self.lock
        ).pack(anchor='w')


# ТОЧКА ВХОДА В ПРОГРАММУ

if __name__ == '__main__':

    root = tk.Tk()

    try:
        # Хранилище находится в домашнем каталоге пользователя
        location = Path.home() / '.finshield' / 'vault.ftr'

        # Возможность указания отдельного хранилища при запуске
        if len(sys.argv) == 3 and sys.argv[1] == '--vault':
            location = Path(sys.argv[2]).expanduser().resolve()

        app = App(root, location)

        # Главный цикл обработки событий графического интерфейса
        root.mainloop()

    except (CoreError, OSError) as error:
        root.withdraw()

        messagebox.showerror('FinShield', str(error))

        root.destroy()
        sys.exit(1)
