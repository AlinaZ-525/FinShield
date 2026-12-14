"""FinShield desktop UI. Business logic and encryption run in the C++ core."""
import os
import sys
import subprocess
import tkinter as tk
from tkinter import ttk, messagebox
from pathlib import Path
from datetime import date
from decimal import Decimal, InvalidOperation
from collections import defaultdict
import time

BG = '#F1F5F9'; WHITE = '#FFFFFF'; NAV = '#14243B'; NAV2 = '#203550'
INK = '#182B44'; MUTED = '#64748B'; LINE = '#DFE7F0'; BLUE = '#345DE6'
GREEN = '#087F66'; RED = '#BD4355'; FONT = 'Arial'
CATEGORIES = {'I': ['Зарплата', 'Подработка', 'Подарок', 'Прочее'],
              'E': ['Продукты', 'Транспорт', 'Учёба', 'Жильё', 'Развлечения', 'Здоровье', 'Прочее']}
ERRORS = {'AUTH':'Неверный пароль или файл был изменён.', 'FORMAT':'Формат файла повреждён или не поддерживается.',
          'PASSWORD':'Пароль должен содержать не менее 8 символов и не более 1024 байт.',
          'INVALID':'Проверьте значения полей.', 'LIMIT':'Достигнут лимит размера хранилища.',
          'IO':'Не удалось прочитать или сохранить данные.', 'EXISTS':'Хранилище уже существует.',
          'MISSING':'Файл хранилища не найден.', 'LOCKED':'Хранилище заблокировано.',
          'NOT_FOUND':'Операция не найдена.', 'CRYPTO':'Ошибка криптографической библиотеки.'}

class CoreError(Exception): pass

def hx(s): return str(s).encode('utf-8').hex()
def unhx(s): return bytes.fromhex(s).decode('utf-8')
def money(cents):
    sign = '−' if cents < 0 else ''
    whole, frac = divmod(abs(cents), 100)
    return f'{sign}{whole:,}'.replace(',', ' ') + f',{frac:02d} ₽'

class Core:
    def __init__(self):
        base = Path(__file__).resolve().parent
        name = 'finshield_core.exe' if os.name == 'nt' else 'finshield_core'
        candidates = [base / 'build' / name, base / 'build' / 'Release' / name, base / name]
        exe = next((p for p in candidates if p.is_file()), None)
        if exe is None:
            raise CoreError('Сначала соберите C++ ядро: cmake -S . -B build && cmake --build build --config Release')
        self.proc = subprocess.Popen([str(exe)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     text=True, encoding='ascii', bufsize=1,
                                     creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0) if os.name == 'nt' else 0)
    def cmd(self, *args):
        try:
            self.proc.stdin.write('\t'.join(map(str, args)) + '\n'); self.proc.stdin.flush()
            line = self.proc.stdout.readline()
        except (OSError, ValueError): raise CoreError('Связь с ядром прервана.')
        if not line: raise CoreError('Ядро завершило работу.')
        parts = line.rstrip('\r\n').split('\t')
        if parts[0] != 'OK':
            code = parts[1] if len(parts) > 1 else 'IO'
            raise CoreError(ERRORS.get(code, 'Ошибка ядра: ' + code))
        return parts[1:]
    def records(self):
        n, income, expense = map(int, self.cmd('LIST'))
        rows = []
        for _ in range(n):
            line = self.proc.stdout.readline()
            if not line: raise CoreError('Неполный ответ ядра.')
            i,d,k,a,c,note = line.rstrip('\r\n').split('\t')
            rows.append(dict(id=int(i), date=d, kind=k, amount=int(a), category=unhx(c), note=unhx(note)))
        return rows, income, expense
    def close(self):
        if self.proc.poll() is None:
            try: self.cmd('QUIT'); self.proc.wait(timeout=2)
            except Exception: self.proc.kill(); self.proc.wait()
        self.proc.stdin.close(); self.proc.stdout.close()

class InstanceLock:
    """Prevent two copies of the desktop UI from updating the same vault."""
    def __init__(self, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.file = path.open('a+b')
        if os.name == 'nt':
            import msvcrt
            if path.stat().st_size == 0: self.file.write(b'0'); self.file.flush()
            self.file.seek(0)
            try: msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError: self.file.close(); raise CoreError('FinShield уже открыт.')
        else:
            import fcntl
            try: fcntl.flock(self.file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError: self.file.close(); raise CoreError('FinShield уже открыт.')
    def close(self): self.file.close()

class App:
    def __init__(self, root, vault_path):
        self.root = root; self.path = vault_path
        self.instance = InstanceLock(vault_path.with_suffix('.lock'))
        try: self.core = Core()
        except Exception: self.instance.close(); raise
        self.rows = []; self.unlocked = False; self.dialog = None; self.last = time.monotonic()
        self.page = 'overview'
        root.title('FinShield — защищённый финансовый трекер'); root.geometry('1160x740'); root.minsize(1000, 670)
        root.configure(bg=BG); root.protocol('WM_DELETE_WINDOW', self.close)
        root.bind_all('<KeyPress>', self.activity, add='+'); root.bind_all('<ButtonPress>', self.activity, add='+')
        self.styles(); self.login(); root.after(10000, self.idle)
    def styles(self):
        s = ttk.Style(self.root); s.theme_use('clam')
        s.configure('Treeview', background=WHITE, fieldbackground=WHITE, foreground=INK,
                    font=(FONT, 10), rowheight=36, borderwidth=0)
        s.configure('Treeview.Heading', background='#EAF0F7', foreground=MUTED,
                    font=(FONT, 10, 'bold'), relief='flat', padding=8)
        s.map('Treeview', background=[('selected','#DCE5FF')], foreground=[('selected',INK)])
        s.map('Treeview.Heading', background=[('active','#EAF0F7')])
        s.configure('TCombobox', padding=7, foreground=INK, fieldbackground=WHITE, background=WHITE)
    def activity(self, _=None): self.last = time.monotonic()
    def idle(self):
        if self.unlocked and time.monotonic() - self.last >= 300: self.lock()
        self.root.after(10000, self.idle)
    def clear(self):
        for w in self.root.winfo_children(): w.destroy()
    def label(self, p, text, size=11, color=INK, bold=False, bg=WHITE, **kw):
        return tk.Label(p, text=text, font=(FONT,size,'bold' if bold else 'normal'), fg=color, bg=bg, **kw)
    def button(self, p, text, command, style='primary', **kw):
        colors = {'primary':(BLUE,WHITE,'#274AC3'),'secondary':('#E9EEFF',BLUE,'#DCE5FF'),
                  'danger':('#FDECF0',RED,'#F9DBE2'),'nav':(NAV, '#C1CDE0',NAV2),
                  'navactive':(NAV2,WHITE,'#2A4465'),'outline':('#E8EEF5',INK,'#DCE5EE')}
        bg,fg,active = colors[style]
        return tk.Button(p, text=text, command=command, bg=bg, fg=fg, activebackground=active,
                         activeforeground=fg, font=(FONT,10,'bold'), relief='flat', bd=0,
                         padx=15,pady=10,cursor='hand2', **kw)
    def entry(self, p, var=None, show=None):
        e = tk.Entry(p, textvariable=var, show=show or '', font=(FONT,12), bg=WHITE, fg=INK,
                     insertbackground=INK, relief='flat', highlightthickness=1,
                     highlightbackground=LINE, highlightcolor=BLUE)
        return e
    def login(self):
        self.clear(); self.unlocked = False; self.rows = []
        self.root.configure(bg=BG)
        left = tk.Frame(self.root,bg=NAV,width=430); left.pack(side='left',fill='y'); left.pack_propagate(False)
        self.label(left,'◆  FinShield',23,WHITE,True,NAV).pack(anchor='w',padx=38,pady=(65,24))
        self.label(left,'Финансы под\nвашим контролем.',25,WHITE,True,NAV,justify='left').pack(anchor='w',padx=38,pady=(12,16))
        self.label(left,'Локальный финансовый трекер\nс шифрованием операций.',13,'#B2C4E0',False,NAV,justify='left').pack(anchor='w',padx=38)
        for txt in ['01   AES-256-GCM', '02   PBKDF2-HMAC-SHA256', '03   Без передачи данных в сеть']:
            self.label(left,txt,11,'#C6D5E8',False,NAV).pack(anchor='w',padx=38,pady=(30,0))
        self.label(left,'FINSHIELD  /  DESKTOP',9,'#849CB8',True,NAV).pack(side='bottom',anchor='w',padx=38,pady=28)
        right = tk.Frame(self.root,bg=BG); right.pack(side='left',fill='both',expand=True)
        card = tk.Frame(right,bg=WHITE,highlightthickness=1,highlightbackground=LINE,padx=36,pady=32)
        card.place(relx=.5,rely=.5,anchor='center',width=450)
        create = not self.path.exists()
        self.label(card,'ЛОКАЛЬНОЕ ХРАНИЛИЩЕ',10,BLUE,True).pack(anchor='w')
        self.label(card,'Создание хранилища' if create else 'С возвращением',22,bold=True).pack(anchor='w',pady=(12,8))
        self.label(card,'Придумайте надёжный пароль.' if create else 'Введите пароль для доступа к операциям.',10,MUTED).pack(anchor='w',pady=(0,22))
        self.label(card,'Мастер-пароль',10,bold=True).pack(anchor='w',pady=(0,6))
        pw=tk.StringVar(); pe=self.entry(card,pw,'●'); pe.pack(fill='x',ipady=10); pe.focus_set()
        confirm = tk.StringVar()
        if create:
            self.label(card,'Повторите пароль',10,bold=True).pack(anchor='w',pady=(14,6))
            self.entry(card,confirm,'●').pack(fill='x',ipady=10)
        show=tk.BooleanVar(value=False)
        def toggle():
            for w in card.winfo_children():
                if isinstance(w,tk.Entry): w.config(show='' if show.get() else '●')
        tk.Checkbutton(card,text='Показать пароль',variable=show,command=toggle,bg=WHITE,fg=MUTED,
                       activebackground=WHITE,selectcolor=WHITE,font=(FONT,10)).pack(anchor='w',pady=8)
        status=self.label(card,'',10,RED,wraplength=365,justify='left'); status.pack(anchor='w',fill='x')
        def enter():
            if create and (len(pw.get()) < 8 or pw.get()!=confirm.get()):
                status.config(text='Не менее 8 символов. Пароли должны совпадать.'); return
            if not pw.get(): status.config(text='Введите пароль.'); return
            try:
                self.core.cmd('CREATE' if create else 'OPEN',hx(str(self.path)),hx(pw.get()))
                pw.set(''); confirm.set(''); self.unlocked=True; self.activity(); self.page='overview'; self.dashboard()
            except CoreError as e: status.config(text=str(e)); pw.set(''); confirm.set(''); pe.focus_set()
        self.button(card,'Создать хранилище' if create else 'Разблокировать',enter).pack(fill='x',pady=(12,12))
        self.label(card,'Пароль не хранится в файле.\nВосстановление забытого пароля не предусмотрено.',9,MUTED,justify='left').pack(anchor='w')
        for w in card.winfo_children():
            if isinstance(w,tk.Entry): w.bind('<Return>',lambda e:enter())
    def lock(self):
        if not self.unlocked: return
        if self.dialog and self.dialog.winfo_exists(): self.dialog.destroy()
        try: self.core.cmd('LOCK')
        except CoreError: self.close(); return
        self.login()
    def close(self):
        try: self.core.close()
        finally: self.instance.close(); self.root.destroy()
    def dashboard(self):
        try: self.rows,income,expense=self.core.records()
        except CoreError as e: messagebox.showerror('FinShield',str(e)); self.lock(); return
        self.clear(); self.dialog=None
        side=tk.Frame(self.root,bg=NAV,width=220); side.pack(side='left',fill='y'); side.pack_propagate(False)
        self.label(side,'◆  FinShield',19,WHITE,True,NAV).pack(anchor='w',padx=20,pady=(30,4))
        self.label(side,'ЛИЧНЫЕ ФИНАНСЫ',9,'#91A7C3',True,NAV).pack(anchor='w',padx=23,pady=(0,35))
        for name,caption in [('overview','Обзор'),('transactions','Все операции'),('security','Безопасность')]:
            self.button(side,caption,lambda n=name:self.navigate(n),'navactive' if self.page==name else 'nav',anchor='w').pack(fill='x',padx=12,pady=3)
        bottom=tk.Frame(side,bg=NAV); bottom.pack(side='bottom',fill='x',padx=12,pady=16)
        self.label(bottom,'●  Хранилище открыто',10,'#7ADDBE',False,NAV).pack(anchor='w',padx=9,pady=(0,10))
        self.button(bottom,'Заблокировать',self.lock,'navactive',anchor='w').pack(fill='x')
        main=tk.Frame(self.root,bg=BG); main.pack(side='left',fill='both',expand=True,padx=25,pady=21)
        if self.page=='security': self.security(main); return
        head=tk.Frame(main,bg=BG); head.pack(fill='x')
        h=tk.Frame(head,bg=BG); h.pack(side='left',fill='x',expand=True)
        self.label(h,'Финансовый обзор' if self.page=='overview' else 'Все операции',23,INK,True,BG).pack(anchor='w')
        self.label(h,'Управляйте доходами и расходами в одном месте',10,MUTED,False,BG).pack(anchor='w',pady=(4,0))
        self.button(head,'＋  Новая операция',lambda:self.edit_dialog()).pack(side='right',pady=6)
        if self.page=='overview':
            cards=tk.Frame(main,bg=BG); cards.pack(fill='x',pady=(19,15))
            for i,(title,value,color,sub) in enumerate([('ОБЩИЙ БАЛАНС',income-expense,INK,'Доходы минус расходы'),('ДОХОДЫ',income,GREEN,'Все поступления'),('РАСХОДЫ',expense,RED,'Все списания')]):
                cards.columnconfigure(i,weight=1,uniform='cards')
                box=tk.Frame(cards,bg=WHITE,highlightthickness=1,highlightbackground=LINE,padx=16,pady=12)
                box.grid(row=0,column=i,sticky='nsew',padx=(0 if i==0 else 6,0 if i==2 else 6))
                self.label(box,title,9,MUTED,True).pack(anchor='w')
                self.label(box,money(value),19 if abs(value)<10000000000 else 12,color,True).pack(anchor='w',pady=8)
                self.label(box,sub,9,MUTED).pack(anchor='w')
            charts=tk.Frame(main,bg=BG); charts.pack(fill='x',pady=(0,15)); charts.columnconfigure(0,weight=1,uniform='chart'); charts.columnconfigure(1,weight=1,uniform='chart')
            flow=tk.Frame(charts,bg=WHITE,padx=15,pady=10,highlightthickness=1,highlightbackground=LINE); flow.grid(row=0,column=0,sticky='nsew',padx=(0,6))
            cats=tk.Frame(charts,bg=WHITE,padx=15,pady=10,highlightthickness=1,highlightbackground=LINE); cats.grid(row=0,column=1,sticky='nsew',padx=(6,0))
            self.label(flow,'Денежный поток',12,bold=True).pack(anchor='w')
            self.label(flow,'Доходы и расходы за всё время',9,MUTED).pack(anchor='w',pady=(2,6))
            c=tk.Canvas(flow,bg=WHITE,height=91,highlightthickness=0); c.pack(fill='x')
            c.bind('<Configure>',lambda e:self.draw_flow(c,income,expense))
            self.label(cats,'Структура расходов',12,bold=True).pack(anchor='w')
            self.label(cats,'Основные категории',9,MUTED).pack(anchor='w',pady=(2,6))
            c2=tk.Canvas(cats,bg=WHITE,height=91,highlightthickness=0); c2.pack(fill='x')
            c2.bind('<Configure>',lambda e:self.draw_categories(c2))
        self.table(main)
    def navigate(self,page): self.page=page; self.dashboard()
    def draw_flow(self,c,income,expense):
        c.delete('all'); w=max(c.winfo_width(),180); maximum=max(income,expense,1)
        for i,(label,value,color) in enumerate([('Доходы',income,GREEN),('Расходы',expense,RED)]):
            y=4+i*43
            c.create_text(0,y,anchor='nw',text=label,font=(FONT,9),fill=MUTED)
            c.create_text(w-2,y,anchor='ne',text=money(value),font=(FONT,9,'bold'),fill=INK)
            c.create_rectangle(0,y+20,w-2,y+29,fill='#E9EFF6',outline='')
            if value: c.create_rectangle(0,y+20,max(2,(w-2)*value/maximum),y+29,fill=color,outline='')
    def draw_categories(self,c):
        c.delete('all'); w=max(c.winfo_width(),180); h=c.winfo_height(); data=defaultdict(int)
        for t in self.rows:
            if t['kind']=='E': data[t['category']]+=t['amount']
        if not data:
            c.create_text(w/2,h/2,text='Пока нет расходов',fill=MUTED,font=(FONT,10)); return
        total=sum(data.values()); colors=[BLUE,'#1CA59B','#E6A248','#9A76DB']
        top=sorted(data.items(),key=lambda x:-x[1]); groups=top[:3]
        if len(top)>3: groups.append(('Остальные',sum(x[1] for x in top[3:])))
        extent_start=0; radius=min(80,h-8); center=radius/2+2
        for i,(label,val) in enumerate(groups):
            extent=360*val/total
            if len(groups)==1: c.create_oval(2,3,2+radius,3+radius,fill=colors[i],outline='')
            else: c.create_arc(2,3,2+radius,3+radius,start=extent_start,extent=extent,fill=colors[i],outline=WHITE,width=1)
            extent_start+=extent
            y=5+i*21; x=radius+14
            c.create_rectangle(x,y+3,x+9,y+12,fill=colors[i],outline='')
            short=label if len(label)<=22 else label[:19]+'…'
            c.create_text(x+16,y,anchor='nw',text=short,font=(FONT,9),fill=INK)
            c.create_text(w-2,y,anchor='ne',text=f'{val/total:.0%}',font=(FONT,9,'bold'),fill=MUTED)
        c.create_oval(2+radius*.24,3+radius*.24,2+radius*.76,3+radius*.76,fill=WHITE,outline='')
    def table(self,main):
        panel=tk.Frame(main,bg=WHITE,highlightthickness=1,highlightbackground=LINE,padx=14,pady=12); panel.pack(fill='both',expand=True)
        toolbar=tk.Frame(panel,bg=WHITE); toolbar.pack(fill='x',pady=(0,10))
        self.label(toolbar,'История операций',13,bold=True).pack(side='left')
        self.button(toolbar,'Удалить',self.delete_selected,'danger').pack(side='right',padx=(5,0))
        self.button(toolbar,'Изменить',self.edit_selected,'outline').pack(side='right',padx=(5,0))
        self.filter=tk.StringVar(value='Все'); cb=ttk.Combobox(toolbar,textvariable=self.filter,values=['Все','Доходы','Расходы'],state='readonly',width=9); cb.pack(side='right',padx=5)
        self.search=tk.StringVar(); ent=self.entry(toolbar,self.search); ent.config(width=15); ent.pack(side='right',ipady=6,padx=5)
        self.label(toolbar,'Поиск:',9,MUTED).pack(side='right')
        body=tk.Frame(panel,bg=WHITE); body.pack(fill='both',expand=True)
        self.tree=ttk.Treeview(body,columns=('date','kind','cat','note','amount'),show='headings',selectmode='browse')
        for col,heading,width in [('date','Дата',100),('kind','Тип',85),('cat','Категория',120),('note','Комментарий',230),('amount','Сумма',135)]:
            self.tree.heading(col,text=heading,anchor='e' if col=='amount' else 'w'); self.tree.column(col,width=width,minwidth=60,anchor='e' if col=='amount' else 'w',stretch=col in ('note','cat'))
        sb=ttk.Scrollbar(body,orient='vertical',command=self.tree.yview); self.tree.configure(yscrollcommand=sb.set); sb.pack(side='right',fill='y'); self.tree.pack(side='left',fill='both',expand=True)
        self.tree.tag_configure('I',foreground=GREEN); self.tree.tag_configure('E',foreground=INK)
        self.tree.bind('<Double-1>',lambda e:self.edit_selected() if self.tree.identify_row(e.y) else None)
        self.table_status=self.label(panel,'',9,MUTED); self.table_status.pack(anchor='w',pady=(6,0))
        self.search.trace_add('write',lambda *_:self.populate()); cb.bind('<<ComboboxSelected>>',lambda _:self.populate()); self.populate()
    def populate(self):
        self.tree.delete(*self.tree.get_children()); query=self.search.get().strip().casefold(); kind={'Доходы':'I','Расходы':'E'}.get(self.filter.get())
        n=0
        for t in sorted(self.rows,key=lambda t:(t['date'],t['id']),reverse=True):
            if kind and t['kind']!=kind: continue
            if query and query not in (t['category']+' '+t['note']+' '+t['date']).casefold(): continue
            k=t['kind']; sign='+' if k=='I' else '−'
            self.tree.insert('', 'end',iid=str(t['id']),values=(t['date'],'Доход' if k=='I' else 'Расход',t['category'],t['note'],sign+money(t['amount'])),tags=(k,)); n+=1
        self.table_status.config(text=f'Показано операций: {n} из {len(self.rows)}' if n else 'Нет операций. Добавьте новую или измените фильтр.')
    def selected(self):
        ids=self.tree.selection()
        if not ids: messagebox.showinfo('Операции','Выберите операцию в таблице.',parent=self.root); return None
        return next((t for t in self.rows if t['id']==int(ids[0])),None)
    def edit_selected(self):
        t=self.selected()
        if t: self.edit_dialog(t)
    def delete_selected(self):
        t=self.selected()
        if t and messagebox.askyesno('Удаление','Удалить выбранную операцию?',parent=self.root):
            try: self.core.cmd('DELETE',t['id']); self.dashboard()
            except CoreError as e: messagebox.showerror('Ошибка',str(e),parent=self.root)
    def edit_dialog(self,t=None):
        if self.dialog and self.dialog.winfo_exists(): self.dialog.lift(); return
        d=tk.Toplevel(self.root); self.dialog=d; d.title('Операция'); d.transient(self.root); d.resizable(False,False); d.configure(bg=WHITE); d.grab_set()
        d.geometry(f'440x525+{self.root.winfo_x()+max(0,(self.root.winfo_width()-440)//2)}+{self.root.winfo_y()+max(0,(self.root.winfo_height()-525)//2)}')
        p=tk.Frame(d,bg=WHITE,padx=25,pady=20); p.pack(fill='both',expand=True)
        self.label(p,'Редактирование' if t else 'Новая операция',20,bold=True).pack(anchor='w',pady=(0,4))
        self.label(p,'Заполните сведения об операции',10,MUTED).pack(anchor='w',pady=(0,12))
        kind=tk.StringVar(value=t['kind'] if t else 'E'); dt=tk.StringVar(value=t['date'] if t else date.today().isoformat()); cat=tk.StringVar(value=t['category'] if t else CATEGORIES['E'][0]); amt=tk.StringVar(value=f"{t['amount']//100}.{t['amount']%100:02d}" if t else ''); note=tk.StringVar(value=t['note'] if t else '')
        def field(text,var):
            self.label(p,text,10,bold=True).pack(anchor='w',pady=(9,4)); e=self.entry(p,var); e.pack(fill='x',ipady=7); return e
        self.label(p,'Тип операции',10,bold=True).pack(anchor='w')
        r=tk.Frame(p,bg=WHITE); r.pack(fill='x',pady=5)
        for value,text in [('I','Доход'),('E','Расход')]:
            tk.Radiobutton(r,text=text,variable=kind,value=value,bg=WHITE,fg=INK,selectcolor=WHITE,activebackground=WHITE,font=(FONT,11)).pack(side='left',padx=(0,20))
        e=field('Сумма, ₽',amt); field('Дата (ГГГГ-ММ-ДД)',dt)
        self.label(p,'Категория',10,bold=True).pack(anchor='w',pady=(9,4)); combo=ttk.Combobox(p,textvariable=cat,values=CATEGORIES[kind.get()]); combo.pack(fill='x')
        def change(*_): combo.config(values=CATEGORIES[kind.get()]); cat.set(CATEGORIES[kind.get()][0])
        kind.trace_add('write',change); field('Комментарий (необязательно)',note)
        err=self.label(p,'',9,RED,wraplength=380,justify='left'); err.pack(anchor='w',pady=(5,0))
        def save():
            try:
                raw=amt.get().strip().replace(' ','').replace(',','.')
                if not raw or len(raw)>24: raise ValueError()
                a=Decimal(raw)
                if not a.is_finite() or a<=0 or a>Decimal('10000000000') or a*100!=(a*100).to_integral_value(): raise ValueError()
                cents=int(a*100); day=dt.get().strip()
                if date.fromisoformat(day).isoformat()!=day: raise ValueError()
                if not cat.get().strip(): raise ValueError()
                fields=(day,kind.get(),cents,hx(cat.get().strip()),hx(note.get().strip()))
                if t: self.core.cmd('EDIT',t['id'],*fields)
                else: self.core.cmd('ADD',*fields)
            except (ValueError,InvalidOperation): err.config(text='Проверьте дату, категорию и сумму (до двух знаков после запятой).'); return
            except CoreError as ex: err.config(text=str(ex)); return
            d.destroy(); self.dashboard()
        btns=tk.Frame(p,bg=WHITE); btns.pack(side='bottom',fill='x')
        self.button(btns,'Отмена',d.destroy,'outline').pack(side='right',padx=(8,0)); self.button(btns,'Сохранить',save).pack(side='right'); e.focus_set()
        d.bind('<Escape>',lambda _:d.destroy()); d.bind('<Return>',lambda _:save())
    def security(self,main):
        self.label(main,'Безопасность',23,INK,True,BG).pack(anchor='w')
        self.label(main,'Как защищается ваше локальное хранилище',10,MUTED,False,BG).pack(anchor='w',pady=(5,20))
        for title,desc in [('AES-256-GCM','Шифрует содержимое файла и проверяет его подлинность. При каждом сохранении используется новый случайный nonce.'),('PBKDF2-HMAC-SHA256','600 000 итераций и случайная соль 128 бит. Ключ получается из мастер-пароля; пароль в файл не записывается.'),('Автоматическая блокировка','Через 5 минут без действий интерфейс блокируется. Для повторного доступа потребуется пароль.'),('Локальное хранение','Программа не обращается к сети. При открытом хранилище данные доступны в памяти процесса. Защита не заменяет безопасность устройства.')]:
            card=tk.Frame(main,bg=WHITE,padx=17,pady=15,highlightthickness=1,highlightbackground=LINE); card.pack(fill='x',pady=(0,10))
            self.label(card,title,13,bold=True).pack(anchor='w'); self.label(card,desc,10,MUTED,wraplength=690,justify='left').pack(anchor='w',pady=(6,0))
        self.label(main,'Файл хранилища: '+str(self.path),9,MUTED,False,BG,wraplength=720,justify='left').pack(anchor='w',pady=12)
        self.button(main,'Заблокировать сейчас',self.lock).pack(anchor='w')

if __name__=='__main__':
    root=tk.Tk()
    try:
        location=Path.home()/'.finshield'/'vault.ftr'
        if len(sys.argv)==3 and sys.argv[1]=='--vault': location=Path(sys.argv[2]).expanduser().resolve()
        app=App(root,location); root.mainloop()
    except (CoreError,OSError) as exc:
        root.withdraw(); messagebox.showerror('FinShield',str(exc)); root.destroy(); sys.exit(1)
