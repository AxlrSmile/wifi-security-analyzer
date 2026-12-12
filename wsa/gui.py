"""Графический интерфейс (Tkinter) программы Wi-Fi Security Analyzer. Языки: казахский и русский."""
from __future__ import annotations

import queue
import threading
import tkinter as tk
import webbrowser
from datetime import datetime
from pathlib import Path
from tkinter import messagebox, ttk

from . import APP_NAME, __version__, demo, i18n, password, report, system_checks
from .i18n import t
from .knowledge import PROTOCOL_TABLE, RECOMMENDATIONS, SECURE_TRANSFER_METHODS, THREATS
from .risk import LEVEL_ORDER, LEVELS, assess_all, summary
from .scanner import channel_advice, channel_advice_series, channel_load, current_connection, scan_networks
from .system_checks import STATUS_COLOR, STATUS_LABEL

REPORTS_DIR = Path(__file__).resolve().parent.parent / "reports"
FONT = ("Segoe UI", 10)


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        i18n.load_saved()
        self.title(f"{APP_NAME} v{__version__}")
        self.geometry("1180x720")
        self.minsize(960, 560)
        self.option_add("*Font", FONT)
        self.networks = []          # последние «сырые» сети (для перестроения окна при смене языка)
        self.results = []
        self.checks = []
        self.is_demo = False
        self.own = None             # подключённая точка доступа: исключается из расчёта помех
        self.channel_series = None  # результаты серии сканирований для анализа каналов
        self.tasks: queue.Queue = queue.Queue()
        self._sort_reverse = {}

        style = ttk.Style(self)
        if "vista" in style.theme_names():
            style.theme_use("vista")
        style.configure("Treeview", rowheight=26)
        style.configure("Accent.TButton", font=("Segoe UI", 10, "bold"))
        self._build_ui()
        self.after(100, self._poll)

    # ------------------------------------------------------------- построение окна
    def _build_ui(self) -> None:
        for w in self.winfo_children():
            w.destroy()
        self._build_toolbar()
        self.status = tk.StringVar(value=t("Нажмите «Сканировать», чтобы найти Wi-Fi сети поблизости."))
        ttk.Label(self, textvariable=self.status, anchor="w", relief="sunken", padding=(8, 3)).pack(
            side="bottom", fill="x")
        self._build_tabs()

    def _build_toolbar(self) -> None:
        bar = ttk.Frame(self, padding=(10, 8))
        bar.pack(side="top", fill="x")
        ttk.Button(bar, text=t("Сканировать сети"), style="Accent.TButton", command=self.scan).pack(side="left")
        ttk.Button(bar, text=t("Демо-данные"), command=self.load_demo).pack(side="left", padx=(6, 0))
        ttk.Separator(bar, orient="vertical").pack(side="left", fill="y", padx=10)
        ttk.Button(bar, text=t("HTML-отчёт"), command=self.export_html).pack(side="left")
        ttk.Button(bar, text=t("CSV (Excel)"), command=self.export_csv).pack(side="left", padx=(6, 0))
        if not hasattr(self, "hide_mac"):
            self.hide_mac = tk.BooleanVar(value=True)
        ttk.Checkbutton(bar, text=t("Скрывать MAC-адреса в отчёте"), variable=self.hide_mac).pack(side="left", padx=12)
        self.lang_var = tk.StringVar(value=i18n.LANGS[i18n.get_lang()])
        lang = ttk.Combobox(bar, textvariable=self.lang_var, values=list(i18n.LANGS.values()), width=10,
                            state="readonly")
        lang.pack(side="right")
        lang.bind("<<ComboboxSelected>>", lambda e: self._change_lang())
        ttk.Label(bar, text=t("Язык:")).pack(side="right", padx=(12, 4))
        self.summary_var = tk.StringVar()
        row = ttk.Frame(self, padding=(12, 0, 12, 4))
        row.pack(side="top", fill="x")
        ttk.Label(row, textvariable=self.summary_var, foreground="#555").pack(side="left")

    def _change_lang(self) -> None:
        code = next(k for k, v in i18n.LANGS.items() if v == self.lang_var.get())
        if code == i18n.get_lang():
            return
        i18n.set_lang(code)
        self._build_ui()
        if self.networks:
            self._show(self.networks, demo_mode=self.is_demo)
        if self.checks:
            self._show_checks(self.checks)

    def _build_tabs(self) -> None:
        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=10, pady=(0, 6))
        self._tab_networks()
        self._tab_system()
        self._tab_channels()
        self._tab_password()
        self._tab_reference()

    def _tab_networks(self) -> None:
        tab = ttk.Frame(self.nb, padding=6)
        self.nb.add(tab, text=t("  Сети вокруг  "))
        pane = ttk.PanedWindow(tab, orient="vertical")
        pane.pack(fill="both", expand=True)

        frame = ttk.Frame(pane)
        cols = ("ssid", "protocol", "enc", "signal", "channel", "band", "aps", "score", "level")
        heads = ("SSID", t("Защита"), t("Шифр"), t("Сигнал"), t("Канал"), t("Диапазон"), t("Точек"), t("Балл"),
                 t("Риск"))
        widths = (230, 190, 80, 70, 80, 110, 60, 60, 110)
        self.tree = ttk.Treeview(frame, columns=cols, show="headings", selectmode="browse")
        for c, hname, w in zip(cols, heads, widths):
            self.tree.heading(c, text=hname, command=lambda c=c: self._sort(c))
            self.tree.column(c, width=w, anchor="w" if c in ("ssid", "protocol", "band") else "center")
        for lvl in LEVEL_ORDER:
            self.tree.tag_configure(lvl, background=LEVELS[lvl]["bg"])
        sb = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        pane.add(frame, weight=3)

        det = ttk.LabelFrame(pane, text=t("Анализ выбранной сети"), padding=6)
        self.detail = tk.Text(det, wrap="word", height=9, relief="flat", background="#fafafa")
        self.detail.pack(fill="both", expand=True)
        self.detail.tag_configure("h", font=("Segoe UI", 11, "bold"))
        self.detail.tag_configure("b", font=("Segoe UI", 10, "bold"))
        self._set_text(self.detail, [(t("Выберите сеть в таблице, чтобы увидеть найденные проблемы и рекомендации."), "")])
        pane.add(det, weight=2)

    def _tab_system(self) -> None:
        tab = ttk.Frame(self.nb, padding=10)
        self.nb.add(tab, text=t("  Моя защита  "))
        top = ttk.Frame(tab)
        top.pack(fill="x")
        ttk.Button(top, text=t("Проверить мой компьютер"), style="Accent.TButton",
                   command=self.run_checks).pack(side="left")
        ttk.Label(top, text=t("  Проверяется: текущее Wi-Fi подключение, VPN, брандмауэр, сохранённые профили сетей."),
                  foreground="#555").pack(side="left")
        self.sys_text = tk.Text(tab, wrap="word", relief="flat", background="#fafafa")
        self.sys_text.pack(fill="both", expand=True, pady=(10, 0))
        self.sys_text.tag_configure("t", font=("Segoe UI", 11, "bold"))
        for st, color in STATUS_COLOR.items():
            self.sys_text.tag_configure(st, foreground=color, font=("Segoe UI", 10, "bold"))

    def _tab_channels(self) -> None:
        tab = ttk.Frame(self.nb, padding=10)
        self.nb.add(tab, text=t("  Каналы  "))
        self.canvas = tk.Canvas(tab, background="white", highlightthickness=0, height=330)
        self.canvas.pack(fill="both", expand=True)
        top = ttk.Frame(tab)
        top.pack(fill="x", pady=(0, 6))
        ttk.Button(top, text=t("Анализ каналов (серия из 5 сканирований)"),
                   command=self.channel_series_scan).pack(side="left")
        ttk.Label(top, text=t("  Рекомендация строится по среднему индексу помех: одно сканирование слишком изменчиво."),
                  foreground="#555").pack(side="left")
        self.channel_info = tk.StringVar(value=t("Выполните сканирование, чтобы увидеть загрузку каналов 2.4 ГГц."))
        ttk.Label(tab, textvariable=self.channel_info, wraplength=1000, justify="left").pack(fill="x", pady=8)
        self.canvas.bind("<Configure>", lambda e: self._draw_channels())

    def _tab_password(self) -> None:
        tab = ttk.Frame(self.nb, padding=16)
        self.nb.add(tab, text=t("  Пароль Wi-Fi  "))
        ttk.Label(tab, text=t("Оценка стойкости пароля к офлайн-подбору (атака на рукопожатие WPA2-PSK)"),
                  font=("Segoe UI", 12, "bold")).pack(anchor="w")
        ttk.Label(tab, text=t("Пароль не сохраняется и никуда не передаётся — расчёт выполняется на этом компьютере."),
                  foreground="#555").pack(anchor="w", pady=(2, 12))
        row = ttk.Frame(tab)
        row.pack(anchor="w")
        self.pw_var = tk.StringVar()
        self.pw_entry = ttk.Entry(row, textvariable=self.pw_var, show="•", width=40, font=("Segoe UI", 12))
        self.pw_entry.pack(side="left")
        self.pw_show = tk.BooleanVar()
        ttk.Checkbutton(row, text=t("Показать"), variable=self.pw_show,
                        command=lambda: self.pw_entry.configure(show="" if self.pw_show.get() else "•")
                        ).pack(side="left", padx=8)
        self.pw_var.trace_add("write", lambda *_: self._check_password())
        self.pw_bar = ttk.Progressbar(tab, length=420, maximum=100)
        self.pw_bar.pack(anchor="w", pady=(14, 4))
        self.pw_text = tk.Text(tab, wrap="word", relief="flat", background="#fafafa", height=14)
        self.pw_text.pack(fill="both", expand=True, pady=(8, 0))
        self.pw_text.tag_configure("v", font=("Segoe UI", 13, "bold"))
        self.pw_text.tag_configure("b", font=("Segoe UI", 10, "bold"))

    def _tab_reference(self) -> None:
        tab = ttk.Frame(self.nb, padding=6)
        self.nb.add(tab, text=t("  Справочник  "))
        text = tk.Text(tab, wrap="word", relief="flat", background="#fafafa", padx=12, pady=8)
        sb = ttk.Scrollbar(tab, command=text.yview)
        text.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        text.pack(fill="both", expand=True)
        text.tag_configure("h", font=("Segoe UI", 13, "bold"), spacing1=12, spacing3=4)
        text.tag_configure("b", font=("Segoe UI", 10, "bold"))
        text.tag_configure("i", foreground="#555")
        parts = []
        if i18n.get_lang() != "ru":
            parts.append((t("Справочник и HTML-отчёт доступны на русском языке.") + "\n", "i"))
        parts.append(("Сравнение протоколов защиты Wi-Fi\n", "h"))
        for p, year, enc, integ, auth, status in PROTOCOL_TABLE:
            parts += [(f"{p} ({year})", "b"), (f" — шифрование: {enc}; целостность: {integ}; "
                                               f"аутентификация: {auth}. Статус: {status}.\n", "")]
        parts.append(("Угрозы беспроводных сетей\n", "h"))
        for th in THREATS:
            parts += [(th["name"] + ". ", "b"), (th["desc"] + "\n", ""), ("   Защита: ", "b"),
                      (th["protect"] + "\n\n", "")]
        parts.append(("Методы безопасной передачи данных\n", "h"))
        for m, tech, what in SECURE_TRANSFER_METHODS:
            parts += [(m, "b"), (f" — {tech}. {what}.\n", "")]
        for group, items in RECOMMENDATIONS.items():
            parts.append((f"Рекомендации: {group.lower()}\n", "h"))
            parts += [(f"  • {x}\n", "") for x in items]
        self._set_text(text, parts)

    # ------------------------------------------------------------- действия
    def _run_bg(self, func, done, busy: str) -> None:
        self.status.set(busy)
        self.config(cursor="watch")

        def worker():
            try:
                self.tasks.put((done, func(), None))
            except Exception as exc:  # noqa: BLE001
                self.tasks.put((done, None, exc))

        threading.Thread(target=worker, daemon=True).start()

    def _poll(self) -> None:
        try:
            while True:
                done, result, error = self.tasks.get_nowait()
                self.config(cursor="")
                if error:
                    self.status.set(t("Ошибка."))
                    messagebox.showerror(APP_NAME, str(error))
                else:
                    done(result)
        except queue.Empty:
            pass
        self.after(100, self._poll)

    def scan(self) -> None:
        self.channel_series = None

        def job():
            nets = scan_networks()
            try:
                iface = current_connection()
            except Exception:
                iface = None
            return nets, iface

        def done(res):
            nets, self.own = res
            self._show(nets, demo_mode=False)

        self._run_bg(job, done, t("Сканирование эфира…"))

    def load_demo(self) -> None:
        self.own = None
        self.channel_series = None
        self._show(demo.demo_networks(), demo_mode=True)
        self.checks = [system_checks.check_connection(demo.demo_interface(), vpn_on=False),
                       system_checks.check_vpn(False, [])]
        self._show_checks(self.checks)

    def _show(self, networks, demo_mode: bool) -> None:
        self.is_demo = demo_mode
        self.networks = networks
        self.results = assess_all(networks)
        self.tree.delete(*self.tree.get_children())
        for i, (net, a) in enumerate(self.results):
            self.tree.insert("", "end", iid=str(i), tags=(a.level,), values=(
                t(net.display_ssid), t(a.protocol_name), net.encryption, f"{net.signal}%",
                ", ".join(map(str, net.channels)), ", ".join(net.bands), len(net.aps), a.score, t(a.level_name)))
        s = summary(self.results)
        lv = s["levels"]
        self.summary_var.set(t("Сетей: {total}  ·  критический {c}  ·  высокий {h}  ·  средний {m}  ·  низкий {l}  ·  "
                               "WPA3: {w3}%").format(total=s["total"], c=lv["critical"], h=lv["high"],
                                                     m=lv["medium"], l=lv["low"], w3=s["wpa3_pct"]))
        when = datetime.now().strftime("%H:%M:%S")
        what = t("Загружены демо-данные") if demo_mode else t("Сканирование завершено")
        self.status.set(t("{what} в {when}. Опасных сетей (критический + высокий риск): {pct}%.").format(
            what=what, when=when, pct=s["unsafe_pct"]))
        self._draw_channels()
        if self.results:
            self.tree.selection_set("0")

    def _on_select(self, _event=None) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        net, a = self.results[int(sel[0])]
        parts = [(f"{t(net.display_ssid)}   ", "h"),
                 (t("{protocol} · риск: {level} ({score}/100)\n").format(protocol=t(a.protocol_name),
                                                                         level=t(a.level_name), score=a.score), "b"),
                 (t("Аутентификация: {auth}; шифрование: {enc}; стандарт: {radio}; BSSID: {bssid}\n\n").format(
                     auth=net.auth, enc=net.encryption, radio=", ".join(net.radios),
                     bssid=", ".join(ap.bssid for ap in net.aps)), "")]
        if a.issues:
            parts.append((t("Выявленные проблемы:\n"), "b"))
            parts += [(f"  • {t(x)}\n", "") for x in a.issues]
        parts.append((t("\nРекомендации:\n"), "b"))
        parts += [(f"  • {t(x)}\n", "") for x in a.recommendations]
        self._set_text(self.detail, parts)

    def _sort(self, col: str) -> None:
        rev = self._sort_reverse.get(col, col in ("score", "signal"))
        items = [(self.tree.set(k, col), k) for k in self.tree.get_children("")]

        def key(item):
            v = item[0].rstrip("%").split(",")[0].strip()
            return (0, float(v)) if v.replace(".", "", 1).isdigit() else (1, v.lower())

        items.sort(key=key, reverse=rev)
        for idx, (_, k) in enumerate(items):
            self.tree.move(k, "", idx)
        self._sort_reverse[col] = not rev

    def run_checks(self) -> None:
        self._run_bg(lambda: system_checks.run_all()[0], self._show_checks, t("Проверка компьютера…"))

    def _show_checks(self, checks) -> None:
        self.checks = checks
        tx = self.sys_text
        tx.configure(state="normal")
        tx.delete("1.0", "end")
        for c in checks:
            tx.insert("end", t(c.title) + "   ", "t")
            tx.insert("end", f"[{t(STATUS_LABEL[c.status])}]\n", c.status)
            tx.insert("end", t(c.details) + "\n")
            if c.recommendation:
                tx.insert("end", t("Рекомендация: ") + t(c.recommendation) + "\n")
            tx.insert("end", "\n")
        tx.configure(state="disabled")
        self.status.set(t("Проверка компьютера завершена."))

    def _draw_channels(self) -> None:
        cv = self.canvas
        cv.delete("all")
        if not self.results:
            return
        nets = [n for n, _ in self.results]
        load = channel_load(nets)["2.4"]
        own = self.own
        excl = {own.bssid.lower()} if own and own.bssid else set()
        if self.channel_series and not self.is_demo:
            adv = channel_advice_series(self.channel_series, current=own.channel if own else None, exclude=excl)
        else:
            adv = channel_advice(nets, current=own.channel if own else None, exclude=excl)
        best, weights = adv["best"], adv["weights"]
        w, h = max(cv.winfo_width(), 400), max(cv.winfo_height(), 250)
        base, left = h - 40, 50
        colw = (w - left - 20) / 13
        maxv = max(load.values(), default=1) or 1
        cv.create_text(left, 14, anchor="w", text=t("Количество точек доступа на каналах 2.4 ГГц"),
                       font=("Segoe UI", 11, "bold"))
        cv.create_line(left - 10, base, w - 10, base, fill="#999")
        for i in range(13):
            ch = i + 1
            v = load.get(ch, 0)
            bh = (base - 50) * v / maxv
            x0 = left + i * colw + 6
            color = "#2b8a3e" if ch == best else ("#1c7ed6" if ch in (1, 6, 11) else "#adb5bd")
            cv.create_rectangle(x0, base - bh, x0 + colw - 12, base, fill=color, outline="")
            cv.create_text(x0 + (colw - 12) / 2, base + 14, text=str(ch))
            if v:
                cv.create_text(x0 + (colw - 12) / 2, base - bh - 10, text=str(v), font=("Segoe UI", 10, "bold"))
        if adv["current"] and not adv["significant"]:
            verdict = t("Ваша сеть на канале {cur}: выигрыш от смены канала ({gain}) меньше порога 0,45 — разница в "
                        "пределах шума, менять канал не нужно.").format(cur=adv["current"], gain=adv["gain"])
        elif adv["current"]:
            verdict = t("Ваша сеть на канале {cur}: рекомендуется перейти на канал {best} (выигрыш {gain}).").format(
                cur=adv["current"], best=best, gain=adv["gain"])
        else:
            verdict = t("Наименее загруженный канал — {best} (отрыв от следующего {margin}).").format(
                best=best, margin=adv["margin"])
        basis = (t("по среднему из {n} сканирований").format(n=adv["scans"]) if adv.get("scans")
                 else t("по одному сканированию — для надёжной рекомендации нажмите «Анализ каналов»"))
        weights_txt = ", ".join(t("канал {k} — {v}").format(k=k, v=v) for k, v in weights.items())
        self.channel_info.set(t("Синим отмечены непересекающиеся каналы 1, 6, 11; зелёным — канал {best} ({basis}). "
                                "Индекс помех (собственная точка доступа не учитывается): {weights}. {verdict} Если "
                                "роутер поддерживает 5 ГГц, используйте этот диапазон.").format(
            best=best, basis=basis, weights=weights_txt, verdict=verdict))

    def channel_series_scan(self, count: int = 5) -> None:
        def job():
            scans = [scan_networks() for _ in range(count)]
            try:
                iface = current_connection()
            except Exception:
                iface = None
            return scans, iface

        def done(res):
            scans, self.own = res
            self.channel_series = scans
            self._show(scans[-1], demo_mode=False)
            self.nb.select(2)

        self._run_bg(job, done, t("Серия из {n} сканирований для анализа каналов…").format(n=count))

    def _check_password(self) -> None:
        pw = self.pw_var.get()
        if not pw:
            self.pw_bar["value"] = 0
            self._set_text(self.pw_text, [])
            return
        r = password.analyze(pw)
        self.pw_bar["value"] = min(100, r["bits"] / 90 * 100)
        parts = [(t(r["verdict"]) + "\n", "v"),
                 (t("Длина: {len} · алфавит: {pool} символов · энтропия ≈ {bits} бит\n\n").format(
                     len=r["length"], pool=r["pool"], bits=r["bits"]), ""),
                 (t("Время подбора (WPA2-PSK, офлайн):\n"), "b"),
                 (t("  • одна видеокарта (~2,5 млн паролей/с): {t}\n").format(t=t(r["time_gpu"])), ""),
                 (t("  • ферма из 8 видеокарт (~20 млн/с): {t}\n\n").format(t=t(r["time_cluster"])), ""),
                 (t("Замечания:\n"), "b")]
        parts += [(f"  • {t(n)}\n", "") for n in r["notes"]]
        parts.append((t("\nВ WPA3-SAE офлайн-перебор невозможен: каждая попытка требует обмена с точкой доступа."), ""))
        parts.append((t("\nОценка приблизительная («грубый ориентир»): сверка с zxcvbn показала частичное совпадение."),
                      ""))
        self._set_text(self.pw_text, parts)
        self.pw_text.tag_configure("v", foreground=r["color"])

    # ------------------------------------------------------------- экспорт
    def _need_results(self) -> bool:
        if not self.results:
            messagebox.showinfo(APP_NAME, t("Сначала выполните сканирование или загрузите демо-данные."))
            return False
        return True

    def export_html(self) -> None:
        if not self._need_results():
            return
        name = f"wifi_report_{datetime.now():%Y%m%d_%H%M%S}{'_demo' if self.is_demo else ''}.html"
        path = report.save_html(REPORTS_DIR / name, self.results, self.checks or None,
                                hide_mac=self.hide_mac.get(), demo=self.is_demo, own=self.own)
        report.save_json(path.with_suffix(".json"), self.results)
        self.status.set(t("Отчёт сохранён: {p}").format(p=path))
        webbrowser.open(path.as_uri())

    def export_csv(self) -> None:
        if not self._need_results():
            return
        path = report.save_csv(REPORTS_DIR / f"wifi_networks_{datetime.now():%Y%m%d_%H%M%S}.csv",
                               self.results, hide_mac=self.hide_mac.get())
        self.status.set(t("CSV сохранён: {p}").format(p=path))
        messagebox.showinfo(APP_NAME, t("Таблица сохранена:\n{p}").format(p=path))

    @staticmethod
    def _set_text(widget: tk.Text, parts) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        for text, tag in parts:
            widget.insert("end", text, tag or ())
        widget.configure(state="disabled")


def main() -> None:
    try:
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # чёткий шрифт на экранах с масштабированием
    except Exception:
        pass
    App().mainloop()
