"""Tkinter desktop dashboard for suspicious login analysis."""
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from src.data_processing.loader import load_logs
from src.algorithms.searching import linear_search
from src.analysis_service import analyse_records
from src.reporting.report_generator import export_report


class SuspiciousLoginApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Suspicious Login Detection System")
        # Start with enough vertical space for the event table while keeping
        # the window within the available display area.
        screen_width = self.root.winfo_screenwidth()
        screen_height = self.root.winfo_screenheight()
        width = min(1360, max(1120, screen_width - 80))
        height = min(900, max(760, screen_height - 120))
        self.root.geometry(f"{width}x{height}")
        self.root.minsize(min(1120, width), min(760, height))

        self.records = []
        self.rejected_rows = []
        self.analysis = None
        self.dataset_path = tk.StringVar(value="No dataset loaded")
        self.search_type = tk.StringVar(value="IP address")
        self.search_value = tk.StringVar()

        self._configure_style()
        self._build_interface()

    def _configure_style(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        # Near-white surfaces with soft grey-blue borders and restrained navy text.
        # Accent colour is intentionally subtle; the dashboard remains an
        # operational tool rather than a decorative interface.
        bg = "#FAFBFD"
        surface = "#FFFFFF"
        border = "#E3E8EF"
        text = "#263445"
        muted = "#718096"
        heading_bg = "#F3F6FA"
        selected_bg = "#E8F0FA"

        self.root.configure(bg=bg)

        style.configure(".", font=("Segoe UI", 9), foreground=text)
        style.configure("TFrame", background=bg)
        style.configure("TLabelframe", background=bg, bordercolor=border,
                        relief="solid", borderwidth=1)
        style.configure("TLabelframe.Label", background=bg,
                        foreground=text, font=("Segoe UI", 10, "bold"))
        style.configure("TLabel", background=bg, foreground=text,
                        font=("Segoe UI", 9))
        style.configure("Header.TLabel", background=bg,
                        font=("Segoe UI", 19, "bold"), foreground="#1D2B3D")
        style.configure("Subheader.TLabel", background=bg, foreground=muted)
        style.configure("Card.TFrame", background=surface, relief="solid",
                        bordercolor=border, borderwidth=1)
        style.configure("CardTitle.TLabel", background=surface,
                        foreground=muted, font=("Segoe UI", 9))
        style.configure("CardValue.TLabel", background=surface,
                        foreground="#1D2B3D", font=("Segoe UI", 19, "bold"))

        style.configure("TButton", background=surface, foreground=text,
                        bordercolor=border, lightcolor=border, darkcolor=border,
                        padding=(11, 6), relief="solid")
        style.map("TButton",
                  background=[("active", "#F2F6FA"), ("pressed", "#EAF0F6")],
                  foreground=[("disabled", "#A0AAB8")],
                  relief=[("pressed", "flat"), ("!pressed", "solid")])

        style.configure("TEntry", fieldbackground=surface,
                        background=surface, foreground=text,
                        bordercolor=border, lightcolor=border,
                        darkcolor=border, padding=5)
        style.configure("TCombobox", fieldbackground=surface,
                        background=surface, foreground=text,
                        bordercolor=border, arrowcolor=muted, padding=5)
        style.map("TCombobox",
                  fieldbackground=[("readonly", surface)],
                  selectbackground=[("readonly", selected_bg)],
                  selectforeground=[("readonly", text)])

        style.configure("Treeview", rowheight=27, font=("Segoe UI", 9),
                        background=surface, fieldbackground=surface,
                        foreground=text, bordercolor=border,
                        lightcolor=border, darkcolor=border)
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"),
                        background=heading_bg, foreground="#344256",
                        relief="flat", bordercolor=border, padding=(7, 6))
        style.map("Treeview",
                  background=[("selected", selected_bg)],
                  foreground=[("selected", "#1D2B3D")])
        style.map("Treeview.Heading",
                  background=[("active", "#EAF0F6")])

    def _build_interface(self):
        outer = ttk.Frame(self.root, padding=(18, 14))
        outer.pack(fill="both", expand=True)

        header = ttk.Frame(outer)
        header.pack(fill="x", pady=(0, 12))
        ttk.Label(header, text="SUSPICIOUS LOGIN DETECTION SYSTEM",
                  style="Header.TLabel").pack(anchor="w")
        ttk.Label(header, text="Offline CSV analysis  •  Rule-based security indicators",
                  style="Subheader.TLabel").pack(anchor="w", pady=(3, 0))

        file_frame = ttk.LabelFrame(outer, text="Dataset", padding=9)
        file_frame.pack(fill="x", pady=(0, 9))
        ttk.Label(file_frame, textvariable=self.dataset_path,
                  wraplength=980).pack(side="left", fill="x", expand=True)
        ttk.Button(file_frame, text="Load CSV",
                   command=self.load_dataset).pack(side="right", padx=(8, 0))

        actions = ttk.Frame(outer)
        actions.pack(fill="x", pady=(0, 10))
        ttk.Button(actions, text="Run Analysis",
                   command=self.run_analysis).pack(side="left", padx=(0, 7))
        ttk.Button(actions, text="Export Report",
                   command=self.export).pack(side="left", padx=7)
        ttk.Button(actions, text="Show Rejected Rows",
                   command=self.show_rejected).pack(side="left", padx=7)

        # Four compact KPI cards keep the main findings visible.
        cards = ttk.Frame(outer)
        cards.pack(fill="x", pady=(0, 10))
        self.kpi_values = {}
        for key, title in (
            ("records", "LOGIN RECORDS"),
            ("ips", "UNIQUE IP ADDRESSES"),
            ("global", "GLOBAL ALERTS"),
            ("temporal", "10-MINUTE ALERTS"),
        ):
            card = ttk.Frame(cards, style="Card.TFrame", padding=(12, 9))
            card.pack(side="left", fill="x", expand=True, padx=(0, 8))
            ttk.Label(card, text=title, style="CardTitle.TLabel").pack(anchor="w")
            value = ttk.Label(card, text="—", style="CardValue.TLabel")
            value.pack(anchor="w", pady=(3, 0))
            self.kpi_values[key] = value

        # Ranking panel.
        ranking_frame = ttk.LabelFrame(outer, text="Top suspicious IP addresses",
                                       padding=8)
        ranking_frame.pack(fill="x", pady=(0, 10))
        ranking_columns = ("rank", "ip", "failures", "global", "temporal")
        # Keep this summary compact; the detailed event table gets priority.
        self.ranking_table = ttk.Treeview(
            ranking_frame, columns=ranking_columns, show="headings", height=3
        )
        ranking_headings = {
            "rank": "#", "ip": "IP Address", "failures": "Failed Attempts",
            "global": "Global Rule", "temporal": "10-Minute Rule"
        }
        ranking_widths = {"rank": 45, "ip": 220, "failures": 150,
                          "global": 150, "temporal": 170}
        for col in ranking_columns:
            self.ranking_table.heading(col, text=ranking_headings[col])
            self.ranking_table.column(col, width=ranking_widths[col],
                                      anchor="center" if col != "ip" else "w")
        self.ranking_table.pack(fill="x")

        # Search and event log.
        search_frame = ttk.LabelFrame(outer, text="Search login records", padding=8)
        search_frame.pack(fill="x", pady=(0, 8))
        ttk.Combobox(search_frame, textvariable=self.search_type,
                     values=["IP address", "Username"], state="readonly",
                     width=15).pack(side="left", padx=(0, 8))
        ttk.Entry(search_frame, textvariable=self.search_value,
                  width=32).pack(side="left", padx=4, fill="x", expand=True)
        ttk.Button(search_frame, text="Search",
                   command=self.search).pack(side="left", padx=6)
        ttk.Button(search_frame, text="Show All Records",
                   command=self.show_all_records).pack(side="left", padx=6)

        records_frame = ttk.LabelFrame(outer, text="Login event records", padding=7)
        records_frame.pack(fill="both", expand=True)
        columns = ("timestamp", "username", "ip", "status", "failures", "detection")
        self.table = ttk.Treeview(records_frame, columns=columns,
                                  show="headings", height=16)
        headings = {
            "timestamp": "Timestamp", "username": "Username",
            "ip": "IP Address", "status": "Login Result",
            "failures": "Global Failures", "detection": "Detection"
        }
        widths = {"timestamp": 165, "username": 125, "ip": 145,
                  "status": 110, "failures": 115, "detection": 230}
        for col in columns:
            self.table.heading(col, text=headings[col])
            self.table.column(col, width=widths[col], anchor="w")

        scrollbar_y = ttk.Scrollbar(records_frame, orient="vertical",
                                    command=self.table.yview)
        scrollbar_x = ttk.Scrollbar(records_frame, orient="horizontal",
                                    command=self.table.xview)
        self.table.configure(yscrollcommand=scrollbar_y.set,
                             xscrollcommand=scrollbar_x.set)
        self.table.grid(row=0, column=0, sticky="nsew")
        scrollbar_y.grid(row=0, column=1, sticky="ns")
        scrollbar_x.grid(row=1, column=0, sticky="ew")
        records_frame.rowconfigure(0, weight=1)
        records_frame.columnconfigure(0, weight=1)

        ttk.Label(outer,
                  text="Security indicators support investigation; they do not prove an attack.",
                  style="Subheader.TLabel").pack(anchor="w", pady=(8, 0))

        self._set_kpis(None)

    def _set_kpis(self, analysis):
        if analysis is None:
            values = {"records": len(self.records), "ips": "—",
                      "global": "—", "temporal": "—"}
        else:
            values = {
                "records": len(self.records),
                "ips": len(analysis["counts"]),
                "global": len(analysis["ranked"]),
                "temporal": len(analysis["temporal"]),
            }
        for key, value in values.items():
            self.kpi_values[key].configure(text=f"{value:,}" if isinstance(value, int) else value)

    def load_dataset(self):
        path = filedialog.askopenfilename(
            title="Select login CSV",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")]
        )
        if not path:
            return
        try:
            result = load_logs(path)
        except Exception as error:
            messagebox.showerror("Load error", str(error))
            return

        self.records = result.records
        self.rejected_rows = result.rejected_rows
        self.analysis = None
        self.dataset_path.set(path)
        self._clear_table()
        self._clear_ranking()
        self._set_kpis(None)
        if not self.records:
            messagebox.showwarning(
                "No valid records",
                "The file was opened, but no valid login records were found."
            )

    def run_analysis(self):
        if not self.records:
            messagebox.showwarning("Dataset required", "Load a valid CSV first.")
            return

        self.analysis = analyse_records(self.records)
        self._set_kpis(self.analysis)
        self._populate_ranking()
        self.show_all_records()

    def _populate_ranking(self):
        self._clear_ranking()
        if not self.analysis:
            return
        temporal_ips = self.analysis["temporal"]
        for rank, (ip, failures) in enumerate(self.analysis["top"], start=1):
            self.ranking_table.insert(
                "", "end",
                values=(
                    rank, ip, failures, "Triggered",
                    "Triggered" if ip in temporal_ips else "—"
                )
            )

    def show_all_records(self):
        if not self.records:
            return
        if not self.analysis:
            self._clear_table()
            for record in sorted(self.records, key=lambda item: item.timestamp):
                self._insert_record(record, None, "Not analysed")
            return
        self._display_records(self.analysis["chronological"])

    def _display_records(self, records):
        self._clear_table()
        global_ips = {ip for ip, _ in self.analysis["ranked"]}
        temporal_ips = set(self.analysis["temporal"])
        for record in records:
            labels = []
            if record.ip_address in global_ips:
                labels.append("Global threshold")
            if record.ip_address in temporal_ips:
                labels.append("10-minute window")
            self._insert_record(
                record, self.analysis["counts"].get(record.ip_address, 0),
                ", ".join(labels) if labels else "—"
            )

    def _insert_record(self, record, failures, detection):
        self.table.insert(
            "", "end",
            values=(
                record.timestamp.isoformat(sep=" "),
                record.username, record.ip_address, record.status,
                failures, detection
            )
        )

    def search(self):
        if not self.records:
            messagebox.showwarning("Dataset required", "Load a CSV first.")
            return
        value = self.search_value.get().strip()
        if not value:
            messagebox.showinfo("Search", "Enter an IP address or username.")
            return
        field = "ip_address" if self.search_type.get() == "IP address" else "username"
        matches = linear_search(self.records, field, value)
        if self.analysis:
            self._display_records(matches)
        else:
            self._clear_table()
            for record in sorted(matches, key=lambda item: item.timestamp):
                self._insert_record(record, "Not analysed", "Search match")
        if not matches:
            self.summary_message("No matching login records found.")
        else:
            self.summary_message(f"Search returned {len(matches):,} matching record(s).")

    def summary_message(self, message):
        self.root.title(f"Suspicious Login Detection System — {message}")

    def export(self):
        if not self.analysis:
            messagebox.showwarning("Analysis required", "Run analysis first.")
            return
        path = filedialog.asksaveasfilename(
            title="Save security report", defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")]
        )
        if not path:
            return
        try:
            export_report(path, self.analysis["ranked"], self.analysis["temporal"])
        except OSError as error:
            messagebox.showerror("Export error", str(error))
            return
        messagebox.showinfo("Export complete", f"Report saved to:\n{path}")

    def show_rejected(self):
        if not self.rejected_rows:
            messagebox.showinfo("Validation", "No rejected rows to display.")
            return
        window = tk.Toplevel(self.root)
        window.title("Rejected CSV Rows")
        window.geometry("760x420")
        text = tk.Text(window, wrap="word")
        text.pack(fill="both", expand=True, padx=10, pady=10)
        text.insert("1.0", "\n".join(self.rejected_rows))
        text.configure(state="disabled")

    def _clear_table(self):
        for item in self.table.get_children():
            self.table.delete(item)

    def _clear_ranking(self):
        for item in self.ranking_table.get_children():
            self.ranking_table.delete(item)


def launch():
    root = tk.Tk()
    SuspiciousLoginApp(root)
    root.mainloop()
