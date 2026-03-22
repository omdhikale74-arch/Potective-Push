"""
Protective Push — Enterprise Security Platform
Desktop Application v2.0
Requires: pip install customtkinter psutil requests
"""

import customtkinter as ctk
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import threading
import socket
import platform
import os
import re
import json
import time
import subprocess
from pathlib import Path
from datetime import datetime

try:
    import psutil
    PSUTIL = True
except ImportError:
    PSUTIL = False

try:
    import requests
    REQUESTS = True
except ImportError:
    REQUESTS = False

# ── Theme ────────────────────────────────────────────────────────────────
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

BG       = "#04060f"
BG2      = "#070b14"
BG3      = "#0d1117"
BORDER   = "#0f2040"
ACCENT   = "#0ea5e9"
ACCENT2  = "#2563eb"
TEXT     = "#e2e8f0"
TEXT2    = "#94a3b8"
TEXT3    = "#475569"
RED      = "#ef4444"
ORANGE   = "#f97316"
YELLOW   = "#eab308"
GREEN    = "#22c55e"
CYAN     = "#06b6d4"
PURPLE   = "#a855f7"

FONT_TITLE  = ("Segoe UI", 22, "bold")
FONT_HEAD   = ("Segoe UI", 13, "bold")
FONT_BODY   = ("Segoe UI", 12)
FONT_SMALL  = ("Segoe UI", 10)
FONT_MONO   = ("Consolas", 11)
FONT_MONO_S = ("Consolas", 10)

# ── Patterns ─────────────────────────────────────────────────────────────
SECRET_PATTERNS = [
    ("aws_access_key",    "CRITICAL", r"AKIA[0-9A-Z]{16}",                                         "AWS Access Key ID"),
    ("aws_secret_key",    "CRITICAL", r"(?i)aws_secret.*[=:]\s*['\"]?[A-Za-z0-9/+=]{40}",         "AWS Secret Key"),
    ("github_token",      "CRITICAL", r"ghp_[A-Za-z0-9]{36}",                                     "GitHub Token"),
    ("google_api_key",    "HIGH",     r"AIza[0-9A-Za-z\-_]{35}",                                  "Google API Key"),
    ("stripe_key",        "CRITICAL", r"sk_live_[0-9a-zA-Z]{24}",                                 "Stripe Live Key"),
    ("generic_password",  "HIGH",     r'(?i)(password|passwd|pwd)\s*[=:]\s*[\'"][^\'"]{6,}[\'"]', "Hardcoded Password"),
    ("generic_secret",    "HIGH",     r'(?i)(secret|api_key|apikey|token)\s*[=:]\s*[\'"][^\'"]{8,}[\'"]', "Generic Secret"),
    ("private_key_pem",   "CRITICAL", r"-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----",        "PEM Private Key"),
    ("database_url",      "CRITICAL", r"(?i)(postgres|mysql|mongodb|redis)://[^\s:]+:[^\s@]+@",   "Database Credentials"),
    ("jwt_token",         "HIGH",     r"eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.",                  "JWT Token"),
]

VULN_PATTERNS = [
    ("sql_injection",     "CRITICAL", r'(?i)(execute|query|cursor\.execute)\s*\(\s*[\'"].*SELECT.*[\'\"]\s*\+', "SQL Injection", "CWE-89"),
    ("command_injection", "CRITICAL", r'(?i)(os\.system|subprocess\.call|subprocess\.run)\s*\(.*\+',          "Command Injection", "CWE-78"),
    ("eval_usage",        "HIGH",     r'(?<![a-zA-Z])eval\s*\(',                                              "Dangerous eval()", "CWE-95"),
    ("pickle_load",       "HIGH",     r'pickle\.loads?\s*\(',                                                 "Insecure Pickle", "CWE-502"),
    ("yaml_unsafe",       "HIGH",     r'yaml\.load\s*\(',                                                     "Unsafe YAML Load", "CWE-502"),
    ("weak_md5",          "MEDIUM",   r'(?i)(hashlib\.md5|MD5\.new)',                                         "Weak Hash (MD5)", "CWE-327"),
    ("weak_sha1",         "MEDIUM",   r'(?i)hashlib\.sha1',                                                   "Weak Hash (SHA1)", "CWE-327"),
    ("debug_mode",        "MEDIUM",   r'(?i)(DEBUG\s*=\s*True|app\.run.*debug\s*=\s*True)',                   "Debug Mode On", "CWE-489"),
    ("insecure_random",   "MEDIUM",   r'(?i)random\.(random|randint|choice)\s*\(',                            "Insecure Random", "CWE-338"),
    ("xxe_etree",         "HIGH",     r'xml\.etree\.ElementTree\.parse',                                      "XXE Vulnerability", "CWE-611"),
]

MALWARE_PATTERNS = [
    r'(?i)base64\.b64decode\(.*exec\(',
    r'(?i)subprocess.*shell\s*=\s*True.*input',
    r'(?i)eval\(base64',
    r'(?i)exec\(compile\(',
    r'(?i)reverse.?shell',
    r'(?i)bind.?shell',
    r'chr\(\d+\)\s*\+\s*chr\(\d+\)',
]

PORT_SERVICES = {
    21:"FTP", 22:"SSH", 23:"Telnet", 25:"SMTP", 53:"DNS",
    80:"HTTP", 110:"POP3", 135:"RPC", 139:"NetBIOS", 143:"IMAP",
    443:"HTTPS", 445:"SMB", 3306:"MySQL", 3389:"RDP",
    5432:"PostgreSQL", 5900:"VNC", 6379:"Redis", 8080:"HTTP-Alt",
    8443:"HTTPS-Alt", 27017:"MongoDB",
}
RISKY_PORTS = {21,23,135,139,445,3389,5900}

SUSPICIOUS_PROCS = ["nmap","masscan","netcat","nc","mimikatz","msfconsole",
                    "meterpreter","xmrig","minerd","coinminer","keylogger",
                    "wireshark","tcpdump","aircrack","hashcat"]

NET_HOSTS = [
    ("google.com",    "Google"),
    ("cloudflare.com","Cloudflare"),
    ("github.com",    "GitHub"),
    ("8.8.8.8",       "Google DNS"),
    ("1.1.1.1",       "CF DNS"),
    ("microsoft.com", "Microsoft"),
]


# ══════════════════════════════════════════════════════════════════════
#  HELPER FUNCTIONS
# ══════════════════════════════════════════════════════════════════════

def scan_port(host, port, timeout=0.5):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        r = s.connect_ex((host, port))
        s.close()
        return r == 0
    except:
        return False

def check_host(host, timeout=2):
    try:
        start = time.time()
        socket.setdefaulttimeout(timeout)
        socket.gethostbyname(host)
        return True, round((time.time()-start)*1000, 1)
    except:
        return False, None

def scan_file_for_secrets(path):
    findings = []
    try:
        content = Path(path).read_text(encoding="utf-8", errors="replace")
        for line_num, line in enumerate(content.splitlines(), 1):
            for rule_id, sev, pat, name in SECRET_PATTERNS:
                if re.search(pat, line):
                    findings.append({"type":"SECRET","rule":rule_id,"name":name,"severity":sev,
                                     "file":path,"line":line_num,"content":line.strip()[:100]})
    except:
        pass
    return findings

def scan_file_for_vulns(path):
    findings = []
    try:
        content = Path(path).read_text(encoding="utf-8", errors="replace")
        for line_num, line in enumerate(content.splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("//"):
                continue
            for rule_id, sev, pat, name, cwe in VULN_PATTERNS:
                if re.search(pat, line):
                    findings.append({"type":"VULN","rule":rule_id,"name":name,"severity":sev,
                                     "cwe":cwe,"file":path,"line":line_num,"content":line.strip()[:100]})
    except:
        pass
    return findings

def scan_file_for_malware(path):
    findings = []
    try:
        content = Path(path).read_text(encoding="utf-8", errors="replace")
        for line_num, line in enumerate(content.splitlines(), 1):
            for pat in MALWARE_PATTERNS:
                if re.search(pat, line):
                    findings.append({"type":"MALWARE","name":"Malware Pattern","severity":"CRITICAL",
                                     "file":path,"line":line_num,"content":line.strip()[:100]})
                    break
    except:
        pass
    return findings

SEV_COLOR = {"CRITICAL": RED, "HIGH": ORANGE, "MEDIUM": YELLOW, "LOW": CYAN}
SEV_ORDER = {"CRITICAL":0, "HIGH":1, "MEDIUM":2, "LOW":3}


# ══════════════════════════════════════════════════════════════════════
#  MAIN APPLICATION WINDOW
# ══════════════════════════════════════════════════════════════════════

class ProtectivePushApp(ctk.CTk):

    def __init__(self):
        super().__init__()

        self.title("Protective Push — Enterprise Security Platform v2.0")
        self.geometry("1280x820")
        self.minsize(1100, 700)
        self.configure(fg_color=BG)

        try:
            self.iconbitmap(default="")
        except:
            pass

        self._build_navbar()
        self._build_main()
        self._start_live_stats()

    # ── Navbar ──────────────────────────────────────────────────────
    def _build_navbar(self):
        nav = ctk.CTkFrame(self, fg_color=BG2, height=58, corner_radius=0)
        nav.pack(fill="x", side="top")
        nav.pack_propagate(False)

        left = ctk.CTkFrame(nav, fg_color="transparent")
        left.pack(side="left", padx=20, pady=8)

        shield = ctk.CTkLabel(left, text="🛡", font=("Segoe UI Emoji", 24),
                               fg_color=ACCENT2, width=40, height=40,
                               corner_radius=10, text_color="white")
        shield.pack(side="left", padx=(0, 10))

        title_frame = ctk.CTkFrame(left, fg_color="transparent")
        title_frame.pack(side="left")
        ctk.CTkLabel(title_frame, text="Protective Push",
                     font=("Segoe UI", 16, "bold"), text_color=TEXT).pack(anchor="w")
        ctk.CTkLabel(title_frame, text="ENTERPRISE SECURITY PLATFORM",
                     font=("Segoe UI", 8), text_color=TEXT3).pack(anchor="w")

        right = ctk.CTkFrame(nav, fg_color="transparent")
        right.pack(side="right", padx=20)

        self.lbl_time = ctk.CTkLabel(right, text="", font=FONT_SMALL,
                                      fg_color=BORDER, corner_radius=10,
                                      text_color=ACCENT, padx=10, pady=4)
        self.lbl_time.pack(side="right", padx=4)

        ctk.CTkLabel(right, text="v2.0 ENTERPRISE", font=("Segoe UI", 9, "bold"),
                     fg_color="#0c1d36", corner_radius=10,
                     text_color=ACCENT, padx=10, pady=4).pack(side="right", padx=4)

        ctk.CTkLabel(right, text="● ACTIVE", font=("Segoe UI", 9, "bold"),
                     fg_color="#0a2010", corner_radius=10,
                     text_color=GREEN, padx=10, pady=4).pack(side="right", padx=4)

        self._tick_clock()

    def _tick_clock(self):
        self.lbl_time.configure(text=datetime.now().strftime("⏱  %H:%M:%S"))
        self.after(1000, self._tick_clock)

    # ── Main layout ─────────────────────────────────────────────────
    def _build_main(self):
        main = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        main.pack(fill="both", expand=True)

        # Sidebar
        self.sidebar = ctk.CTkFrame(main, fg_color=BG2, width=200, corner_radius=0)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        # Content area
        self.content = ctk.CTkFrame(main, fg_color=BG, corner_radius=0)
        self.content.pack(side="left", fill="both", expand=True)

        self._build_sidebar()
        self._build_pages()
        self._show_page("system")

    # ── Sidebar ─────────────────────────────────────────────────────
    def _build_sidebar(self):
        sb = self.sidebar

        ctk.CTkLabel(sb, text="NAVIGATION", font=("Segoe UI", 9, "bold"),
                     text_color=TEXT3).pack(anchor="w", padx=16, pady=(18,6))

        self._nav_btns = {}
        nav_items = [
            ("system",   "🖥   System Info"),
            ("ports",    "🔌  Port Scanner"),
            ("network",  "🌐  Network"),
            ("procs",    "⚙️   Processes"),
            ("scanner",  "🔍  Code Scanner"),
            ("report",   "📋  Report"),
        ]

        for key, label in nav_items:
            btn = ctk.CTkButton(
                sb, text=label, anchor="w",
                font=("Segoe UI", 12),
                fg_color="transparent", hover_color=BORDER,
                text_color=TEXT2, height=40, corner_radius=8,
                command=lambda k=key: self._show_page(k)
            )
            btn.pack(fill="x", padx=10, pady=2)
            self._nav_btns[key] = btn

        # Live stats box
        ctk.CTkLabel(sb, text="LIVE STATS", font=("Segoe UI", 9, "bold"),
                     text_color=TEXT3).pack(anchor="w", padx=16, pady=(24,6))

        stats_frame = ctk.CTkFrame(sb, fg_color=BG3, corner_radius=10)
        stats_frame.pack(fill="x", padx=10, pady=(0,4))

        self.lbl_cpu = ctk.CTkLabel(stats_frame, text="CPU:  ---%",
                                     font=FONT_MONO_S, text_color=ACCENT)
        self.lbl_cpu.pack(anchor="w", padx=12, pady=(10,2))

        self.lbl_ram = ctk.CTkLabel(stats_frame, text="RAM:  ---%",
                                     font=FONT_MONO_S, text_color=GREEN)
        self.lbl_ram.pack(anchor="w", padx=12, pady=2)

        self.lbl_disk = ctk.CTkLabel(stats_frame, text="DISK: ---%",
                                      font=FONT_MONO_S, text_color=YELLOW)
        self.lbl_disk.pack(anchor="w", padx=12, pady=(2,10))

        # Rules count
        ctk.CTkLabel(sb, text="RULES LOADED", font=("Segoe UI", 9, "bold"),
                     text_color=TEXT3).pack(anchor="w", padx=16, pady=(16,6))

        rules_frame = ctk.CTkFrame(sb, fg_color=BG3, corner_radius=10)
        rules_frame.pack(fill="x", padx=10, pady=(0,4))

        for label, val in [
            (f"Secrets:     {len(SECRET_PATTERNS)}", CYAN),
            (f"Vulns:       {len(VULN_PATTERNS)}",   ORANGE),
            (f"Malware:     {len(MALWARE_PATTERNS)}", RED),
            (f"Total:       {len(SECRET_PATTERNS)+len(VULN_PATTERNS)+len(MALWARE_PATTERNS)}", TEXT),
        ]:
            ctk.CTkLabel(rules_frame, text=label, font=FONT_MONO_S,
                         text_color=val).pack(anchor="w", padx=12, pady=3)

        ctk.CTkLabel(rules_frame, text="", height=4).pack()

    def _show_page(self, key):
        for k, btn in self._nav_btns.items():
            if k == key:
                btn.configure(fg_color=BORDER, text_color=TEXT)
            else:
                btn.configure(fg_color="transparent", text_color=TEXT2)

        for frame in self._pages.values():
            frame.pack_forget()
        self._pages[key].pack(fill="both", expand=True)

    # ── Pages ────────────────────────────────────────────────────────
    def _build_pages(self):
        self._pages = {}
        self._pages["system"]  = self._page_system()
        self._pages["ports"]   = self._page_ports()
        self._pages["network"] = self._page_network()
        self._pages["procs"]   = self._page_procs()
        self._pages["scanner"] = self._page_scanner()
        self._pages["report"]  = self._page_report()

    # ── Shared widgets ───────────────────────────────────────────────
    def _page_frame(self):
        f = ctk.CTkScrollableFrame(self.content, fg_color=BG, corner_radius=0,
                                    scrollbar_button_color=BG3,
                                    scrollbar_button_hover_color=BORDER)
        return f

    def _section_title(self, parent, icon, title):
        row = ctk.CTkFrame(parent, fg_color="transparent", height=36)
        row.pack(fill="x", pady=(20,10))
        ctk.CTkLabel(row, text=f"{icon}  {title}",
                     font=("Segoe UI", 11, "bold"),
                     text_color=ACCENT).pack(side="left", padx=2)
        sep = ctk.CTkFrame(row, fg_color=BORDER, height=1)
        sep.pack(side="left", fill="x", expand=True, padx=10, pady=2)

    def _kpi_row(self, parent, items):
        """items = list of (label, value, color)"""
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", pady=(0,14))
        for label, value, color in items:
            card = ctk.CTkFrame(row, fg_color=BG2, corner_radius=12)
            card.pack(side="left", expand=True, fill="x", padx=4)
            ctk.CTkLabel(card, text=label, font=("Segoe UI", 9, "bold"),
                         text_color=TEXT3).pack(anchor="w", padx=14, pady=(12,2))
            ctk.CTkLabel(card, text=str(value), font=("Consolas", 22, "bold"),
                         text_color=color).pack(anchor="w", padx=14, pady=(0,12))

    def _info_table(self, parent, rows):
        """rows = list of (key, value)"""
        tbl = ctk.CTkFrame(parent, fg_color=BG2, corner_radius=12)
        tbl.pack(fill="x", pady=(0,14))
        for i, (k, v) in enumerate(rows):
            row_bg = BG2 if i % 2 == 0 else BG3
            r = ctk.CTkFrame(tbl, fg_color=row_bg, corner_radius=0, height=34)
            r.pack(fill="x")
            r.pack_propagate(False)
            ctk.CTkLabel(r, text=k, font=("Segoe UI", 11),
                         text_color=TEXT3, width=200, anchor="w").pack(side="left", padx=16)
            ctk.CTkLabel(r, text=str(v), font=FONT_MONO_S,
                         text_color=TEXT, anchor="w").pack(side="left", padx=4)

    def _status_banner(self, parent, style, icon, title, subtitle):
        """style: safe | warn | danger"""
        colors = {
            "safe":   (GREEN,  "#0a2010", "#0d3018"),
            "warn":   (YELLOW, "#1a1500", "#2a2200"),
            "danger": (RED,    "#1a0505", "#2d0808"),
        }
        tc, bg_light, bg_dark = colors.get(style, colors["warn"])
        f = ctk.CTkFrame(parent, fg_color=bg_dark, corner_radius=10)
        f.pack(fill="x", pady=(0,14))
        ctk.CTkLabel(f, text=icon, font=("Segoe UI Emoji", 18)).pack(side="left", padx=14, pady=14)
        inner = ctk.CTkFrame(f, fg_color="transparent")
        inner.pack(side="left", pady=10)
        ctk.CTkLabel(inner, text=title, font=("Segoe UI", 13, "bold"),
                     text_color=tc, anchor="w").pack(anchor="w")
        ctk.CTkLabel(inner, text=subtitle, font=("Segoe UI", 11),
                     text_color=TEXT2, anchor="w").pack(anchor="w")

    # ════════════════════════════════════════════════════════════════
    # PAGE: SYSTEM INFO
    # ════════════════════════════════════════════════════════════════
    def _page_system(self):
        page = self._page_frame()
        pad  = ctk.CTkFrame(page, fg_color="transparent")
        pad.pack(fill="both", expand=True, padx=24, pady=8)

        self._section_title(pad, "🖥", "System Overview")

        if not PSUTIL:
            self._status_banner(pad, "danger", "⚠",
                "psutil not installed",
                "Run:  pip install psutil  then restart the app.")
            return page

        # KPI row — will be filled on load
        self.sys_kpi_frame = ctk.CTkFrame(pad, fg_color="transparent")
        self.sys_kpi_frame.pack(fill="x")

        col1, col2 = ctk.CTkFrame(pad, fg_color="transparent"), \
                     ctk.CTkFrame(pad, fg_color="transparent")
        row = ctk.CTkFrame(pad, fg_color="transparent")
        row.pack(fill="both", expand=True)
        col1.pack(in_=row, side="left", fill="both", expand=True, padx=(0,8))
        col2.pack(in_=row, side="left", fill="both", expand=True, padx=(8,0))

        self._section_title(col1, "⚙", "System Details")
        self.sys_info_frame = ctk.CTkFrame(col1, fg_color="transparent")
        self.sys_info_frame.pack(fill="x")

        self._section_title(col2, "💾", "Disk & Network I/O")
        self.sys_disk_frame = ctk.CTkFrame(col2, fg_color="transparent")
        self.sys_disk_frame.pack(fill="x")

        refresh_btn = ctk.CTkButton(pad, text="🔄  Refresh", width=120,
                                     fg_color=ACCENT2, hover_color=ACCENT,
                                     command=self._refresh_system)
        refresh_btn.pack(anchor="e", pady=8)

        self._refresh_system()
        return page

    def _refresh_system(self):
        if not PSUTIL:
            return

        for w in self.sys_kpi_frame.winfo_children():
            w.destroy()
        for w in self.sys_info_frame.winfo_children():
            w.destroy()
        for w in self.sys_disk_frame.winfo_children():
            w.destroy()

        cpu  = psutil.cpu_percent(interval=0.3)
        ram  = psutil.virtual_memory()
        boot = datetime.fromtimestamp(psutil.boot_time()).strftime("%Y-%m-%d %H:%M")

        cpu_c  = GREEN if cpu < 60  else ORANGE if cpu < 85  else RED
        ram_c  = GREEN if ram.percent < 60 else ORANGE if ram.percent < 85 else RED

        self._kpi_row(self.sys_kpi_frame, [
            ("CPU USAGE",   f"{cpu}%",                   cpu_c),
            ("RAM USAGE",   f"{ram.percent}%",           ram_c),
            ("RAM TOTAL",   f"{round(ram.total/1e9,1)}G", ACCENT),
            ("CPU CORES",   os.cpu_count() or "N/A",    PURPLE),
            ("LAST BOOT",   boot[:10],                   TEXT2),
        ])

        try:
            net_io = psutil.net_if_addrs()
            ip = "N/A"
            for iface, addrs in net_io.items():
                for addr in addrs:
                    if addr.family == socket.AF_INET and addr.address != "127.0.0.1":
                        ip = addr.address; break
        except:
            ip = "N/A"

        self._info_table(self.sys_info_frame, [
            ("Hostname",      platform.node()),
            ("OS",            f"{platform.system()} {platform.release()}"),
            ("Architecture",  platform.machine()),
            ("Processor",     (platform.processor() or "N/A")[:44]),
            ("Python",        platform.python_version()),
            ("IP Address",    ip),
            ("CPU Cores",     os.cpu_count()),
            ("Boot Time",     boot),
        ])

        # Disk
        for part in psutil.disk_partitions():
            try:
                usage = psutil.disk_usage(part.mountpoint)
                pct   = usage.percent
                col   = GREEN if pct < 70 else ORANGE if pct < 90 else RED
                df = ctk.CTkFrame(self.sys_disk_frame, fg_color=BG2, corner_radius=10)
                df.pack(fill="x", pady=4)
                top = ctk.CTkFrame(df, fg_color="transparent")
                top.pack(fill="x", padx=14, pady=(10,4))
                ctk.CTkLabel(top, text=part.mountpoint, font=FONT_MONO_S,
                             text_color=TEXT).pack(side="left")
                ctk.CTkLabel(top, text=f"{round(usage.used/1e9,1)} GB / {round(usage.total/1e9,1)} GB",
                             font=FONT_MONO_S, text_color=TEXT3).pack(side="right")
                bar = ctk.CTkProgressBar(df, height=6, corner_radius=3,
                                          progress_color=col, fg_color=BG3)
                bar.set(pct/100)
                bar.pack(fill="x", padx=14, pady=(0,4))
                ctk.CTkLabel(df, text=f"{pct}% used", font=FONT_SMALL,
                             text_color=col).pack(anchor="w", padx=14, pady=(0,8))
            except:
                pass

        # Net IO
        try:
            nio = psutil.net_io_counters()
            self._info_table(self.sys_disk_frame, [
                ("Bytes Sent",     f"{round(nio.bytes_sent/1e6,1)} MB"),
                ("Bytes Received", f"{round(nio.bytes_recv/1e6,1)} MB"),
                ("Errors In",      nio.errin),
                ("Errors Out",     nio.errout),
            ])
        except:
            pass

    # ════════════════════════════════════════════════════════════════
    # PAGE: PORT SCANNER
    # ════════════════════════════════════════════════════════════════
    def _page_ports(self):
        page = self._page_frame()
        pad  = ctk.CTkFrame(page, fg_color="transparent")
        pad.pack(fill="both", expand=True, padx=24, pady=8)

        self._section_title(pad, "🔌", "Port Scanner")

        ctrl = ctk.CTkFrame(pad, fg_color=BG2, corner_radius=12)
        ctrl.pack(fill="x", pady=(0,14))

        r1 = ctk.CTkFrame(ctrl, fg_color="transparent")
        r1.pack(fill="x", padx=14, pady=14)

        ctk.CTkLabel(r1, text="Target Host", font=FONT_SMALL, text_color=TEXT3).pack(anchor="w")
        self.port_host = ctk.CTkEntry(r1, placeholder_text="127.0.0.1  or  hostname",
                                       font=FONT_MONO, fg_color=BG3, border_color=BORDER,
                                       text_color=TEXT, height=36)
        self.port_host.pack(fill="x", pady=(4,10))
        self.port_host.insert(0, "127.0.0.1")

        ctk.CTkLabel(r1, text="Port Preset", font=FONT_SMALL, text_color=TEXT3).pack(anchor="w")
        self.port_preset = ctk.CTkOptionMenu(
            r1, values=["Common (Top 20)", "Web Ports", "Database Ports", "All Common (1-1024)"],
            fg_color=BG3, button_color=ACCENT2, font=FONT_BODY, text_color=TEXT)
        self.port_preset.pack(fill="x", pady=(4,0))

        self.port_btn = ctk.CTkButton(ctrl, text="⚡  Scan Ports", height=40,
                                       fg_color=ACCENT2, hover_color=ACCENT,
                                       font=("Segoe UI", 13, "bold"),
                                       command=self._run_port_scan)
        self.port_btn.pack(fill="x", padx=14, pady=14)

        self.port_progress = ctk.CTkProgressBar(pad, height=6, corner_radius=3,
                                                  progress_color=ACCENT, fg_color=BG2)
        self.port_progress.pack(fill="x", pady=(0,8))
        self.port_progress.set(0)

        self.port_status = ctk.CTkLabel(pad, text="Enter a host and click Scan Ports",
                                         font=FONT_SMALL, text_color=TEXT3)
        self.port_status.pack(anchor="w")

        self.port_results = ctk.CTkScrollableFrame(pad, fg_color=BG2, corner_radius=12,
                                                    height=380)
        self.port_results.pack(fill="x", pady=(10,0))

        ctk.CTkLabel(self.port_results,
                     text="Results will appear here after scan...",
                     font=FONT_BODY, text_color=TEXT3).pack(pady=40)

        return page

    def _run_port_scan(self):
        host = self.port_host.get().strip()
        if not host:
            messagebox.showwarning("Input", "Enter a target host.")
            return

        presets = {
            "Common (Top 20)":     [21,22,23,25,53,80,110,135,139,143,443,445,3306,3389,5432,5900,6379,8080,8443,27017],
            "Web Ports":           [80,443,8080,8443,8000,8888,3000,5000],
            "Database Ports":      [3306,5432,1433,27017,6379,5984,9200],
            "All Common (1-1024)": list(range(1, 1025)),
        }
        ports = presets[self.port_preset.get()]

        self.port_btn.configure(state="disabled", text="Scanning...")
        for w in self.port_results.winfo_children():
            w.destroy()

        def do_scan():
            open_p, closed_p = [], []
            total = len(ports)
            for i, p in enumerate(ports):
                self.port_progress.set((i+1)/total)
                self.port_status.configure(text=f"Scanning port {p}...")
                if scan_port(host, p, timeout=0.3):
                    open_p.append(p)
                else:
                    closed_p.append(p)
            self.after(0, lambda: self._show_port_results(host, open_p, closed_p))

        threading.Thread(target=do_scan, daemon=True).start()

    def _show_port_results(self, host, open_p, closed_p):
        self.port_btn.configure(state="normal", text="⚡  Scan Ports")
        self.port_progress.set(1)
        self.port_status.configure(text=f"Scan complete — {len(open_p)} open, {len(closed_p)} closed on {host}")

        for w in self.port_results.winfo_children():
            w.destroy()

        risky = [p for p in open_p if p in RISKY_PORTS]
        style = "danger" if risky else "warn" if open_p else "safe"
        msg   = (f"⚠  High-risk ports open: {', '.join(str(p) for p in risky)}" if risky else
                 f"{len(open_p)} port(s) open on {host}" if open_p else
                 f"No open ports detected on {host}")
        sub   = ("These ports are commonly exploited. Consider firewall restrictions." if risky else
                 "Review each service to ensure it is necessary and secured." if open_p else
                 "All scanned ports are closed or filtered.")
        self._status_banner(self.port_results, style, "🔌", msg, sub)

        if open_p:
            ctk.CTkLabel(self.port_results, text=f"  OPEN PORTS ({len(open_p)})",
                         font=("Segoe UI", 10, "bold"), text_color=TEXT3).pack(anchor="w", pady=(4,4))
            for port in open_p:
                svc   = PORT_SERVICES.get(port, "Unknown")
                risky_flag = "  ⚠ HIGH RISK" if port in RISKY_PORTS else ""
                col   = RED if port in RISKY_PORTS else GREEN
                row   = ctk.CTkFrame(self.port_results, fg_color=BG3, corner_radius=8, height=38)
                row.pack(fill="x", pady=2)
                row.pack_propagate(False)
                ctk.CTkLabel(row, text=str(port), font=("Consolas", 13, "bold"),
                             text_color=ACCENT, width=60).pack(side="left", padx=12)
                ctk.CTkLabel(row, text=f"{svc}{risky_flag}", font=FONT_BODY,
                             text_color=TEXT2).pack(side="left")
                ctk.CTkLabel(row, text="OPEN", font=("Segoe UI", 10, "bold"),
                             fg_color="#0a2010", corner_radius=8,
                             text_color=col, padx=10, pady=2).pack(side="right", padx=12)

        if closed_p:
            ctk.CTkLabel(self.port_results, text=f"  CLOSED  ({len(closed_p)} ports)",
                         font=("Segoe UI", 10, "bold"), text_color=TEXT3).pack(anchor="w", pady=(10,4))
            row = ctk.CTkFrame(self.port_results, fg_color=BG3, corner_radius=8)
            row.pack(fill="x")
            closed_text = "   ".join(str(p) for p in closed_p[:60])
            if len(closed_p) > 60:
                closed_text += f"  ... +{len(closed_p)-60} more"
            ctk.CTkLabel(row, text=closed_text, font=FONT_MONO_S,
                         text_color=TEXT3, wraplength=900, justify="left").pack(padx=12, pady=8)

    # ════════════════════════════════════════════════════════════════
    # PAGE: NETWORK
    # ════════════════════════════════════════════════════════════════
    def _page_network(self):
        page = self._page_frame()
        pad  = ctk.CTkFrame(page, fg_color="transparent")
        pad.pack(fill="both", expand=True, padx=24, pady=8)

        self._section_title(pad, "🌐", "Network Connectivity")

        btn = ctk.CTkButton(pad, text="🌐  Run Network Check", height=40,
                             fg_color=ACCENT2, hover_color=ACCENT,
                             font=("Segoe UI", 13, "bold"),
                             command=self._run_net_check)
        btn.pack(anchor="w", pady=(0,14))

        self.net_results = ctk.CTkFrame(pad, fg_color="transparent")
        self.net_results.pack(fill="x")

        ctk.CTkLabel(pad, text="Click 'Run Network Check' to test connectivity to major hosts.",
                     font=FONT_BODY, text_color=TEXT3).pack(pady=20)
        return page

    def _run_net_check(self):
        for w in self.net_results.winfo_children():
            w.destroy()
        ctk.CTkLabel(self.net_results, text="Checking hosts...",
                     font=FONT_BODY, text_color=TEXT2).pack(pady=10)

        def do_check():
            results = []
            for host, label in NET_HOSTS:
                ok, lat = check_host(host)
                results.append((host, label, ok, lat))
            self.after(0, lambda: self._show_net_results(results))

        threading.Thread(target=do_check, daemon=True).start()

    def _show_net_results(self, results):
        for w in self.net_results.winfo_children():
            w.destroy()

        online  = sum(1 for _,_,ok,_ in results if ok)
        lats    = [lat for _,_,ok,lat in results if ok and lat]
        avg_lat = round(sum(lats)/len(lats), 1) if lats else 0

        col = GREEN if online == len(results) else ORANGE if online > 0 else RED
        self._kpi_row(self.net_results, [
            ("ONLINE",      f"{online}/{len(results)}", col),
            ("AVG LATENCY", f"{avg_lat} ms",           ACCENT),
            ("INTERNET",    "UP" if online > 0 else "DOWN", GREEN if online > 0 else RED),
        ])

        self._section_title(self.net_results, "📡", "Host Results")
        for host, label, ok, lat in results:
            row = ctk.CTkFrame(self.net_results, fg_color=BG2, corner_radius=8, height=40)
            row.pack(fill="x", pady=2)
            row.pack_propagate(False)
            dot_color = GREEN if ok else RED
            ctk.CTkLabel(row, text="●", font=("Segoe UI", 14),
                         text_color=dot_color, width=24).pack(side="left", padx=10)
            ctk.CTkLabel(row, text=f"{label}  ", font=("Segoe UI", 12, "bold"),
                         text_color=TEXT).pack(side="left")
            ctk.CTkLabel(row, text=f"({host})", font=FONT_MONO_S,
                         text_color=TEXT3).pack(side="left")
            lat_str = f"{lat} ms" if lat else "timeout"
            ctk.CTkLabel(row, text=lat_str, font=FONT_MONO_S,
                         text_color=GREEN if ok else RED).pack(side="right", padx=10)
            status_txt = "ONLINE" if ok else "OFFLINE"
            status_col = GREEN   if ok else RED
            ctk.CTkLabel(row, text=status_txt, font=("Segoe UI", 9, "bold"),
                         fg_color="#0a2010" if ok else "#1a0505",
                         corner_radius=8, text_color=status_col,
                         padx=10, pady=2).pack(side="right", padx=8)

        if PSUTIL:
            self._section_title(self.net_results, "🔗", "Network Interfaces")
            try:
                for iface, addrs in psutil.net_if_addrs().items():
                    for addr in addrs:
                        if addr.family == socket.AF_INET:
                            row = ctk.CTkFrame(self.net_results, fg_color=BG2,
                                               corner_radius=8, height=38)
                            row.pack(fill="x", pady=2)
                            row.pack_propagate(False)
                            ctk.CTkLabel(row, text=iface, font=FONT_MONO_S,
                                         text_color=TEXT2, width=160).pack(side="left", padx=12)
                            ctk.CTkLabel(row, text=addr.address, font=FONT_MONO,
                                         text_color=ACCENT).pack(side="left")
                            ctk.CTkLabel(row, text="IPv4", font=("Segoe UI", 9, "bold"),
                                         fg_color="#0c1d36", corner_radius=8,
                                         text_color=ACCENT, padx=8, pady=2).pack(side="right", padx=12)
            except:
                pass

    # ════════════════════════════════════════════════════════════════
    # PAGE: PROCESSES
    # ════════════════════════════════════════════════════════════════
    def _page_procs(self):
        page = self._page_frame()
        pad  = ctk.CTkFrame(page, fg_color="transparent")
        pad.pack(fill="both", expand=True, padx=24, pady=8)

        self._section_title(pad, "⚙️", "Process Monitor")

        if not PSUTIL:
            self._status_banner(pad, "danger", "⚠",
                "psutil required", "Run: pip install psutil")
            return page

        ctk.CTkButton(pad, text="🔄  Refresh Processes", height=38,
                       fg_color=ACCENT2, hover_color=ACCENT,
                       font=("Segoe UI", 12, "bold"),
                       command=self._refresh_procs).pack(anchor="w", pady=(0,14))

        self.proc_kpi = ctk.CTkFrame(pad, fg_color="transparent")
        self.proc_kpi.pack(fill="x")

        self.proc_banner = ctk.CTkFrame(pad, fg_color="transparent")
        self.proc_banner.pack(fill="x")

        # Table header
        hdr = ctk.CTkFrame(pad, fg_color=BG3, corner_radius=8, height=34)
        hdr.pack(fill="x", pady=(4,2))
        hdr.pack_propagate(False)
        for txt, w in [("PROCESS NAME",200),("PID",70),("CPU %",80),("MEM %",80),("STATUS",100)]:
            ctk.CTkLabel(hdr, text=txt, font=("Segoe UI", 9, "bold"),
                         text_color=TEXT3, width=w).pack(side="left", padx=4)

        self.proc_list = ctk.CTkScrollableFrame(pad, fg_color="transparent",
                                                 height=450)
        self.proc_list.pack(fill="x")

        self._refresh_procs()
        return page

    def _refresh_procs(self):
        if not PSUTIL:
            return
        procs = []
        for p in psutil.process_iter(['pid','name','cpu_percent','memory_percent','status']):
            try:
                procs.append(p.info)
            except:
                pass
        procs.sort(key=lambda x: x.get('cpu_percent') or 0, reverse=True)
        procs = procs[:50]

        sus  = [p for p in procs if any(s in (p.get('name','') or '').lower() for s in SUSPICIOUS_PROCS)]
        hcpu = [p for p in procs if (p.get('cpu_percent') or 0) > 50]
        hmem = [p for p in procs if (p.get('memory_percent') or 0) > 20]

        for w in self.proc_kpi.winfo_children():   w.destroy()
        for w in self.proc_banner.winfo_children(): w.destroy()
        for w in self.proc_list.winfo_children():  w.destroy()

        self._kpi_row(self.proc_kpi, [
            ("PROCESSES",  len(procs),   ACCENT),
            ("SUSPICIOUS", len(sus),     RED   if sus  else GREEN),
            ("HIGH CPU",   len(hcpu),    ORANGE if hcpu else GREEN),
            ("HIGH MEM",   len(hmem),    YELLOW if hmem else GREEN),
        ])

        if sus:
            self._status_banner(self.proc_banner, "danger", "🚨",
                f"Suspicious processes: {', '.join(p['name'] for p in sus)}",
                "These processes match known attack/monitoring tool names. Review immediately.")

        for p in procs:
            name = p.get("name","") or "unknown"
            pid  = p.get("pid","")
            cpu  = round(p.get("cpu_percent") or 0, 1)
            mem  = round(p.get("memory_percent") or 0, 1)

            is_sus = any(s in name.lower() for s in SUSPICIOUS_PROCS)
            row_bg = "#1a0505" if is_sus else BG2
            cpu_c  = RED if cpu > 50 else ORANGE if cpu > 20 else TEXT2
            mem_c  = RED if mem > 20 else ORANGE if mem > 10 else TEXT2

            row = ctk.CTkFrame(self.proc_list, fg_color=row_bg, corner_radius=6, height=34)
            row.pack(fill="x", pady=1)
            row.pack_propagate(False)

            ctk.CTkLabel(row, text=name[:32], font=FONT_MONO_S,
                         text_color=RED if is_sus else TEXT, width=200, anchor="w").pack(side="left", padx=8)
            ctk.CTkLabel(row, text=str(pid), font=FONT_MONO_S,
                         text_color=TEXT3, width=70).pack(side="left")
            ctk.CTkLabel(row, text=f"{cpu}%", font=FONT_MONO_S,
                         text_color=cpu_c, width=80).pack(side="left")
            ctk.CTkLabel(row, text=f"{mem}%", font=FONT_MONO_S,
                         text_color=mem_c, width=80).pack(side="left")
            flag = "⚠ SUSPICIOUS" if is_sus else ("HIGH CPU" if cpu > 50 else "NORMAL")
            flag_c = RED if is_sus else (ORANGE if cpu > 50 else GREEN)
            ctk.CTkLabel(row, text=flag, font=("Segoe UI", 9, "bold"),
                         text_color=flag_c, width=100).pack(side="left")

    # ════════════════════════════════════════════════════════════════
    # PAGE: CODE SCANNER
    # ════════════════════════════════════════════════════════════════
    def _page_scanner(self):
        page = self._page_frame()
        pad  = ctk.CTkFrame(page, fg_color="transparent")
        pad.pack(fill="both", expand=True, padx=24, pady=8)

        self._section_title(pad, "🔍", "Code & File Security Scanner")

        # Mode toggle
        mode_frame = ctk.CTkFrame(pad, fg_color=BG2, corner_radius=10)
        mode_frame.pack(fill="x", pady=(0,14))

        self.scan_mode = ctk.StringVar(value="folder")

        ctk.CTkRadioButton(mode_frame, text="📂  Scan Directory",
                            variable=self.scan_mode, value="folder",
                            font=FONT_BODY, text_color=TEXT,
                            fg_color=ACCENT).pack(side="left", padx=20, pady=14)
        ctk.CTkRadioButton(mode_frame, text="📝  Paste Code",
                            variable=self.scan_mode, value="paste",
                            font=FONT_BODY, text_color=TEXT,
                            fg_color=ACCENT).pack(side="left", padx=20)

        # Folder input
        self.scan_folder_frame = ctk.CTkFrame(pad, fg_color=BG2, corner_radius=10)
        self.scan_folder_frame.pack(fill="x", pady=(0,8))

        f_inner = ctk.CTkFrame(self.scan_folder_frame, fg_color="transparent")
        f_inner.pack(fill="x", padx=14, pady=14)

        ctk.CTkLabel(f_inner, text="Directory Path", font=FONT_SMALL,
                     text_color=TEXT3).pack(anchor="w")
        path_row = ctk.CTkFrame(f_inner, fg_color="transparent")
        path_row.pack(fill="x", pady=4)

        self.scan_path = ctk.CTkEntry(path_row, placeholder_text=r"e.g. D:\my-project",
                                       font=FONT_MONO, fg_color=BG3, border_color=BORDER,
                                       text_color=TEXT, height=36)
        self.scan_path.pack(side="left", fill="x", expand=True, padx=(0,8))

        ctk.CTkButton(path_row, text="Browse", width=90, height=36,
                       fg_color=BG3, hover_color=BORDER, border_color=BORDER,
                       border_width=1, font=FONT_BODY, text_color=TEXT2,
                       command=self._browse_folder).pack(side="left")

        # Paste code area
        self.scan_paste_frame = ctk.CTkFrame(pad, fg_color=BG2, corner_radius=10)

        p_inner = ctk.CTkFrame(self.scan_paste_frame, fg_color="transparent")
        p_inner.pack(fill="x", padx=14, pady=14)
        ctk.CTkLabel(p_inner, text="Paste Source Code", font=FONT_SMALL,
                     text_color=TEXT3).pack(anchor="w")
        self.code_input = ctk.CTkTextbox(p_inner, height=160, font=FONT_MONO,
                                          fg_color=BG3, border_color=BORDER,
                                          text_color=TEXT)
        self.code_input.pack(fill="x", pady=4)
        self.code_input.insert("end", '# Paste any code here...\n\nAWS_KEY  = "AKIAIOSFODNN7EXAMPLE"\nPASSWORD = "admin123"\n\nquery = "SELECT * FROM users WHERE id = " + user_id\nresult = eval(user_input)\n')

        # Options
        opt = ctk.CTkFrame(pad, fg_color=BG2, corner_radius=10)
        opt.pack(fill="x", pady=(0,14))
        o = ctk.CTkFrame(opt, fg_color="transparent")
        o.pack(fill="x", padx=14, pady=12)
        ctk.CTkLabel(o, text="Scan Modules:", font=FONT_BODY, text_color=TEXT2).pack(side="left", padx=(0,16))

        self.opt_secrets  = ctk.CTkCheckBox(o, text="Secrets",        font=FONT_BODY, text_color=TEXT2, fg_color=ACCENT)
        self.opt_vulns    = ctk.CTkCheckBox(o, text="Vulnerabilities", font=FONT_BODY, text_color=TEXT2, fg_color=ACCENT)
        self.opt_malware  = ctk.CTkCheckBox(o, text="Malware",         font=FONT_BODY, text_color=TEXT2, fg_color=RED)
        for cb in [self.opt_secrets, self.opt_vulns, self.opt_malware]:
            cb.pack(side="left", padx=14)
            cb.select()

        # Scan button + progress
        self.scan_btn = ctk.CTkButton(pad, text="⚡  Run Security Scan", height=46,
                                       font=("Segoe UI", 14, "bold"),
                                       fg_color=ACCENT2, hover_color=ACCENT,
                                       command=self._run_scan)
        self.scan_btn.pack(fill="x", pady=(0,10))

        self.scan_progress = ctk.CTkProgressBar(pad, height=6, corner_radius=3,
                                                  progress_color=ACCENT, fg_color=BG2)
        self.scan_progress.pack(fill="x", pady=(0,4))
        self.scan_progress.set(0)

        self.scan_status = ctk.CTkLabel(pad, text="", font=FONT_SMALL, text_color=TEXT3)
        self.scan_status.pack(anchor="w", pady=(0,10))

        # Results
        self.scan_results = ctk.CTkScrollableFrame(pad, fg_color="transparent",
                                                    height=460)
        self.scan_results.pack(fill="x")

        return page

    def _browse_folder(self):
        folder = filedialog.askdirectory()
        if folder:
            self.scan_path.delete(0, "end")
            self.scan_path.insert(0, folder)

    def _run_scan(self):
        mode = self.scan_mode.get()
        self.scan_btn.configure(state="disabled", text="Scanning...")
        self.scan_progress.set(0)
        for w in self.scan_results.winfo_children():
            w.destroy()

        # Toggle frames
        if mode == "folder":
            self.scan_folder_frame.pack(fill="x", pady=(0,8))
            self.scan_paste_frame.pack_forget()
        else:
            self.scan_paste_frame.pack(fill="x", pady=(0,8))
            self.scan_folder_frame.pack_forget()

        def do_scan():
            findings = []
            files_scanned = 0
            start = time.perf_counter()

            if mode == "folder":
                path = self.scan_path.get().strip()
                if not path or not Path(path).exists():
                    self.after(0, lambda: messagebox.showerror("Error", f"Directory not found:\n{path}"))
                    self.after(0, lambda: self.scan_btn.configure(state="normal", text="⚡  Run Security Scan"))
                    return
                SKIP = ["node_modules",".venv","__pycache__","dist","build",".git","venv","env"]
                EXTS = [".py",".js",".ts",".java",".go",".php",".rb",".env",".yaml",".yml",".json",".toml",".cfg",".ini"]
                all_files = [fp for ext in EXTS for fp in Path(path).rglob(f"*{ext}")
                             if fp.is_file() and not any(s in str(fp) for s in SKIP) and fp.stat().st_size < 500*1024]
                total = max(len(all_files), 1)
                for i, fp in enumerate(all_files):
                    self.scan_status.configure(text=f"Scanning: {fp.name}")
                    self.scan_progress.set((i+1)/total)
                    if self.opt_secrets.get():  findings.extend(scan_file_for_secrets(str(fp)))
                    if self.opt_vulns.get():    findings.extend(scan_file_for_vulns(str(fp)))
                    if self.opt_malware.get():  findings.extend(scan_file_for_malware(str(fp)))
                    files_scanned += 1

            else:  # paste mode
                import tempfile
                code = self.code_input.get("1.0", "end")
                fd, tmp = tempfile.mkstemp(suffix=".py")
                with os.fdopen(fd,"w",encoding="utf-8") as f: f.write(code)
                self.scan_progress.set(0.5)
                if self.opt_secrets.get():  findings.extend(scan_file_for_secrets(tmp))
                if self.opt_vulns.get():    findings.extend(scan_file_for_vulns(tmp))
                if self.opt_malware.get():  findings.extend(scan_file_for_malware(tmp))
                os.unlink(tmp)
                files_scanned = 1
                self.scan_progress.set(1.0)

            elapsed = time.perf_counter() - start
            self.after(0, lambda: self._show_scan_results(findings, files_scanned, elapsed))

        threading.Thread(target=do_scan, daemon=True).start()

    def _show_scan_results(self, findings, files_scanned, elapsed):
        self.scan_btn.configure(state="normal", text="⚡  Run Security Scan")
        self.scan_progress.set(1)
        self.scan_status.configure(text=f"Done — {len(findings)} findings in {files_scanned} file(s)  [{elapsed:.2f}s]")

        # Save for report
        self._last_findings     = findings
        self._last_files        = files_scanned
        self._last_elapsed      = elapsed
        self._last_scan_time    = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        for w in self.scan_results.winfo_children():
            w.destroy()

        crit = [f for f in findings if f["severity"]=="CRITICAL"]
        high = [f for f in findings if f["severity"]=="HIGH"]
        med  = [f for f in findings if f["severity"]=="MEDIUM"]
        low  = [f for f in findings if f["severity"]=="LOW"]

        self._kpi_row(self.scan_results, [
            ("FILES",    files_scanned,    ACCENT),
            ("CRITICAL", len(crit),        RED    if crit else GREEN),
            ("HIGH",     len(high),        ORANGE if high else GREEN),
            ("MEDIUM",   len(med),         YELLOW if med  else GREEN),
            ("LOW",      len(low),         CYAN   if low  else GREEN),
        ])

        if not findings:
            self._status_banner(self.scan_results, "safe", "✅",
                "All Clear — No Issues Detected",
                "Your code passed all security checks.")
            return

        blocked = len(crit) > 0 or len(high) > 0
        style   = "danger" if blocked else "warn"
        msg     = (f"Push Blocked — {len(crit)} Critical, {len(high)} High issues found" if blocked
                   else f"Push Allowed — Review {len(med)} Medium / {len(low)} Low findings")
        sub     = ("Resolve all Critical and High findings before pushing." if blocked
                   else "No blocking issues, but these should be addressed.")
        self._status_banner(self.scan_results, style, "🚫" if blocked else "⚠", msg, sub)

        for label, group, col in [("CRITICAL",crit,RED),("HIGH",high,ORANGE),("MEDIUM",med,YELLOW),("LOW",low,CYAN)]:
            if not group: continue
            ctk.CTkLabel(self.scan_results,
                         text=f"  ● {label}  ({len(group)} finding{'s' if len(group)!=1 else ''})",
                         font=("Segoe UI", 11, "bold"),
                         text_color=col).pack(anchor="w", pady=(14,4))

            for f in group:
                card = ctk.CTkFrame(self.scan_results, fg_color=BG2, corner_radius=10)
                card.pack(fill="x", pady=3)

                top = ctk.CTkFrame(card, fg_color="transparent")
                top.pack(fill="x", padx=14, pady=(10,4))

                ctk.CTkLabel(top, text=label, font=("Segoe UI", 9, "bold"),
                             fg_color=BG3, corner_radius=6, text_color=col,
                             padx=8, pady=2).pack(side="left", padx=(0,8))
                ctk.CTkLabel(top, text=f["type"], font=("Segoe UI", 9, "bold"),
                             fg_color=BG3, corner_radius=6, text_color=TEXT3,
                             padx=8, pady=2).pack(side="left", padx=(0,8))
                if f.get("cwe"):
                    ctk.CTkLabel(top, text=f["cwe"], font=("Segoe UI", 9, "bold"),
                                 fg_color="#1a0d2e", corner_radius=6, text_color=PURPLE,
                                 padx=8, pady=2).pack(side="left", padx=(0,8))
                ctk.CTkLabel(top, text=f["name"], font=("Segoe UI", 12, "bold"),
                             text_color=TEXT).pack(side="left")

                meta = ctk.CTkFrame(card, fg_color="transparent")
                meta.pack(fill="x", padx=14, pady=2)
                ctk.CTkLabel(meta, text=f"📄 {Path(f['file']).name}",
                             font=FONT_MONO_S, text_color=TEXT2).pack(side="left", padx=(0,16))
                if f.get("line"):
                    ctk.CTkLabel(meta, text=f"Line {f['line']}",
                                 font=FONT_MONO_S, text_color=TEXT3).pack(side="left")

                if f.get("content"):
                    code_frame = ctk.CTkFrame(card, fg_color=BG3, corner_radius=6)
                    code_frame.pack(fill="x", padx=14, pady=4)
                    ctk.CTkLabel(code_frame, text=f['content'][:110],
                                 font=FONT_MONO_S, text_color=YELLOW,
                                 anchor="w").pack(fill="x", padx=10, pady=6)

                ctk.CTkLabel(card, text=f["name"], font=("Segoe UI", 11),
                             text_color=TEXT3, anchor="w").pack(fill="x", padx=14, pady=(0,10))

    # ════════════════════════════════════════════════════════════════
    # PAGE: REPORT
    # ════════════════════════════════════════════════════════════════
    def _page_report(self):
        page = self._page_frame()
        pad  = ctk.CTkFrame(page, fg_color="transparent")
        pad.pack(fill="both", expand=True, padx=24, pady=8)

        self._section_title(pad, "📋", "Security Report")

        btns = ctk.CTkFrame(pad, fg_color="transparent")
        btns.pack(fill="x", pady=(0,14))

        ctk.CTkButton(btns, text="⬇  Export JSON Report", height=40,
                       fg_color=ACCENT2, hover_color=ACCENT,
                       font=("Segoe UI", 12, "bold"),
                       command=self._export_report).pack(side="left", padx=(0,10))

        ctk.CTkButton(btns, text="🗂  Export TXT Report", height=40,
                       fg_color=BG2, hover_color=BORDER, border_color=BORDER,
                       border_width=1, font=("Segoe UI", 12, "bold"), text_color=TEXT2,
                       command=self._export_txt).pack(side="left")

        self.report_box = ctk.CTkTextbox(pad, font=FONT_MONO_S,
                                          fg_color=BG2, border_color=BORDER,
                                          text_color=TEXT, height=580)
        self.report_box.pack(fill="both", expand=True)

        ctk.CTkButton(pad, text="🔄  Refresh Report", height=36,
                       fg_color=BG3, hover_color=BORDER, border_color=BORDER,
                       border_width=1, font=FONT_SMALL, text_color=TEXT3,
                       command=self._refresh_report).pack(anchor="w", pady=8)

        self._refresh_report()
        return page

    def _refresh_report(self):
        self.report_box.configure(state="normal")
        self.report_box.delete("1.0","end")

        if not hasattr(self, "_last_findings"):
            self.report_box.insert("end",
                "No scan data yet.\n\nRun a scan in the 'Code Scanner' tab first.")
            self.report_box.configure(state="disabled")
            return

        findings = self._last_findings
        report = {
            "tool":    "Protective Push",
            "version": "2.0.0",
            "generated": self._last_scan_time,
            "files_scanned": self._last_files,
            "scan_duration_seconds": round(self._last_elapsed, 3),
            "summary": {
                "CRITICAL": sum(1 for f in findings if f["severity"]=="CRITICAL"),
                "HIGH":     sum(1 for f in findings if f["severity"]=="HIGH"),
                "MEDIUM":   sum(1 for f in findings if f["severity"]=="MEDIUM"),
                "LOW":      sum(1 for f in findings if f["severity"]=="LOW"),
                "TOTAL":    len(findings),
            },
            "findings": findings,
        }
        self.report_box.insert("end", json.dumps(report, indent=2))
        self.report_box.configure(state="disabled")
        self._last_report = report

    def _export_report(self):
        if not hasattr(self, "_last_report"):
            messagebox.showinfo("No Data", "Run a scan first.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON Report","*.json")],
            initialfile=f"protective-push-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json")
        if path:
            with open(path,"w") as f:
                json.dump(self._last_report, f, indent=2)
            messagebox.showinfo("Saved", f"Report saved to:\n{path}")

    def _export_txt(self):
        if not hasattr(self, "_last_findings"):
            messagebox.showinfo("No Data", "Run a scan first.")
            return
        findings = self._last_findings
        lines = [
            "=" * 60,
            "  PROTECTIVE PUSH — SECURITY REPORT",
            f"  Generated: {self._last_scan_time}",
            f"  Files Scanned: {self._last_files}",
            "=" * 60, "",
        ]
        for sev in ["CRITICAL","HIGH","MEDIUM","LOW"]:
            grp = [f for f in findings if f["severity"]==sev]
            if not grp: continue
            lines.append(f"\n[{sev}] — {len(grp)} finding(s)")
            lines.append("-" * 40)
            for f in grp:
                lines.append(f"  Rule    : {f['name']}")
                lines.append(f"  File    : {f['file']}")
                if f.get("line"):   lines.append(f"  Line    : {f['line']}")
                if f.get("content"):lines.append(f"  Code    : {f['content'][:80]}")
                if f.get("cwe"):    lines.append(f"  CWE     : {f['cwe']}")
                lines.append("")

        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text Report","*.txt")],
            initialfile=f"protective-push-{datetime.now().strftime('%Y%m%d-%H%M%S')}.txt")
        if path:
            Path(path).write_text("\n".join(lines))
            messagebox.showinfo("Saved", f"Report saved to:\n{path}")

    # ── Live stats ───────────────────────────────────────────────────
    def _start_live_stats(self):
        self._update_stats()

    def _update_stats(self):
        if PSUTIL:
            try:
                cpu = psutil.cpu_percent()
                ram = psutil.virtual_memory().percent
                try:
                    disk = psutil.disk_usage('/').percent
                except:
                    disk = psutil.disk_usage('C:\\').percent
                cpu_c = "#4ade80" if cpu < 60 else "#fb923c" if cpu < 85 else "#f87171"
                ram_c = "#4ade80" if ram < 60 else "#fb923c" if ram < 85 else "#f87171"
                dsk_c = "#4ade80" if disk < 70 else "#fb923c" if disk < 90 else "#f87171"
                self.lbl_cpu.configure(text=f"CPU:  {cpu:.1f}%",  text_color=cpu_c)
                self.lbl_ram.configure(text=f"RAM:  {ram:.1f}%",  text_color=ram_c)
                self.lbl_disk.configure(text=f"DISK: {disk:.1f}%", text_color=dsk_c)
            except:
                pass
        self.after(3000, self._update_stats)


# ── Entry point ──────────────────────────────────────────────────────────
if __name__ == "__main__":
    app = ProtectivePushApp()
    app.mainloop()
