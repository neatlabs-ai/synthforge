"""
synthforge/ui/app.py
Main SynthForgeApp Tkinter UI.
"""

import os
import threading
import time
import tkinter as tk
import tkinter.ttk as ttk
from tkinter import filedialog, messagebox, scrolledtext
from pathlib import Path

try:
    import customtkinter as ctk
    ctk.set_appearance_mode("light")
    ctk.set_default_color_theme("blue")
    HAS_CTK = True
except ImportError:
    HAS_CTK = False

from synthforge.config import (
    CATEGORIES, apply_theme, load_presets, save_presets,
    generate_records, THEMES,
)
from synthforge.config import (
    BG, BG2, PANEL, PANEL2, BORDER, ACCENT, ACCENT2,
    GREEN, YELLOW, RED, MUTED, TEXT, TEXT2,
    TITLEBAR, STATUSBAR, TREE_SEL, MONO_FG,
    ACTIVE_THEME,
)
import synthforge.config as _cfg
from synthforge.scenario import generate_scenario, SCENARIOS
from synthforge.export import do_export, EXPORT_FORMATS, EXPORT_EXTENSIONS
from synthforge.enrichment import HAS_OPENAI, enrich_with_gpt

MONO   = "Courier New"
MONO_F = (MONO, 12)
BODY_F = ("Segoe UI", 13)


def _c():
    """Return current theme colors as a namespace-like dict (live lookup)."""
    return _cfg


class SynthForgeApp:
    """Main application window."""

    def __init__(self):
        if HAS_CTK:
            self.root = ctk.CTk()
        else:
            self.root = tk.Tk()

        self.root.title("⚡ SYNTHFORGE — Synthetic Data Generator | NEATLABS™")
        self.root.geometry("1600x960")
        self.root.configure(bg=_cfg.BG)
        self.root.minsize(1200, 780)

        self.presets          = load_presets()
        self.current_records  = []
        self.current_subcat   = tk.StringVar(value="")
        self.current_count    = tk.IntVar(value=50)
        self.current_format   = tk.StringVar(value="JSON")
        self.api_key_var      = tk.StringVar(value=os.environ.get("OPENAI_API_KEY", ""))
        self.search_var       = tk.StringVar(value="")
        self.seed_var         = tk.StringVar(value="")
        self.preview_mode     = tk.StringVar(value="Table")
        self.scenario_mode    = tk.BooleanVar(value=False)
        self.scenario_type    = tk.StringVar(value=SCENARIOS[0])
        self.status_var       = tk.StringVar(value="Ready  •  Select a data type and click Generate")
        self._total_generated = 0
        self._selected_cat    = None
        self._selected_sub    = None
        self._enriching       = False   # Fix 5: guard against concurrent GPT calls
        self._gpt_btn         = None    # Fix 4: reference set in _build_center

        # Fix 2: badge updates whenever the scenario dropdown selection changes
        self.scenario_type.trace("w", lambda *_: self._update_scenario_badge())

        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    # ─────────────────────────────────────────────────────────────────────────
    #  BUILD
    # ─────────────────────────────────────────────────────────────────────────

    def _build_ui(self):
        self._build_titlebar()
        self._build_statusbar()
        main = tk.Frame(self.root, bg=_cfg.BG)
        main.pack(fill="both", expand=True)
        main.columnconfigure(0, weight=0, minsize=320)
        main.columnconfigure(1, weight=1)
        main.columnconfigure(2, weight=0, minsize=300)
        main.rowconfigure(0, weight=1)
        self._build_sidebar(main)
        self._build_rightpanel(main)
        self._build_center(main)

    def _build_titlebar(self):
        self._titlebar = tk.Frame(self.root, bg=_cfg.TITLEBAR, height=72)
        self._titlebar.pack(fill="x", side="top")
        self._titlebar.pack_propagate(False)

        left = tk.Frame(self._titlebar, bg=_cfg.TITLEBAR)
        left.pack(side="left", padx=24, pady=10)
        self._title_logo = tk.Label(left, text="⚡ SYNTHFORGE",
                                    font=("Segoe UI", 26, "bold"),
                                    bg=_cfg.TITLEBAR, fg=_cfg.ACCENT)
        self._title_logo.pack(anchor="w")
        self._title_sub = tk.Label(left,
                                   text="NEATLABS™  ·  Security 360, LLC  ·  Service-Disabled Veteran-Owned",
                                   font=("Segoe UI", 13),
                                   bg=_cfg.TITLEBAR, fg=_cfg.MUTED)
        self._title_sub.pack(anchor="w")

        right = tk.Frame(self._titlebar, bg=_cfg.TITLEBAR)
        right.pack(side="right", padx=20)
        self._help_btn = tk.Button(right, text="?  Quick Start",
                                   command=self._show_help,
                                   bg=_cfg.GREEN, fg=_cfg.BG,
                                   activebackground=_cfg.ACCENT,
                                   activeforeground=_cfg.BG,
                                   font=("Segoe UI", 14, "bold"),
                                   relief="flat", cursor="hand2",
                                   bd=0, padx=18, pady=8)
        self._help_btn.pack(side="right", pady=16, padx=(0, 8))
        self._theme_btn = tk.Button(right, text="🌙  Dark Mode",
                                    command=self._toggle_theme,
                                    bg=_cfg.PANEL2, fg=_cfg.TEXT,
                                    activebackground=_cfg.BORDER,
                                    activeforeground=_cfg.ACCENT,
                                    font=("Segoe UI", 14, "bold"),
                                    relief="flat", cursor="hand2",
                                    bd=0, padx=18, pady=8)
        self._theme_btn.pack(side="right", pady=16)
        from synthforge import __version__ as _ver
        self._title_ver = tk.Label(right, text=f"v{_ver}",
                                   font=("Segoe UI", 13),
                                   bg=_cfg.TITLEBAR, fg=_cfg.MUTED)
        self._title_ver.pack(side="right", padx=16, pady=16)

        self._accent_bar = tk.Frame(self.root, bg=_cfg.ACCENT, height=5)
        self._accent_bar.pack(fill="x")

    # ── SIDEBAR ───────────────────────────────────────────────────────────────

    def _build_sidebar(self, parent):
        sidebar = tk.Frame(parent, bg=_cfg.PANEL, width=320)
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_propagate(False)
        tk.Frame(sidebar, bg=_cfg.BORDER, width=2).pack(side="right", fill="y")

        # Search
        tk.Frame(sidebar, bg=_cfg.BORDER, height=1).pack(fill="x")
        sh = tk.Frame(sidebar, bg=_cfg.PANEL2)
        sh.pack(fill="x")
        tk.Label(sh, text="  🔍", bg=_cfg.PANEL2, fg=_cfg.MUTED,
                 font=("Segoe UI", 18)).pack(side="left", pady=10)
        self.search_entry = tk.Entry(sh, textvariable=self.search_var,
                                     bg=_cfg.PANEL2, fg=_cfg.TEXT,
                                     insertbackground=_cfg.ACCENT,
                                     relief="flat", font=("Segoe UI", 15), bd=0)
        self.search_entry.pack(fill="x", expand=True, side="left", padx=8, pady=10)
        self.search_var.trace("w", lambda *_: self._filter_tree())
        tk.Frame(sidebar, bg=_cfg.BORDER, height=1).pack(fill="x")

        tk.Label(sidebar, text="  DATA TYPES", font=("Segoe UI", 14, "bold"),
                 bg=_cfg.PANEL, fg=_cfg.MUTED).pack(anchor="w", padx=4, pady=(8, 2))

        # Scrollable tree
        tree_frame = tk.Frame(sidebar, bg=_cfg.PANEL)
        tree_frame.pack(fill="both", expand=True)
        self.tree_canvas = tk.Canvas(tree_frame, bg=_cfg.PANEL, highlightthickness=0)
        tree_sb = tk.Scrollbar(tree_frame, orient="vertical",
                               command=self.tree_canvas.yview)
        self.tree_canvas.configure(yscrollcommand=tree_sb.set)
        tree_sb.pack(side="right", fill="y")
        self.tree_canvas.pack(fill="both", expand=True)
        self.tree_inner = tk.Frame(self.tree_canvas, bg=_cfg.PANEL)
        self.tree_canvas.create_window((0, 0), window=self.tree_inner, anchor="nw")
        self.tree_inner.bind("<Configure>", lambda e: self.tree_canvas.configure(
            scrollregion=self.tree_canvas.bbox("all")))
        self.tree_canvas.bind("<MouseWheel>",
                              lambda e: self.tree_canvas.yview_scroll(
                                  -1 if e.delta > 0 else 1, "units"))
        self._cat_frames  = {}
        self._sub_buttons = {}
        self._populate_tree()

        # Presets
        tk.Frame(sidebar, bg=_cfg.BORDER, height=2).pack(fill="x")
        tk.Label(sidebar, text="  PRESETS", font=("Segoe UI", 14, "bold"),
                 bg=_cfg.PANEL, fg=_cfg.MUTED).pack(anchor="w", padx=4, pady=(8, 4))
        self._preset_lb = tk.Listbox(sidebar, bg=_cfg.PANEL2, fg=_cfg.TEXT, height=3,
                                     relief="flat", font=("Segoe UI", 15),
                                     selectbackground=_cfg.ACCENT2,
                                     activestyle="none", bd=0, highlightthickness=0)
        self._preset_lb.pack(fill="x", padx=8)
        self._refresh_preset_list()
        self._preset_lb.bind("<Double-Button-1>", self._load_preset)

        pbf = tk.Frame(sidebar, bg=_cfg.PANEL)
        pbf.pack(fill="x", padx=8, pady=6)
        self._btn(pbf, "💾 Save", self._save_preset, _cfg.ACCENT2,
                  fg="white", font=("Segoe UI", 16, "bold")).pack(
            side="left", expand=True, fill="x", padx=2, ipady=6)
        self._btn(pbf, "📂 Load", self._load_preset, _cfg.ACCENT,
                  fg=_cfg.BG, font=("Segoe UI", 16, "bold")).pack(
            side="left", expand=True, fill="x", padx=2, ipady=6)
        self._btn(pbf, "🗑 Del", self._del_preset, _cfg.RED,
                  fg="white", font=("Segoe UI", 16, "bold")).pack(
            side="left", expand=True, fill="x", padx=2, ipady=6)
        tk.Frame(sidebar, bg=_cfg.BORDER, height=1).pack(fill="x")

    def _populate_tree(self, filter_text: str = ""):
        for w in self.tree_inner.winfo_children():
            w.destroy()
        self._cat_frames.clear()
        self._sub_buttons.clear()
        ft = filter_text.lower().strip()
        for cat_id, label, icon, subs in CATEGORIES:
            filtered = [s for s in subs if ft in s.lower() or ft in label.lower()] if ft else subs
            if not filtered:
                continue
            cf   = tk.Frame(self.tree_inner, bg=_cfg.PANEL)
            cf.pack(fill="x", pady=(2, 0))
            expanded = bool(ft) or self._selected_cat == cat_id
            head = tk.Button(cf,
                             text=f"  {icon}  {label}",
                             font=("Segoe UI", 17, "bold"),
                             bg=_cfg.PANEL2, fg=_cfg.TEXT,
                             activebackground=_cfg.BORDER, activeforeground=_cfg.ACCENT,
                             relief="flat", anchor="w",
                             command=lambda c=cat_id: self._toggle_cat(c))
            head.pack(fill="x", ipady=14, ipadx=8)
            sub_frame = tk.Frame(cf, bg=_cfg.PANEL)
            if expanded:
                sub_frame.pack(fill="x")
            self._cat_frames[cat_id] = (head, sub_frame, expanded)
            for sub in filtered:
                is_sel = self._selected_sub == sub
                btn = tk.Button(sub_frame,
                                text=f"       › {sub}",
                                font=("Segoe UI", 16),
                                bg=_cfg.TREE_SEL if is_sel else _cfg.PANEL,
                                fg=_cfg.ACCENT if is_sel else _cfg.TEXT2,
                                activebackground=_cfg.TREE_SEL,
                                activeforeground=_cfg.ACCENT,
                                relief="flat", anchor="w",
                                command=lambda s=sub, c=cat_id: self._select_subcat(c, s))
                btn.pack(fill="x", ipady=11)
                self._sub_buttons[sub] = btn
        tk.Frame(self.tree_inner, bg=_cfg.PANEL, height=10).pack()

    def _filter_tree(self):
        self._populate_tree(self.search_var.get())

    def _toggle_cat(self, cat_id):
        if cat_id not in self._cat_frames:
            return
        head, sub_frame, expanded = self._cat_frames[cat_id]
        if expanded:
            sub_frame.pack_forget()
        else:
            sub_frame.pack(fill="x")
        self._cat_frames[cat_id] = (head, sub_frame, not expanded)

    def _select_subcat(self, cat_id, subcat):
        self._selected_cat = cat_id
        self._selected_sub = subcat
        self.current_subcat.set(subcat)
        self._populate_tree(self.search_var.get())
        self._update_config_label()
        self.status_var.set(f"Selected: {subcat}  •  Set record count and click ⚡ GENERATE")

    # ── CENTER ────────────────────────────────────────────────────────────────

    def _build_center(self, parent):
        center = tk.Frame(parent, bg=_cfg.BG)
        center.grid(row=0, column=1, sticky="nsew")

        # Config card
        config = tk.Frame(center, bg=_cfg.PANEL2)
        config.pack(fill="x", padx=8, pady=(8, 0))

        r1 = tk.Frame(config, bg=_cfg.PANEL2)
        r1.pack(fill="x", padx=16, pady=(12, 4))
        self.config_title = tk.Label(r1, text="← Select a data type from the left panel",
                                     font=("Segoe UI", 15, "bold"),
                                     bg=_cfg.PANEL2, fg=_cfg.ACCENT)
        self.config_title.pack(side="left")

        # Controls row
        r2a = tk.Frame(config, bg=_cfg.PANEL2)
        r2a.pack(fill="x", padx=16, pady=(0, 6))

        tk.Label(r2a, text="Records:", font=("Segoe UI", 13, "bold"),
                 bg=_cfg.PANEL2, fg=_cfg.TEXT2).pack(side="left", padx=(0, 5))
        tk.Spinbox(r2a, from_=1, to=100000,
                   textvariable=self.current_count,
                   width=6, bg=_cfg.BG2, fg=_cfg.ACCENT,
                   font=("Segoe UI", 14, "bold"),
                   insertbackground=_cfg.ACCENT, relief="flat", bd=2,
                   buttonbackground=_cfg.PANEL2).pack(side="left", padx=(0, 8), ipady=4)

        for lbl, val in [("10",10),("50",50),("100",100),("500",500),("1K",1000),("5K",5000),("10K",10000)]:
            self._btn(r2a, lbl, lambda v=val: self.current_count.set(v),
                      _cfg.PANEL, fg=_cfg.TEXT, font=("Segoe UI", 12, "bold"),
                      w=4).pack(side="left", padx=1, ipady=4)

        tk.Frame(r2a, bg=_cfg.BORDER, width=2).pack(side="left", fill="y", padx=10)

        tk.Label(r2a, text="Format:", font=("Segoe UI", 13, "bold"),
                 bg=_cfg.PANEL2, fg=_cfg.TEXT2).pack(side="left", padx=(0, 5))
        fmt_menu = tk.OptionMenu(r2a, self.current_format, *EXPORT_FORMATS)
        fmt_menu.config(bg=_cfg.BG2, fg=_cfg.ACCENT, activebackground=_cfg.PANEL,
                        activeforeground=_cfg.ACCENT, font=("Segoe UI", 13),
                        relief="flat", bd=0, highlightthickness=0, padx=8, pady=4)
        fmt_menu["menu"].config(bg=_cfg.PANEL2, fg=_cfg.TEXT,
                                activebackground=_cfg.ACCENT2, activeforeground="white",
                                font=("Segoe UI", 13))
        fmt_menu.pack(side="left", padx=(0, 10))

        tk.Label(r2a, text="Seed:", font=("Segoe UI", 13, "bold"),
                 bg=_cfg.PANEL2, fg=_cfg.TEXT2).pack(side="left", padx=(0, 5))
        tk.Entry(r2a, textvariable=self.seed_var, width=7,
                 bg=_cfg.BG2, fg=_cfg.ACCENT, insertbackground=_cfg.ACCENT,
                 relief="flat", font=("Segoe UI", 13)).pack(side="left", ipady=4)

        # Action buttons
        r2b = tk.Frame(config, bg=_cfg.PANEL2)
        r2b.pack(fill="x", padx=16, pady=(0, 12))

        self._btn(r2b, "⚡  GENERATE", self._generate, _cfg.ACCENT2,
                  fg="white", font=("Segoe UI", 14, "bold")).pack(
            side="left", padx=(0, 6), ipady=8, ipadx=10)
        self._btn(r2b, "💾  Export File", self._export_file, _cfg.ACCENT,
                  fg=_cfg.BG, font=("Segoe UI", 13, "bold")).pack(
            side="left", padx=(0, 4), ipady=8, ipadx=8)
        self._btn(r2b, "📋  Copy", self._copy_clipboard, _cfg.PANEL,
                  fg=_cfg.TEXT, font=("Segoe UI", 13)).pack(
            side="left", padx=(0, 4), ipady=8, ipadx=8)
        # Fix 4+6: store ref so we can disable it; show (10) so user knows the limit
        self._gpt_btn = self._btn(r2b, "🤖  GPT Enrich (10)", self._gpt_enrich, "#2a1a40",
                                  fg="#cc88ff", font=("Segoe UI", 13, "bold"))
        if not HAS_OPENAI:
            self._gpt_btn.config(state="disabled", fg="#6a4a80",
                                 text="🤖  GPT Enrich (pip install openai)")
        self._gpt_btn.pack(side="left", ipady=8, ipadx=8)

        # Scenario toggle row
        r3_outer = tk.Frame(config, bg=_cfg.PANEL2)
        r3_outer.pack(fill="x", padx=16, pady=(0, 12))
        tk.Frame(r3_outer, bg=_cfg.BORDER, height=1).pack(fill="x", pady=(0, 0))

        r3 = tk.Frame(r3_outer, bg=_cfg.PANEL)
        r3.pack(fill="x", pady=(4, 0))

        self._scenario_check = tk.Checkbutton(
            r3, text="🎭  SCENARIO MODE",
            variable=self.scenario_mode, command=self._toggle_scenario_ui,
            bg=_cfg.PANEL, fg=_cfg.YELLOW, selectcolor=_cfg.PANEL,
            activebackground=_cfg.PANEL, activeforeground=_cfg.YELLOW,
            font=("Segoe UI", 14, "bold"))
        self._scenario_check.pack(side="left", padx=(10, 4), pady=8)

        tk.Label(r3, text="vs  STANDARD MODE",
                 font=("Segoe UI", 11), bg=_cfg.PANEL, fg=_cfg.MUTED).pack(
            side="left", padx=(0, 16), pady=8)

        tk.Label(r3, text="Attack Chain:", font=("Segoe UI", 12, "bold"),
                 bg=_cfg.PANEL, fg=_cfg.TEXT2).pack(side="left", padx=(0, 5), pady=8)

        self._scenario_menu = tk.OptionMenu(r3, self.scenario_type, *SCENARIOS)
        self._scenario_menu.config(bg=_cfg.BG2, fg=_cfg.YELLOW,
                                   activebackground=_cfg.PANEL,
                                   activeforeground=_cfg.YELLOW,
                                   font=("Segoe UI", 13, "bold"),
                                   relief="flat", bd=0, highlightthickness=0,
                                   padx=10, pady=5, state="disabled")
        self._scenario_menu["menu"].config(bg=_cfg.PANEL2, fg=_cfg.YELLOW,
                                           activebackground=_cfg.ACCENT2,
                                           activeforeground="white",
                                           font=("Segoe UI", 13))
        self._scenario_menu.pack(side="left", padx=(0, 12), pady=8)

        self._scenario_badge = tk.Label(
            r3, text="⬤  OFF — random records",
            font=("Segoe UI", 11), bg=_cfg.PANEL, fg=_cfg.MUTED)
        self._scenario_badge.pack(side="left", padx=8)

        # Progress bar
        pb_wrap = tk.Frame(center, bg=_cfg.BG, height=8)
        pb_wrap.pack(fill="x", padx=8, pady=0)
        pb_wrap.pack_propagate(False)
        self.progress_canvas = tk.Canvas(pb_wrap, bg=_cfg.BORDER, height=8,
                                         highlightthickness=0)
        self.progress_canvas.pack(fill="x")

        # Preview toolbar
        pmf = tk.Frame(center, bg=_cfg.PANEL2)
        pmf.pack(fill="x", padx=8, pady=(4, 0))

        tk.Label(pmf, text="  PREVIEW:", font=("Segoe UI", 14, "bold"),
                 bg=_cfg.PANEL2, fg=_cfg.MUTED).pack(side="left", pady=10)
        for mode in ["Table", "Raw", "JSON"]:
            tk.Radiobutton(pmf, text=f"  {mode}  ",
                           variable=self.preview_mode, value=mode,
                           command=self._refresh_preview,
                           bg=_cfg.PANEL2, fg=_cfg.TEXT2,
                           selectcolor=_cfg.TREE_SEL,
                           activebackground=_cfg.PANEL2, activeforeground=_cfg.ACCENT,
                           font=("Segoe UI", 14, "bold"),
                           indicatoron=0, relief="flat",
                           padx=10, pady=6).pack(side="left", padx=3, pady=4)

        self.record_count_label = tk.Label(pmf, text="No records generated",
                                           font=("Segoe UI", 13),
                                           bg=_cfg.PANEL2, fg=_cfg.MUTED)
        self.record_count_label.pack(side="right", padx=14)

        # Preview area
        preview_outer = tk.Frame(center, bg=_cfg.BG2)
        preview_outer.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        self.table_frame = tk.Frame(preview_outer, bg=_cfg.BG2)
        self.table_frame.pack(fill="both", expand=True)
        self._build_table()

        self.text_preview = scrolledtext.ScrolledText(
            preview_outer, bg=_cfg.BG2, fg=_cfg.MONO_FG,
            insertbackground=_cfg.MONO_FG, font=MONO_F,
            relief="flat", bd=0, padx=12, pady=8)

    def _build_table(self):
        for w in self.table_frame.winfo_children():
            w.destroy()
        f   = self.table_frame
        vsb = tk.Scrollbar(f, orient="vertical")
        hsb = tk.Scrollbar(f, orient="horizontal")
        self.tree_table = ttk.Treeview(f, yscrollcommand=vsb.set,
                                       xscrollcommand=hsb.set,
                                       style="Custom.Treeview")
        style = ttk.Style()
        style.theme_use("default")
        style.configure("Custom.Treeview",
                        background=_cfg.BG2, foreground=_cfg.TEXT,
                        fieldbackground=_cfg.BG2, borderwidth=0,
                        rowheight=28, font=MONO_F)
        style.configure("Custom.Treeview.Heading",
                        background=_cfg.PANEL, foreground=_cfg.ACCENT,
                        font=("Segoe UI", 13, "bold"), borderwidth=0, relief="flat")
        style.map("Custom.Treeview",
                  background=[("selected", _cfg.TREE_SEL)],
                  foreground=[("selected", _cfg.ACCENT)])
        vsb.config(command=self.tree_table.yview)
        hsb.config(command=self.tree_table.xview)
        vsb.pack(side="right", fill="y")
        hsb.pack(side="bottom", fill="x")
        self.tree_table.pack(fill="both", expand=True)

    # ── RIGHT PANEL ────────────────────────────────────────────────────────────

    def _build_rightpanel(self, parent):
        outer = tk.Frame(parent, bg=_cfg.PANEL, width=300)
        outer.grid(row=0, column=2, sticky="nsew")
        outer.grid_propagate(False)
        tk.Frame(outer, bg=_cfg.BORDER, width=2).pack(side="left", fill="y")

        right_wrap = tk.Frame(outer, bg=_cfg.PANEL)
        right_wrap.pack(fill="both", expand=True)
        vsb  = tk.Scrollbar(right_wrap, orient="vertical")
        vsb.pack(side="right", fill="y")
        canv = tk.Canvas(right_wrap, bg=_cfg.PANEL, highlightthickness=0,
                         yscrollcommand=vsb.set)
        canv.pack(side="left", fill="both", expand=True)
        vsb.config(command=canv.yview)
        right = tk.Frame(canv, bg=_cfg.PANEL)
        rwin  = canv.create_window((0, 0), window=right, anchor="nw")

        def _resize(e=None):
            w = canv.winfo_width()
            if w > 1:
                canv.itemconfig(rwin, width=w)
            canv.configure(scrollregion=canv.bbox("all"))

        right.bind("<Configure>", _resize)
        canv.bind("<Configure>", _resize)
        canv.bind("<MouseWheel>",
                  lambda e: canv.yview_scroll(-1 if e.delta > 0 else 1, "units"))
        outer.update_idletasks()
        _resize()

        def section(text):
            tk.Frame(right, bg=_cfg.BORDER, height=1).pack(fill="x", pady=(8, 0))
            tk.Label(right, text=f"  {text}",
                     font=("Segoe UI", 13, "bold"),
                     bg=_cfg.PANEL, fg=_cfg.MUTED).pack(anchor="w", pady=(5, 3))

        section("OPENAI API KEY")
        api_frame = tk.Frame(right, bg=_cfg.PANEL2)
        api_frame.pack(fill="x", padx=8, pady=(0, 2))
        tk.Entry(api_frame, textvariable=self.api_key_var, show="*",
                 bg=_cfg.PANEL2, fg=_cfg.ACCENT, insertbackground=_cfg.ACCENT,
                 relief="flat", font=("Segoe UI", 13), bd=0).pack(
            fill="x", padx=8, pady=6)
        tk.Label(right, text="  pip install openai",
                 font=("Segoe UI", 11), bg=_cfg.PANEL, fg=_cfg.MUTED).pack(anchor="w")

        section("SESSION STATS")
        self.stats_labels = {}
        for stat in ["Total Generated", "Last Count", "Last Type", "Export Format", "Elapsed (ms)"]:
            sf = tk.Frame(right, bg=_cfg.PANEL)
            sf.pack(fill="x", padx=10, pady=2)
            tk.Label(sf, text=stat + ":", font=("Segoe UI", 12),
                     bg=_cfg.PANEL, fg=_cfg.TEXT2, anchor="w", width=15).pack(side="left")
            lbl = tk.Label(sf, text="—", font=("Segoe UI", 12, "bold"),
                           bg=_cfg.PANEL, fg=_cfg.ACCENT, anchor="w")
            lbl.pack(side="left")
            self.stats_labels[stat] = lbl

        section("COVERAGE")
        for cat_id, label, icon, subs in CATEGORIES:
            cf = tk.Frame(right, bg=_cfg.PANEL)
            cf.pack(fill="x", padx=10, pady=2)
            tk.Label(cf, text=f"{icon} {label[:18]}",
                     font=("Segoe UI", 12), bg=_cfg.PANEL, fg=_cfg.TEXT2,
                     anchor="w").pack(side="left", fill="x", expand=True)
            tk.Label(cf, text=str(len(subs)),
                     font=("Segoe UI", 12, "bold"),
                     bg=_cfg.PANEL, fg=_cfg.ACCENT).pack(side="right")
        total = sum(len(s) for _, _, _, s in CATEGORIES)
        tk.Frame(right, bg=_cfg.BORDER, height=1).pack(fill="x", pady=(6, 0))
        tk.Label(right, text=f"  ⚡  {total} Total Data Types",
                 font=("Segoe UI", 13, "bold"), bg=_cfg.PANEL, fg=_cfg.GREEN).pack(
            anchor="w", pady=4)

        section("QUICK ACTIONS")
        for lbl, cmd, bg_c, fg_c in [
            ("🗂  Generate All Types", self._generate_all,                     _cfg.ACCENT2, "white"),
            ("🌐  Export as HTML",     lambda: self._export_fmt("HTML Report"), _cfg.ACCENT,  _cfg.BG),
            ("🗑  Clear Preview",      self._clear_preview,                     _cfg.PANEL2,  _cfg.TEXT2),
        ]:
            self._btn(right, lbl, cmd, bg_c, fg=fg_c,
                      font=("Segoe UI", 13, "bold")).pack(
                fill="x", padx=8, pady=3, ipady=7)

    # ── STATUS BAR ────────────────────────────────────────────────────────────

    def _build_statusbar(self):
        self._statusbar = tk.Frame(self.root, bg=_cfg.STATUSBAR, height=36)
        self._statusbar.pack(fill="x", side="bottom")
        self._statusbar.pack_propagate(False)
        tk.Frame(self._statusbar, bg=_cfg.ACCENT2, width=5).pack(side="left", fill="y")
        self._status_lbl = tk.Label(self._statusbar, textvariable=self.status_var,
                                    font=("Segoe UI", 14),
                                    bg=_cfg.STATUSBAR, fg=_cfg.TEXT2)
        self._status_lbl.pack(side="left", padx=12)
        self._brand_lbl = tk.Label(self._statusbar,
                                   text="NEATLABS™  SYNTHFORGE  ·  Security 360, LLC  ·  SDVOSB",
                                   font=("Segoe UI", 13),
                                   bg=_cfg.STATUSBAR, fg=_cfg.MUTED)
        self._brand_lbl.pack(side="right", padx=14)

    # ── HELPERS ───────────────────────────────────────────────────────────────

    def _btn(self, parent, text, cmd, bg=None, fg=None, font=BODY_F, w=None):
        bg = bg or _cfg.PANEL2
        fg = fg or _cfg.TEXT
        kw = dict(text=text, command=cmd, bg=bg, fg=fg,
                  activebackground=_cfg.BORDER, activeforeground=_cfg.ACCENT,
                  font=font, relief="flat", cursor="hand2", bd=0, pady=5, padx=8)
        if w:
            kw["width"] = w
        return tk.Button(parent, **kw)

    def _update_config_label(self):
        sub = self.current_subcat.get()
        self.config_title.config(
            text=f"⚡  {sub}" if sub else "Select a data type →")

    def _refresh_preset_list(self):
        self._preset_lb.delete(0, "end")
        for name in self.presets:
            self._preset_lb.insert("end", name)

    def _set_progress(self, pct: float):
        self.progress_canvas.delete("all")
        w = self.progress_canvas.winfo_width() or 800
        fill_w = int(w * pct)
        if fill_w > 0:
            self.progress_canvas.create_rectangle(
                0, 0, fill_w, 4, fill=_cfg.ACCENT, outline="")

    # ── GENERATE ─────────────────────────────────────────────────────────────

    def _toggle_scenario_ui(self):
        on = self.scenario_mode.get()
        self._scenario_menu.config(state="normal" if on else "disabled")
        self._update_scenario_badge()
        if on:
            # Fix 1: config title reflects active scenario, not sidebar selection
            self.config_title.config(text=f"🎭  {self.scenario_type.get()}")
            self.status_var.set(f"🎭 Scenario Mode ON — {self.scenario_type.get()} — click ⚡ GENERATE")
        else:
            self._update_config_label()  # restore sidebar selection label
            self.status_var.set("Scenario Mode OFF — standard random generation")

    def _update_scenario_badge(self):
        """Fix 2: single method drives the badge — called on toggle AND dropdown change."""
        if not hasattr(self, "_scenario_badge"):
            return   # called before widget exists during __init__ trace setup
        on = self.scenario_mode.get()
        if on:
            sc = self.scenario_type.get()
            self._scenario_badge.config(text=f"⬤  ON — {sc}", fg=_cfg.YELLOW)
            # Also keep config title in sync when scenario changes while mode is on
            if hasattr(self, "config_title"):
                self.config_title.config(text=f"🎭  {sc}")
        else:
            self._scenario_badge.config(text="⬤  OFF — random records", fg=_cfg.MUTED)

    def _generate(self):
        import random as _random
        count = self.current_count.get()
        seed  = self.seed_var.get().strip()
        if seed:
            try:
                _random.seed(int(seed))
            except ValueError:
                _random.seed(seed)

        if self.scenario_mode.get():
            scenario = self.scenario_type.get()
            self.status_var.set(f"🎭  Generating scenario: {scenario} ({count:,} records) ...")
            self._set_progress(0)
            threading.Thread(
                target=self._scenario_worker, args=(scenario, count), daemon=True
            ).start()
        else:
            sub = self.current_subcat.get()
            if not sub:
                messagebox.showwarning("SYNTHFORGE", "Select a data type first.")
                return
            self.status_var.set(f"Generating {count:,} × {sub} ...")
            self._set_progress(0)
            threading.Thread(
                target=self._gen_worker, args=(sub, count), daemon=True
            ).start()

    def _gen_worker(self, sub: str, count: int):
        t0 = time.time()
        try:
            records = generate_records(sub, count)
            elapsed = int((time.time() - t0) * 1000)
            self.current_records = records
            self.root.after(0, lambda: self._gen_done(sub, count, records, elapsed))
        except Exception as exc:
            self.root.after(0, lambda: self.status_var.set(f"Error: {exc}"))

    def _scenario_worker(self, scenario: str, count: int):
        t0 = time.time()
        try:
            records = generate_scenario(scenario, count)
            elapsed = int((time.time() - t0) * 1000)
            self.current_records = records
            self.root.after(0, lambda: self._gen_done(scenario, count, records, elapsed))
        except Exception as exc:
            self.root.after(0, lambda: self.status_var.set(f"Scenario error: {exc}"))

    def _gen_done(self, sub: str, count: int, records: list, elapsed: int):
        self._total_generated += count
        self.stats_labels["Total Generated"].config(text=f"{self._total_generated:,}")
        self.stats_labels["Last Count"].config(text=f"{count:,}")
        self.stats_labels["Last Type"].config(text=sub[:22])
        self.stats_labels["Export Format"].config(text=self.current_format.get())
        self.stats_labels["Elapsed (ms)"].config(text=f"{elapsed:,}")
        n_fields = len(records[0]) if records else 0
        self.record_count_label.config(
            text=f"{count:,} records  •  {n_fields} fields")
        self._set_progress(1.0)
        self.status_var.set(f"✓  Generated {count:,} × {sub}  in {elapsed:,} ms")
        self._refresh_preview()

    # ── PREVIEW ───────────────────────────────────────────────────────────────

    def _refresh_preview(self):
        mode = self.preview_mode.get()
        if mode == "Table":
            self._show_table()
        elif mode == "Raw":
            self._show_raw()
        else:
            self._show_json()

    def _show_table(self):
        self.text_preview.pack_forget()
        self.table_frame.pack(fill="both", expand=True)
        if not self.current_records:
            return
        self._build_table()
        tv   = self.tree_table
        keys = list(self.current_records[0].keys())
        tv["columns"] = keys
        tv["show"]    = "headings"
        for k in keys:
            tv.heading(k, text=k, anchor="w")
            tv.column(k, width=120, anchor="w", stretch=True)
        for r in self.current_records[:500]:
            vals = [str(r.get(k, ""))[:80] for k in keys]
            tv.insert("", "end", values=vals)
        if len(self.current_records) > 500:
            self.status_var.set(
                self.status_var.get() + f"  (showing 500 of {len(self.current_records):,})")

    def _show_raw(self):
        # Fix 3: scenario records are mixed types — Raw Log needs a single subcat hint.
        # Fall back to JSON preview which always works cleanly for mixed sets.
        if self.scenario_mode.get() and self.current_records:
            self._show_json()
            return
        self.table_frame.pack_forget()
        self.text_preview.pack(fill="both", expand=True)
        sub = self.current_subcat.get()
        from synthforge.export import export_raw_log
        raw = export_raw_log(self.current_records, sub)
        self.text_preview.delete("1.0", "end")
        self.text_preview.insert("1.0", raw[:200000])

    def _show_json(self):
        self.table_frame.pack_forget()
        self.text_preview.pack(fill="both", expand=True)
        import json
        j = json.dumps(self.current_records[:100], indent=2, default=str)
        self.text_preview.delete("1.0", "end")
        self.text_preview.insert("1.0", j[:200000])

    # ── EXPORT ────────────────────────────────────────────────────────────────

    def _export_file(self):
        if not self.current_records:
            messagebox.showwarning("SYNTHFORGE", "Generate records first.")
            return
        fmt  = self.current_format.get()
        sub  = self.current_subcat.get() or "data"
        ext  = EXPORT_EXTENSIONS.get(fmt, ".txt")
        fname = f"synthforge_{sub.replace(' ','_').replace('/','_').replace('–','')}_{len(self.current_records)}{ext}"
        path  = filedialog.asksaveasfilename(
            initialfile=fname, defaultextension=ext,
            filetypes=[(fmt, "*" + ext), ("All", "*.*")])
        if not path:
            return
        content = do_export(self.current_records, sub, fmt)
        Path(path).write_text(content, encoding="utf-8")
        self.status_var.set(f"✓  Exported {len(self.current_records):,} records → {path}")

    def _export_fmt(self, fmt: str):
        self.current_format.set(fmt)
        self._export_file()

    def _copy_clipboard(self):
        if not self.current_records:
            messagebox.showwarning("SYNTHFORGE", "Generate records first.")
            return
        sub     = self.current_subcat.get()
        content = do_export(self.current_records[:200], sub, self.current_format.get())
        self.root.clipboard_clear()
        self.root.clipboard_append(content[:50000])
        self.status_var.set(
            f"✓  Copied {min(200, len(self.current_records)):,} records to clipboard")

    # ── GPT ENRICHMENT ────────────────────────────────────────────────────────

    def _gpt_enrich(self):
        if not self.current_records:
            messagebox.showwarning("SYNTHFORGE", "Generate records first.")
            return
        if self._enriching:  # Fix 5: block concurrent calls
            messagebox.showinfo("SYNTHFORGE", "Enrichment already in progress — please wait.")
            return
        if not HAS_OPENAI:
            messagebox.showerror("SYNTHFORGE",
                                 "openai package not installed.\n\nRun: pip install openai")
            return
        key = self.api_key_var.get().strip()
        if not key:
            messagebox.showwarning("SYNTHFORGE", "Enter an OpenAI API key first.")
            return
        sub = self.current_subcat.get()
        self._enriching = True
        self._gpt_btn.config(state="disabled", text="🤖  Enriching…")  # Fix 5
        self.status_var.set("🤖  Sending first 10 records to GPT-4.1-nano for enrichment ...")
        # Fix 7: pass full list — enrichment.py owns the [:10] slice in one place
        threading.Thread(
            target=enrich_with_gpt,
            args=(self.current_records, sub, key, self._gpt_callback),
            daemon=True,
        ).start()

    def _gpt_callback(self, enriched: list, err):
        self._enriching = False  # Fix 5: always reset guard
        self._gpt_btn.config(state="normal", text="🤖  GPT Enrich (10)")
        if err:
            self.root.after(0, lambda: self.status_var.set(f"GPT error: {err}"))
        else:
            n = len(enriched)
            self.current_records = enriched + self.current_records[n:]
            self.root.after(0, lambda: (
                self.status_var.set(f"✓  GPT enrichment complete — first {n} records enriched"),
                self._refresh_preview(),
            ))

    # ── GENERATE ALL ─────────────────────────────────────────────────────────

    def _generate_all(self):
        ans = messagebox.askyesno(
            "SYNTHFORGE",
            "Generate 10 records for every data type and save as JSON files?\n"
            "Select an output folder to proceed.")
        if not ans:
            return
        path = filedialog.askdirectory(title="Select output folder")
        if not path:
            return
        self.status_var.set("Generating all types…")
        threading.Thread(
            target=self._generate_all_worker, args=(path,), daemon=True
        ).start()

    def _generate_all_worker(self, path: str):
        import json as _json
        total = 0
        for _, _, _, subs in CATEGORIES:
            for sub in subs:
                recs  = generate_records(sub, 10)
                fname = sub.replace(" ","_").replace("/","_").replace("–","") + ".json"
                try:
                    (Path(path) / fname).write_text(
                        _json.dumps(recs, indent=2, default=str), encoding="utf-8")
                    total += 10
                except OSError:
                    pass
        self.root.after(0, lambda: messagebox.showinfo(
            "SYNTHFORGE",
            f"✓ Generated {total:,} total records.\nSaved to:\n{path}"))
        self.root.after(0, lambda: self.status_var.set(
            f"✓ Generate All complete — {total:,} records saved"))

    # ── PRESETS ───────────────────────────────────────────────────────────────

    def _save_preset(self):
        sub = self.current_subcat.get()
        if not sub:
            return
        import tkinter.simpledialog as sd
        name = sd.askstring("Save Preset", "Preset name:", initialvalue=sub)
        if not name:
            return
        self.presets[name] = {
            "subcat": sub,
            "count":  self.current_count.get(),
            "format": self.current_format.get(),
        }
        save_presets(self.presets)
        self._refresh_preset_list()
        self.status_var.set(f"✓  Preset '{name}' saved")

    def _load_preset(self, _=None):
        sel = self._preset_lb.curselection()
        if not sel:
            return
        name = self._preset_lb.get(sel[0])
        p    = self.presets.get(name, {})
        if "subcat" in p:
            self.current_subcat.set(p["subcat"])
            self._selected_sub = p["subcat"]
            self._update_config_label()
        if "count"  in p: self.current_count.set(p["count"])
        if "format" in p: self.current_format.set(p["format"])
        self._populate_tree()
        self.status_var.set(f"✓  Preset '{name}' loaded")

    def _del_preset(self):
        sel = self._preset_lb.curselection()
        if not sel:
            return
        name = self._preset_lb.get(sel[0])
        del self.presets[name]
        save_presets(self.presets)
        self._refresh_preset_list()

    # ── MISC ─────────────────────────────────────────────────────────────────

    def _clear_preview(self):
        self.current_records = []
        self._build_table()
        self.text_preview.delete("1.0", "end")
        self.record_count_label.config(text="No records")
        self.status_var.set("Preview cleared")

    # ── HELP / QUICK START ────────────────────────────────────────────────────

    def _show_help(self):
        win = tk.Toplevel(self.root)
        win.title("SYNTHFORGE — Quick Start & Help")
        win.geometry("780x680")
        win.configure(bg=_cfg.BG2)
        win.resizable(True, True)
        win.grab_set()  # modal

        # Header
        hdr = tk.Frame(win, bg=_cfg.ACCENT, height=6)
        hdr.pack(fill="x")
        title_bar = tk.Frame(win, bg=_cfg.PANEL2)
        title_bar.pack(fill="x")
        tk.Label(title_bar, text="⚡  SYNTHFORGE — Quick Start & Help",
                 font=("Segoe UI", 18, "bold"),
                 bg=_cfg.PANEL2, fg=_cfg.ACCENT).pack(side="left", padx=20, pady=14)
        tk.Button(title_bar, text="✕  Close", command=win.destroy,
                  bg=_cfg.ACCENT2, fg="white",
                  activebackground=_cfg.RED, activeforeground="white",
                  font=("Segoe UI", 13, "bold"),
                  relief="flat", cursor="hand2", bd=0,
                  padx=14, pady=6).pack(side="right", padx=16, pady=10)

        # Scrollable content
        outer = tk.Frame(win, bg=_cfg.BG2)
        outer.pack(fill="both", expand=True, padx=0, pady=0)
        vsb  = tk.Scrollbar(outer, orient="vertical")
        vsb.pack(side="right", fill="y")
        canvas = tk.Canvas(outer, bg=_cfg.BG2, highlightthickness=0,
                           yscrollcommand=vsb.set)
        canvas.pack(side="left", fill="both", expand=True)
        vsb.config(command=canvas.yview)
        content = tk.Frame(canvas, bg=_cfg.BG2)
        cwin = canvas.create_window((0, 0), window=content, anchor="nw")

        def _resize(e=None):
            w = canvas.winfo_width()
            if w > 1:
                canvas.itemconfig(cwin, width=w)
            canvas.configure(scrollregion=canvas.bbox("all"))

        content.bind("<Configure>", _resize)
        canvas.bind("<Configure>", _resize)
        canvas.bind("<MouseWheel>",
                    lambda e: canvas.yview_scroll(-1 if e.delta > 0 else 1, "units"))

        P  = 24   # left/right padding
        SW = ("Segoe UI", 13)        # body
        SB = ("Segoe UI", 13, "bold") # bold body
        SH = ("Segoe UI", 15, "bold") # section heading
        SC = ("Courier New", 12)      # code

        def gap(h=8):
            tk.Frame(content, bg=_cfg.BG2, height=h).pack(fill="x")

        def divider():
            gap(6)
            tk.Frame(content, bg=_cfg.BORDER, height=2).pack(fill="x", padx=P)
            gap(10)

        def heading(text, icon=""):
            f = tk.Frame(content, bg=_cfg.PANEL)
            f.pack(fill="x", padx=P, pady=(0, 4))
            tk.Label(f, text=f"  {icon}  {text}" if icon else f"  {text}",
                     font=SH, bg=_cfg.PANEL, fg=_cfg.ACCENT,
                     anchor="w").pack(fill="x", padx=4, pady=8)

        def para(text, color=None):
            tk.Label(content, text=text, font=SW,
                     bg=_cfg.BG2, fg=color or _cfg.TEXT,
                     wraplength=700, justify="left", anchor="w"
                     ).pack(fill="x", padx=P+8, pady=2)

        def bullet(text, bold_part=""):
            f = tk.Frame(content, bg=_cfg.BG2)
            f.pack(fill="x", padx=P+16, pady=1)
            tk.Label(f, text="›", font=SB, bg=_cfg.BG2,
                     fg=_cfg.ACCENT2, width=2).pack(side="left", anchor="n", pady=2)
            lbl_text = f"{bold_part}  {text}" if bold_part else text
            tk.Label(f, text=lbl_text, font=SW, bg=_cfg.BG2,
                     fg=_cfg.TEXT, wraplength=660,
                     justify="left", anchor="w").pack(side="left", fill="x", pady=2)

        def code(text):
            cf = tk.Frame(content, bg=_cfg.PANEL, bd=0)
            cf.pack(fill="x", padx=P+8, pady=4)
            tk.Label(cf, text=f"  {text}",
                     font=SC, bg=_cfg.PANEL, fg=_cfg.MONO_FG,
                     anchor="w", justify="left").pack(fill="x", padx=8, pady=6)

        def kv(key, val, val_color=None):
            f = tk.Frame(content, bg=_cfg.BG2)
            f.pack(fill="x", padx=P+16, pady=1)
            tk.Label(f, text=key, font=SB, bg=_cfg.BG2,
                     fg=_cfg.TEXT2, width=22, anchor="w").pack(side="left")
            tk.Label(f, text=val, font=SW, bg=_cfg.BG2,
                     fg=val_color or _cfg.TEXT, anchor="w",
                     wraplength=500, justify="left").pack(side="left")

        # ── CONTENT ──────────────────────────────────────────────────────────

        gap(16)
        para("SYNTHFORGE generates realistic synthetic cybersecurity data for SOC training, SIEM rule development, CMMC audit prep, red team exercises, and AI/ML model training — entirely offline, no external accounts required.",
             color=_cfg.TEXT2)
        gap(6)

        divider()
        heading("Getting Started in 3 Steps", "🚀")
        gap(4)
        bullet("Pick a data type from the left sidebar  (e.g. Sysmon Events, DNS Query Logs, POAM Entries)", bold_part="Step 1 —")
        bullet("Set your record count using the spinbox or quick-pick buttons (10 / 50 / 100 / 1K …)", bold_part="Step 2 —")
        bullet("Click  ⚡ GENERATE  — records appear in the preview panel instantly", bold_part="Step 3 —")
        gap(4)
        para("Then use  💾 Export File  to save, or  📋 Copy  to paste directly into another tool.")

        divider()
        heading("Data Type Categories", "📂")
        gap(4)
        for cat_id, label, icon, subs in CATEGORIES:
            kv(f"{icon}  {label}", f"{len(subs)} types")

        divider()
        heading("Export Formats", "💾")
        gap(4)
        kv("JSON",            "APIs, Python scripts, Splunk/Elastic ingestion")
        kv("CSV",             "Excel, pandas, bulk database import")
        kv("NDJSON",          "Elasticsearch, Logstash, streaming pipelines")
        kv("SQL INSERT",      "Seed a test database directly")
        kv("XML",             "SIEM / SOAR platform integrations")
        kv("Raw Log Format",  "Log replay, testing parsers and detection rules")
        kv("HTML Report",     "Training handouts, demos, client briefings")

        divider()
        heading("Scenario Mode  🎭", "")
        gap(4)
        para("Standard mode generates random unrelated records. Scenario Mode generates a coherent attack story — all records share the same attacker IP, victim host, username, malware family, and a chronologically advancing timeline.")
        gap(6)
        para("Available scenarios:", color=_cfg.TEXT2)
        from synthforge.scenario import SCENARIOS
        for s in SCENARIOS:
            bullet(s)
        gap(6)
        para("Each record includes  _scenario_phase  and  _scenario_event  fields so you can see exactly where in the kill chain each record sits.")
        gap(4)
        para("To use:  check  🎭 SCENARIO MODE,  pick an attack chain from the dropdown, set record count, click Generate.",
             color=_cfg.TEXT2)

        divider()
        heading("GPT Enrich  🤖", "")
        gap(4)
        para("After generating records, GPT Enrich sends the first 10 to GPT-4.1-nano and adds analyst-layer fields:")
        gap(4)
        kv("analyst_notes",    "Human-readable observation about the event")
        kv("summary",          "One-line description of what happened")
        kv("recommendation",   "What an analyst should do next")
        kv("mitre_technique",  "ATT&CK technique mapping (e.g. T1059.001)")
        kv("next_steps",       "Follow-on investigation actions")
        gap(6)
        para("Requirements:")
        bullet("pip install openai  (any version — old or new API both supported)")
        bullet("Paste your OpenAI API key into the  OPENAI API KEY  field in the right panel")
        bullet("Works with openai==0.28 (legacy) and openai>=1.0 (new client) — auto-detected")

        divider()
        heading("Preview Modes", "👁")
        gap(4)
        kv("Table",  "Scrollable column view — best for browsing many records")
        kv("Raw",    "Plain log lines — paste directly into a log parser or SIEM")
        kv("JSON",   "Pretty-printed JSON — best for API / developer use")
        gap(4)
        para("Note: Raw preview shows JSON for Scenario Mode records (mixed types).", color=_cfg.TEXT2)

        divider()
        heading("Presets", "💾")
        gap(4)
        para("Save your favourite combination of data type + count + format as a named preset. Presets are stored in  ~/.synthforge_presets.json  and persist between sessions.")
        gap(4)
        bullet("💾 Save — saves current selection as a named preset")
        bullet("📂 Load — double-click any preset to restore it")
        bullet("🗑 Del  — removes the selected preset")

        divider()
        heading("Seed (Reproducible Output)", "🌱")
        gap(4)
        para("Enter any number in the Seed field before generating. The same seed + data type + count will always produce identical output — useful for repeatable training scenarios or regression testing.")
        code("Seed: 42  →  same 100 Sysmon records every time")

        divider()
        heading("Generate All Types", "🗂")
        gap(4)
        para("The  🗂 Generate All Types  button in the right panel generates 10 records for every data type (88 total) and saves them as individual JSON files to a folder you choose. Good for bulk dataset creation.")

        divider()
        heading("Keyboard & Tips", "⌨")
        gap(4)
        bullet("Use the  🔍 search box  to filter the sidebar — type 'sysmon', 'aws', 'poam' etc.")
        bullet("Click any category header to expand / collapse it")
        bullet("The  🌙 Dark Mode  button in the top-right switches themes")
        bullet("Export as HTML Report for a self-contained briefing you can email")
        bullet("The status bar at the bottom shows generation time in milliseconds")

        divider()
        heading("About SYNTHFORGE", "ℹ")
        gap(4)
        para("SYNTHFORGE is an open-source tool by NEATLABS™ / Security 360, LLC — a Service-Disabled Veteran-Owned Small Business with 28+ years of federal cybersecurity practitioner experience.")
        gap(4)
        kv("GitHub",   "github.com/neatlabs-ai/synthforge")
        kv("Contact",  "info@neatlabs.ai")
        kv("Website",  "neatlabs.ai")
        from synthforge import __version__ as _ver
        kv("Version",  _ver)

        gap(24)

        # Force scroll region update after all content is packed
        content.update_idletasks()
        canvas.configure(scrollregion=canvas.bbox("all"))

    def _toggle_theme(self):
        new_theme = "light" if _cfg.ACTIVE_THEME == "dark" else "dark"
        apply_theme(new_theme)
        self._theme_btn.config(
            text="☀  Light Mode" if new_theme == "dark" else "🌙  Dark Mode")
        self._recolor_all()
        self.status_var.set(f"✓  Switched to {new_theme.capitalize()} Mode")

    def _recolor_all(self):
        """Recursively repaint all widgets with the current theme."""
        dark  = THEMES["dark"]
        light = THEMES["light"]
        other = dark if _cfg.ACTIVE_THEME == "light" else light
        cur   = THEMES[_cfg.ACTIVE_THEME]

        bg_keys = ["BG","BG2","PANEL","PANEL2","BORDER","TITLEBAR","STATUSBAR","TREE_SEL"]
        fg_keys = ["ACCENT","ACCENT2","GREEN","YELLOW","RED","MUTED","TEXT","TEXT2","MONO_FG"]
        bg_map  = {other[k].lower(): cur[k] for k in bg_keys}
        fg_map  = {other[k].lower(): cur[k] for k in fg_keys}

        def _map_bg(c): return bg_map.get(c.lower(), c) if c else c
        def _map_fg(c):
            m = fg_map.get(c.lower(), c)
            return m if m != c else bg_map.get(c.lower(), c)

        def repaint(widget):
            cls = widget.winfo_class()
            try:
                if cls in ("Frame", "Labelframe"):
                    widget.config(bg=_map_bg(widget.cget("bg")))
                elif cls == "Label":
                    widget.config(bg=_map_bg(widget.cget("bg")),
                                  fg=_map_fg(widget.cget("fg")))
                elif cls == "Button":
                    widget.config(bg=_map_bg(widget.cget("bg")),
                                  fg=_map_fg(widget.cget("fg")),
                                  activebackground=_map_bg(_cfg.BORDER),
                                  activeforeground=_cfg.ACCENT)
                elif cls == "Entry":
                    widget.config(bg=_cfg.BG2, fg=_cfg.ACCENT,
                                  insertbackground=_cfg.ACCENT)
                elif cls in ("Text", "ScrolledText"):
                    widget.config(bg=_cfg.BG2, fg=_cfg.MONO_FG,
                                  insertbackground=_cfg.MONO_FG)
                elif cls == "Canvas":
                    widget.config(bg=_map_bg(widget.cget("bg")))
                elif cls == "Listbox":
                    widget.config(bg=_cfg.PANEL2, fg=_cfg.TEXT,
                                  selectbackground=_cfg.ACCENT2)
                elif cls == "Spinbox":
                    widget.config(bg=_cfg.BG2, fg=_cfg.ACCENT,
                                  insertbackground=_cfg.ACCENT,
                                  buttonbackground=_cfg.PANEL2)
                elif cls == "Radiobutton":
                    widget.config(bg=_cfg.PANEL2, fg=_cfg.TEXT2,
                                  selectcolor=_cfg.PANEL2,
                                  activebackground=_cfg.PANEL2,
                                  activeforeground=_cfg.ACCENT)
                elif cls == "Checkbutton":
                    widget.config(bg=_cfg.PANEL, fg=_cfg.TEXT,
                                  selectcolor=_cfg.PANEL,
                                  activebackground=_cfg.PANEL,
                                  activeforeground=_cfg.ACCENT)
            except tk.TclError:
                pass
            for child in widget.winfo_children():
                repaint(child)

        repaint(self.root)
        # Special overrides
        for widget, attr, val in [
            (self._titlebar,   "bg", _cfg.TITLEBAR),
            (self._title_logo, "bg", _cfg.TITLEBAR),
            (self._title_logo, "fg", _cfg.ACCENT),
            (self._title_sub,  "bg", _cfg.TITLEBAR),
            (self._title_sub,  "fg", _cfg.MUTED),
            (self._title_ver,  "bg", _cfg.TITLEBAR),
            (self._title_ver,  "fg", _cfg.MUTED),
            (self._accent_bar, "bg", _cfg.ACCENT),
            (self._statusbar,  "bg", _cfg.STATUSBAR),
            (self._status_lbl, "bg", _cfg.STATUSBAR),
            (self._status_lbl, "fg", _cfg.TEXT2),
            (self._brand_lbl,  "bg", _cfg.STATUSBAR),
            (self._brand_lbl,  "fg", _cfg.MUTED),
        ]:
            try:
                widget.config(**{attr: val})
            except tk.TclError:
                pass
        # Help and theme buttons always stay their own colors
        try:
            self._help_btn.config(bg=_cfg.GREEN, fg=_cfg.BG,
                                  activebackground=_cfg.ACCENT, activeforeground=_cfg.BG)
            self._theme_btn.config(bg=_cfg.PANEL2, fg=_cfg.TEXT,
                                   activebackground=_cfg.BORDER, activeforeground=_cfg.ACCENT)
        except tk.TclError:
            pass
        try:
            self.text_preview.config(bg=_cfg.BG2, fg=_cfg.MONO_FG,
                                     insertbackground=_cfg.MONO_FG)
        except tk.TclError:
            pass
        self.root.config(bg=_cfg.BG)

        # Rebuild treeview style
        style = ttk.Style()
        style.configure("Custom.Treeview",
                        background=_cfg.BG2, foreground=_cfg.TEXT,
                        fieldbackground=_cfg.BG2, borderwidth=0,
                        rowheight=28, font=MONO_F)
        style.configure("Custom.Treeview.Heading",
                        background=_cfg.PANEL, foreground=_cfg.ACCENT,
                        font=("Segoe UI", 13, "bold"), borderwidth=0, relief="flat")
        style.map("Custom.Treeview",
                  background=[("selected", _cfg.TREE_SEL)],
                  foreground=[("selected", _cfg.ACCENT)])

    def _on_close(self):
        save_presets(self.presets)
        self.root.destroy()

    # ─────────────────────────────────────────────────────────────────────────
    #  RUN
    # ─────────────────────────────────────────────────────────────────────────

    def run(self):
        self.root.mainloop()
