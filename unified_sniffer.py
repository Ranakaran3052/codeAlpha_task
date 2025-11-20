#!/usr/bin/env python3
"""
Unified Packet Sniffer (CLI + Optional GUI)

Features:
- Use Scapy's AsyncSniffer to capture packets on one or multiple interfaces.
- Collect unique Source IPs; for each IP store:
    - first_seen timestamp (ISO format)
    - packet_count (number of times seen)
- Periodic autosave to an output file (default: unique_ips.txt)
- Save-on-exit (Ctrl+C) in CLI mode; Save on Stop in GUI mode
- Optional Tkinter GUI with live updates, Start/Stop, Export
- CLI options to run headless or with GUI

Requirements:
    - Python 3.8+
    - scapy: pip install scapy
    - (GUI) tkinter is included with most Python distributions; if missing, install via OS packages

Examples:
    # CLI (headless), sniff on interface eth0, autosave every 60s
    sudo python3 unified_sniffer.py --iface eth0 --output unique_ips.txt --autosave 60 --nogui

    # GUI mode (default), sniff on interface wlan0, autosave every 30s
    sudo python3 unified_sniffer.py --iface wlan0 --output gui_ips.txt --autosave 30

    # Multiple interfaces (comma-separated)
    sudo python3 unified_sniffer.py --iface eth0,wlan0 --autosave 45

Notes:
    - Root privileges are typically required to sniff (use sudo).
    - If GUI is used, you can Start/Stop from the GUI and export manually.
"""

import argparse
import threading
import time
import signal
import sys
import os
import json
from datetime import datetime
from typing import Dict

# Try importing scapy; give a friendly error if missing
try:
    from scapy.all import AsyncSniffer, IP
except Exception as e:
    print("ERROR: scapy import failed. Install scapy with 'pip install scapy' and run again.")
    print("Import error:", e)
    sys.exit(1)

# Try to import tkinter for optional GUI
try:
    import tkinter as tk
    from tkinter import ttk, messagebox, filedialog
    TK_AVAILABLE = True
except Exception:
    TK_AVAILABLE = False

# ---- Global shared data structures ----
# unique_ips maps ip -> { "first_seen": <ISO timestamp>, "count": <int> }
unique_ips: Dict[str, Dict[str, object]] = {}
unique_ips_lock = threading.Lock()  # protect access across threads

# Configuration defaults (will be replaced by CLI args)
CONFIG = {
    "ifaces": ["eth0"],
    "output_file": "unique_ips.txt",
    "autosave_interval": 60,
    "nogui": False,
    "pcap_filter": None,   # optional BPF-style filter
}

# Sniffer control
sniffer = None  # will hold AsyncSniffer instance
sniffer_running = threading.Event()

# Autosave control
autosave_thread_obj = None
autosave_stop_event = threading.Event()

# ---- Helper functions ----
def now_iso():
    """Return current time as ISO-formatted string."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def process_packet(pkt):
    """
    Callback for each sniffed packet.
    Extracts source IP (if IP layer present), records first-seen time and increments count.
    """
    if not pkt.haslayer(IP):
        return
    src = pkt[IP].src
    with unique_ips_lock:
        if src in unique_ips:
            unique_ips[src]["count"] += 1
        else:
            unique_ips[src] = {"first_seen": now_iso(), "count": 1}
            # Print new detection to console for visibility
            print(f"[+] New IP: {src} @ {unique_ips[src]['first_seen']}")

# ---- Persistence: save and load ----
def save_to_file(path=None):
    """
    Write the unique IPs to an output file.
    Format: tab-separated lines: IP<TAB>FIRST_SEEN<TAB>COUNT
    Also write a JSON companion file (path + .json) for structured data.
    """
    path = path or CONFIG["output_file"]
    try:
        with unique_ips_lock:
            items = sorted(unique_ips.items(), key=lambda kv: kv[0])
            # plain text
            with open(path, "w") as f:
                f.write(f"# saved: {now_iso()}\n")
                f.write("# IP\tFIRST_SEEN\tCOUNT\n")
                for ip, meta in items:
                    f.write(f"{ip}\t{meta['first_seen']}\t{meta['count']}\n")
            # JSON for machine consumption
            jpath = path + ".json"
            with open(jpath, "w") as jf:
                json.dump({"saved": now_iso(), "data": unique_ips}, jf, indent=2)
        print(f"[SAVE] Wrote {len(items)} unique IP(s) to '{path}' (and '{jpath}').")
    except Exception as e:
        print(f"[ERROR] Failed to save to {path}: {e}")

def load_from_file(path=None):
    """
    Optional: load existing IP list from text or json (if present).
    This will merge any existing entries into current unique_ips dictionary.
    """
    path = path or CONFIG["output_file"]
    jpath = path + ".json"
    loaded = 0
    try:
        if os.path.exists(jpath):
            with open(jpath, "r") as jf:
                data = json.load(jf).get("data", {})
                with unique_ips_lock:
                    for ip, meta in data.items():
                        if ip in unique_ips:
                            # keep earliest first_seen, sum counts
                            existing = unique_ips[ip]
                            if meta["first_seen"] < existing["first_seen"]:
                                existing["first_seen"] = meta["first_seen"]
                            existing["count"] += meta.get("count", 0)
                        else:
                            unique_ips[ip] = meta
                        loaded += 1
            print(f"[LOAD] Merged {loaded} entries from '{jpath}'.")
        elif os.path.exists(path):
            # try reading the tab-separated text format
            with open(path, "r") as f:
                with unique_ips_lock:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        parts = line.split("\t")
                        if len(parts) >= 3:
                            ip, first_seen, count = parts[0], parts[1], int(parts[2])
                            if ip in unique_ips:
                                existing = unique_ips[ip]
                                if first_seen < existing["first_seen"]:
                                    existing["first_seen"] = first_seen
                                existing["count"] += count
                            else:
                                unique_ips[ip] = {"first_seen": first_seen, "count": count}
                            loaded += 1
            print(f"[LOAD] Merged {loaded} entries from '{path}'.")
    except Exception as e:
        print(f"[WARN] load_from_file failed: {e}")

# ---- Sniffer lifecycle functions ----
def start_sniffer(ifaces, bpf_filter=None):
    """Start an AsyncSniffer on the given interfaces. If already running, no-op."""
    global sniffer
    if sniffer_running.is_set():
        print("[!] Sniffer already running.")
        return
    print(f"[*] Starting sniffer on interface(s): {ifaces}  filter={bpf_filter}")
    try:
        # AsyncSniffer will call process_packet() for each packet
        sniffer = AsyncSniffer(iface=ifaces, prn=process_packet, store=False, filter=bpf_filter)
        sniffer.start()
        sniffer_running.set()
    except Exception as e:
        print(f"[ERROR] Failed to start sniffer: {e}")
        sniffer = None

def stop_sniffer():
    """Stop AsyncSniffer if running."""
    global sniffer
    if not sniffer_running.is_set():
        print("[!] Sniffer not running.")
        return
    print("[*] Stopping sniffer...")
    try:
        if sniffer:
            sniffer.stop()
            sniffer = None
        sniffer_running.clear()
    except Exception as e:
        print(f"[ERROR] Failed to stop sniffer: {e}")

# ---- Autosave thread ----
def autosave_loop(interval, stop_event, path):
    """Background autosave: saves every `interval` seconds until stop_event is set."""
    if interval <= 0:
        return
    while not stop_event.wait(interval):
        print(f"[AutoSave] Interval reached ({interval}s). Saving...")
        save_to_file(path)

def start_autosave(interval, path):
    global autosave_thread_obj, autosave_stop_event
    if interval <= 0:
        return
    if autosave_thread_obj and autosave_thread_obj.is_alive():
        # already running; restart behavior: stop then start
        autosave_stop_event.set()
        autosave_thread_obj.join()
    autosave_stop_event.clear()
    autosave_thread_obj = threading.Thread(target=autosave_loop, args=(interval, autosave_stop_event, path), daemon=True)
    autosave_thread_obj.start()
    print(f"[AutoSave] Started with interval {interval}s -> {path}")

def stop_autosave():
    global autosave_stop_event, autosave_thread_obj
    autosave_stop_event.set()
    if autosave_thread_obj:
        autosave_thread_obj.join(timeout=2)
    autosave_thread_obj = None
    print("[AutoSave] Stopped.")

# ---- Signal handler for clean CLI exit ----
def cli_signal_handler(sig, frame):
    print("\n[!] Caught interrupt. Stopping and saving...")
    stop_sniffer()
    stop_autosave()
    save_to_file(CONFIG["output_file"])
    sys.exit(0)

# ---- GUI Implementation (Tkinter) ----
class SnifferGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Unified Packet Sniffer")
        self.root.geometry("760x520")
        self.create_widgets()
        # Periodic UI updater
        self.update_loop()

    def create_widgets(self):
        # Top control frame
        control = ttk.Frame(self.root)
        control.pack(fill="x", padx=8, pady=6)

        ttk.Label(control, text="Interfaces (comma-separated):").pack(side="left")
        self.iface_entry = ttk.Entry(control, width=30)
        self.iface_entry.insert(0, ",".join(CONFIG["ifaces"]))
        self.iface_entry.pack(side="left", padx=6)

        ttk.Label(control, text="Filter (BPF):").pack(side="left", padx=(8,0))
        self.filter_entry = ttk.Entry(control, width=25)
        if CONFIG["pcap_filter"]:
            self.filter_entry.insert(0, CONFIG["pcap_filter"])
        self.filter_entry.pack(side="left", padx=6)

        self.start_btn = ttk.Button(control, text="Start", command=self.on_start)
        self.start_btn.pack(side="left", padx=6)
        self.stop_btn = ttk.Button(control, text="Stop", command=self.on_stop, state="disabled")
        self.stop_btn.pack(side="left", padx=6)

        ttk.Label(control, text="Autosave (s):").pack(side="left", padx=(8,0))
        self.autosave_entry = ttk.Entry(control, width=6)
        self.autosave_entry.insert(0, str(CONFIG["autosave_interval"]))
        self.autosave_entry.pack(side="left", padx=4)

        ttk.Label(control, text="Output file:").pack(side="left", padx=(8,0))
        self.out_entry = ttk.Entry(control, width=18)
        self.out_entry.insert(0, CONFIG["output_file"])
        self.out_entry.pack(side="left", padx=4)

        # Tree (list) to show IPs
        columns = ("ip", "first_seen", "count")
        tree_frame = ttk.Frame(self.root)
        tree_frame.pack(fill="both", expand=True, padx=8, pady=(0,8))

        self.tree = ttk.Treeview(tree_frame, columns=columns, show="headings")
        self.tree.heading("ip", text="Source IP")
        self.tree.heading("first_seen", text="First Seen")
        self.tree.heading("count", text="Count")
        self.tree.column("ip", width=180)
        self.tree.column("first_seen", width=200)
        self.tree.column("count", width=80, anchor="center")

        vsb = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree.yview)
        hsb = ttk.Scrollbar(tree_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscroll=vsb.set, xscroll=hsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        tree_frame.rowconfigure(0, weight=1)
        tree_frame.columnconfigure(0, weight=1)

        # Bottom action buttons
        bottom = ttk.Frame(self.root)
        bottom.pack(fill="x", padx=8, pady=(0,8))
        self.export_btn = ttk.Button(bottom, text="Export Now", command=self.export_now)
        self.export_btn.pack(side="left")
        self.clear_btn = ttk.Button(bottom, text="Clear List (keep running)", command=self.clear_list)
        self.clear_btn.pack(side="left", padx=6)
        ttk.Label(bottom, text="Search:").pack(side="left", padx=(10,0))
        self.search_entry = ttk.Entry(bottom, width=20)
        self.search_entry.pack(side="left", padx=4)

        self.status_var = tk.StringVar(value="Idle")
        self.status_label = ttk.Label(bottom, textvariable=self.status_var)
        self.status_label.pack(side="right")

    def on_start(self):
        # read config from entries
        ifaces_str = self.iface_entry.get().strip()
        if not ifaces_str:
            messagebox.showerror("Error", "Please specify at least one interface.")
            return
        ifaces = [s.strip() for s in ifaces_str.split(",") if s.strip()]
        bpf = self.filter_entry.get().strip() or None
        try:
            autosave_int = int(self.autosave_entry.get())
        except ValueError:
            messagebox.showerror("Error", "Autosave must be an integer number of seconds.")
            return
        path = self.out_entry.get().strip() or CONFIG["output_file"]

        # Update global CONFIG
        CONFIG["ifaces"] = ifaces
        CONFIG["pcap_filter"] = bpf
        CONFIG["autosave_interval"] = autosave_int
        CONFIG["output_file"] = path

        # Start sniffer and autosave
        start_sniffer(ifaces, bpf)
        start_autosave(autosave_int, path)

        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.status_var.set(f"Sniffing on {', '.join(ifaces)}")

    def on_stop(self):
        stop_sniffer()
        stop_autosave()
        save_to_file(CONFIG["output_file"])
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.status_var.set("Stopped (saved)")

    def export_now(self):
        # prompt for filename
        out = filedialog.asksaveasfilename(title="Export IPs As",
                                           defaultextension=".txt",
                                           initialfile=CONFIG["output_file"],
                                           filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
        if out:
            save_to_file(out)
            messagebox.showinfo("Export", f"Exported to {out}")

    def clear_list(self):
        if not messagebox.askyesno("Clear List", "Clear the in-memory list of discovered IPs? (This does not stop sniffing)"):
            return
        with unique_ips_lock:
            unique_ips.clear()
        self.refresh_tree()
        messagebox.showinfo("Cleared", "In-memory list cleared.")

    def update_loop(self):
        """Periodic UI update to refresh tree view using the search filter."""
        self.refresh_tree()
        self.root.after(1000, self.update_loop)  # update every second

    def refresh_tree(self):
        # get current tree items and the unique_ips snapshot
        search = self.search_entry.get().strip().lower()
        with unique_ips_lock:
            items = sorted(unique_ips.items(), key=lambda kv: kv[0])
        # reconstruct tree (could be optimized, but acceptable for moderate sizes)
        existing_keys = set(self.tree.set(child, "ip") for child in self.tree.get_children())
        # Clear and repopulate for simplicity
        for child in self.tree.get_children():
            self.tree.delete(child)
        for ip, meta in items:
            if search and search not in ip.lower():
                continue
            self.tree.insert("", "end", values=(ip, meta["first_seen"], meta["count"]))

# ---- CLI argument parsing and main ----
def build_argparser():
    p = argparse.ArgumentParser(prog="unified_sniffer.py", description="Unified Packet Sniffer (CLI + GUI)")
    p.add_argument("--iface", "-i", default=",".join(CONFIG["ifaces"]),
                   help="Interface(s) to sniff, comma-separated (default: eth0)")
    p.add_argument("--output", "-o", default=CONFIG["output_file"],
                   help="Output file path (default: unique_ips.txt)")
    p.add_argument("--autosave", "-t", type=int, default=CONFIG["autosave_interval"],
                   help="Autosave interval in seconds (0 disables autosave). Default 60.")
    p.add_argument("--nogui", action="store_true", help="Run headless (no GUI).")
    p.add_argument("--filter", "-f", default=None, help="BPF filter string (e.g., 'tcp and port 80').")
    p.add_argument("--load", action="store_true", help="Load previously saved list from output.json or output text.")
    return p

def main():
    parser = build_argparser()
    args = parser.parse_args()

    # update CONFIG from args
    CONFIG["ifaces"] = [s.strip() for s in args.iface.split(",") if s.strip()]
    CONFIG["output_file"] = args.output
    CONFIG["autosave_interval"] = args.autosave
    CONFIG["nogui"] = args.nogui
    CONFIG["pcap_filter"] = args.filter

    # Optionally load previous data
    if args.load:
        load_from_file(CONFIG["output_file"])

    # If headless: start sniffer, autosave, and wait (Ctrl+C to stop)
    if CONFIG["nogui"]:
        # Setup signal handler for Ctrl+C
        signal.signal(signal.SIGINT, cli_signal_handler)
        # Start sniffer and autosave
        start_sniffer(CONFIG["ifaces"], CONFIG["pcap_filter"])
        start_autosave(CONFIG["autosave_interval"], CONFIG["output_file"])
        print("[*] Headless mode. Press Ctrl+C to stop and save.")
        # Wait indefinitely while sniffer runs; use event to monitor
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            cli_signal_handler(None, None)
    else:
        # GUI mode
        if not TK_AVAILABLE:
            print("[ERROR] Tkinter is not available on this system. Use --nogui to run headless.")
            sys.exit(1)
        # Start autosave only when GUI user clicks Start (handled in GUI)
        root = tk.Tk()
        app = SnifferGUI(root)
        # gracefully stop sniffer and autosave on window close
        def on_close():
            if sniffer_running.is_set():
                if not messagebox.askyesno("Quit", "Sniffer is running. Stop and save before exit?"):
                    return
                stop_sniffer()
                stop_autosave()
                save_to_file(CONFIG["output_file"])
            root.destroy()
            sys.exit(0)
        root.protocol("WM_DELETE_WINDOW", on_close)
        root.mainloop()

if __name__ == "__main__":
    main()







#Quick Usage Recap

# Install scapy:

# pip install scapy


# Save the file as unified_sniffer.py. Make it executable if you like:

# chmod +x unified_sniffer.py


# Run GUI mode (default):

# sudo python3 unified_sniffer.py --iface eth0,wlan0 --output unique_ips.txt --autosave 60


# Open GUI, click Start. Use Stop to stop and save.

# Run headless CLI (no GUI):

# sudo python3 unified_sniffer.py --iface wlan0 --output unique_ips.txt --autosave 30 --nogui


# Press Ctrl+C to stop and auto-save.

# To preload previously saved data into memory (merge), add --load:

# sudo python3 unified_sniffer.py --iface eth0 --output unique_ips.txt --load --nogui