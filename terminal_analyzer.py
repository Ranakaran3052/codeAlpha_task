#!/usr/bin/env python3
import curses, time, threading
from scapy.all import sniff, IP, IPv6, TCP, UDP, Raw, DNS, DNSQR
from scapy.layers.inet import ICMP
from datetime import datetime
import binascii

# ----------------------- GLOBAL DATA -----------------------
packets = []
dns_logs = []
bandwidth = {"bytes": 0, "last": time.time(), "kbps": 0}

proto_stats = {"TCP": 0, "UDP": 0, "ICMP": 0, "DNS": 0, "OTHER": 0}

LOCK = threading.Lock()


# ----------------------- PACKET HANDLER -----------------------
def handle_packet(pkt):
    global packets

    with LOCK:
        ts = datetime.now().strftime("%H:%M:%S")

        # Detect Protocol
        proto = "OTHER"
        if pkt.haslayer(TCP): proto = "TCP"
        elif pkt.haslayer(UDP): proto = "UDP"
        elif pkt.haslayer(ICMP): proto = "ICMP"

        proto_stats[proto] += 1

        # Bandwidth
        bandwidth["bytes"] += len(pkt)

        # DNS monitor
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            qname = pkt[DNSQR].qname.decode("utf-8", errors="ignore")
            dns_logs.append(f"[{ts}] DNS Query → {qname}")
            proto_stats["DNS"] += 1

        # Extract IPs
        src = dst = "-"
        if IP in pkt:
            src, dst = pkt[IP].src, pkt[IP].dst
        elif IPv6 in pkt:
            src, dst = pkt[IPv6].src, pkt[IPv6].dst

        packets.append({
            "time": ts,
            "src": src,
            "dst": dst,
            "proto": proto,
            "len": len(pkt),
            "raw": bytes(pkt)
        })

        # Keep UI fast
        pass


def bandwidth_loop():
    while True:
        now = time.time()
        dt = now - bandwidth["last"]
        if dt >= 1:
            bandwidth["kbps"] = (bandwidth["bytes"] / 1024)
            bandwidth["bytes"] = 0
            bandwidth["last"] = now
        time.sleep(0.2)



def hexdump(data, width=16):
    out = []
    for i in range(0, len(data), width):
        chunk = data[i:i+width]
        hex_bytes = " ".join(f"{b:02X}" for b in chunk)
        ascii_text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append(f"{hex_bytes:<48}  {ascii_text}")
    return out


# ----------------------- MAIN UI -----------------------
def ui(stdscr, iface):
    curses.curs_set(0)

    selected = 0

    while True:
        stdscr.clear()
        h, w = stdscr.getmaxyx()

        # ------------------- HEADER -------------------
        stdscr.addstr(0, 2, f"Mini Wireshark (Interface: {iface})", curses.A_BOLD)
        stdscr.addstr(1, 2, f"Bandwidth: {bandwidth['kbps']:.1f} KB/s")

        # ------------------- PROTO PANEL -------------------
        proto_text = f"TCP:{proto_stats['TCP']}  UDP:{proto_stats['UDP']}  ICMP:{proto_stats['ICMP']}  DNS:{proto_stats['DNS']}"
        stdscr.addstr(2, 2, proto_text, curses.color_pair(0))

        # ------------------- PACKET LIST -------------------
        stdscr.addstr(4, 1, " No  Time     Source                Destination           Proto Len")

        start = 5
        with LOCK:
            view = packets[-(h//2):]

        for i, p in enumerate(view):
            idx = len(view) - i - 1
            selected_idx = len(view) - selected - 1

            row_color = curses.A_REVERSE if idx == selected_idx else curses.A_NORMAL

            stdscr.addstr(start + idx, 1,
                          f"{idx:>3} {p['time']}  {p['src']:<20} {p['dst']:<20} {p['proto']:<5} {p['len']}",
                          row_color)

        # ------------------- DNS PANEL -------------------
        stdscr.addstr(4, w//2 + 2, "DNS Panel", curses.A_BOLD)
        dn_area = dns_logs[-(h//3):]
        for i, d in enumerate(dn_area):
            stdscr.addstr(5 + i, w//2 + 2, d[:w//2 - 4])

        # ------------------- DETAIL + HEX PANEL -------------------
        detail_y = (h//2) + 3
        stdscr.addstr(detail_y, 1, "Packet Details", curses.A_BOLD)
        stdscr.addstr(detail_y, w//2 + 2, "Hexdump", curses.A_BOLD)

        try:
            with LOCK:
                pkt = view[selected_idx]
            hex_lines = hexdump(pkt["raw"], 16)

            # ASCII/Details (Left)
            stdscr.addstr(detail_y + 1, 1, f"Source: {pkt['src']}")
            stdscr.addstr(detail_y + 2, 1, f"Destination: {pkt['dst']}")
            stdscr.addstr(detail_y + 3, 1, f"Protocol: {pkt['proto']}")
            stdscr.addstr(detail_y + 4, 1, f"Length: {pkt['len']}")

            # Hexdump panel
            for i, line in enumerate(hex_lines[:h - detail_y - 3]):
                stdscr.addstr(detail_y + 1 + i, w//2 + 2, line)

        except:
            pass

        stdscr.refresh()

        # ----------- Controls -------------
        key = stdscr.getch()
        if key == curses.KEY_UP:
            selected += 1
        elif key == curses.KEY_DOWN:
            selected -= 1
        elif key == ord('q'):
            break

        selected = max(0, min(selected, len(view) - 1))


# ----------------------- MAIN -----------------------
def main(iface):
    threading.Thread(target=bandwidth_loop, daemon=True).start()
    threading.Thread(target=lambda: sniff(iface=iface, prn=handle_packet, store=False), daemon=True).start()

    curses.wrapper(ui, iface)


if __name__ == "__main__":
    import sys
    iface = sys.argv[1] if len(sys.argv) > 1 else "wlan0"
    main(iface)

