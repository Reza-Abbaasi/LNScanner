"""
LNScanner
A lightweight LAN scanner written in Python.

Author : Reza Abbaasi
GitHub : github.com/Reza-Abbaasi
License: MIT

For educational purposes.
Use only on networks you own or have permission to scan.
"""

import os
import platform
import re
import subprocess
import json
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from tqdm import tqdm
import time
from colorama import Fore, Style


# ==========================================================
# Configuration
# ==========================================================

PROGRAM_NAME = "LNScanner"
VERSION = "v1.0"

MAX_PING_THREADS = 100
MAX_PORT_THREADS = 20

PING_TIMEOUT_MS = 300
PORT_TIMEOUT = 0.3

MAX_VENDOR_LENGTH = 14

PORT_SERVICES = {

    21: "FTP",
    22: "SSH",
    23: "TELNET",
    53: "DNS",
    80: "HTTP",
    139: "NETBIOS",
    443: "HTTPS",
    445: "SMB",
    554: "RTSP",
    3389: "RDP",
    8000: "HTTP-ALT",
    8080: "HTTP-ALT",
    8888: "WEB",
    9100: "PRINTER",

}


# =========================
# Runtime State
# =========================
stop_scan = False

alive_hosts = []

ttl_values = {}

vendor_db = {}

results = []


# =========================
# Device PATTERNS
# =========================
DEVICE_TYPES = {

    "Router": [
        "tp-link",
        "zte",
        "mikrotik",
        "cisco",
        "nokia",
        "arg telecom"
    ],

    "Phone": [
        "samsung",
        "xiaomi",
        "oppo",
        "vivo",
        "realme",
        "apple"
    ],

    "Printer": [
        "hp",
        "epson",
        "canon",
        "brother",
        "xerox"
    ]
}


# =====================================
# Utility Functions
# =====================================

# =========================
# BANNER
# =========================
def banner():
    os.system("cls" if platform.system() == "Windows" else "clear")

    print(Fore.RED + r"""
  _      _   _  _____                                 
 | |    | \ | |/ ____|                                
 | |    |  \| | (___   ___ __ _ _ __  _ __   ___ _ __ 
 | |    | . ` |\___ \ / __/ _` | '_ \| '_ \ / _ \ '__|
 | |____| |\  |____) | (_| (_| | | | | | | |  __/ |   
 |______|_| \_|_____/ \___\__,_|_| |_|_| |_|\___|_|   
                                                          
    """ + Style.RESET_ALL)

    print(Fore.CYAN + "=========================================" + Style.RESET_ALL)
    print(Fore.CYAN + f"          {PROGRAM_NAME} {VERSION}" + Style.RESET_ALL)
    print(Fore.CYAN + "      Local Network Scanner" + Style.RESET_ALL)
    print(Fore.CYAN + "-----------------------------------------" + Style.RESET_ALL)
    print(Fore.CYAN + " Author : Reza Abbaasi" + Style.RESET_ALL)
    print(Fore.CYAN + " GitHub : github.com/Reza-Abbaasi" + Style.RESET_ALL)
    print(Fore.CYAN + " License: MIT" + Style.RESET_ALL)
    print(Fore.CYAN + " Use ONLY on networks you own,\n or have permission to test." + Style.RESET_ALL)
    print(Fore.CYAN + "=========================================\n" + Style.RESET_ALL)
    
    print(Fore.GREEN + "-----------------------------------------" + Style.RESET_ALL)
    print(Fore.GREEN + f"[+] Loaded {len(vendor_db)} vendors" + Style.RESET_ALL)
    print(Fore.GREEN + "-----------------------------------------\n" + Style.RESET_ALL)

# =========================
# LOAD VENDOR DATABASE
# =========================
def load_vendor_database():

    try:

        with open(
            "oui.txt",
            "r",
            encoding="utf-8",
            errors="ignore"
        ) as f:

            lines = f.readlines()

        for line in lines:

            if "(hex)" in line:

                parts = line.split("(hex)")

                if len(parts) == 2:

                    oui = (
                        parts[0]
                        .strip()
                        .replace("-", "")
                        .upper()
                    )

                    vendor = parts[1].strip()

                    vendor_db[oui] = vendor

    except Exception as e:

        print(
            f"[!] Vendor database error: {e}"
        )

# =========================
# VENDOR
# =========================
def get_vendor(mac):

    if mac == "This Device":
        return "Local Host"

    if mac == "Unknown":
        return "Unknown"

    oui = (
        mac.replace("-", "")
           .replace(":", "")
           .upper()[:6]
    )

    return vendor_db.get(
        oui,
        "Unknown"
    )

# =====================================
# Network Functions
# =====================================

# =========================
# GET LOCAL IP
# =========================
def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except:
        ip = "127.0.0.1"
    finally:
        s.close()
    return ip

# =========================
# GET DEFAULT GATEWAY
# =========================
def get_default_gateway():

    try:

        output = subprocess.check_output(
            "route print",
            shell=True,
            text=True,
            encoding="utf-8",
            errors="ignore"
        )

        for line in output.splitlines():

            parts = line.split()

            if len(parts) >= 3:

                if (
                    parts[0] == "0.0.0.0"
                    and parts[1] == "0.0.0.0"
                ):
                    return parts[2]

    except:
        pass

    return None

# =========================
# GET NETWORK PREFIX
# =========================
def get_network():
    ip = get_local_ip()
    parts = ip.split(".")
    return f"{parts[0]}.{parts[1]}.{parts[2]}."


# =========================
# ARP_ENTRIES
# =========================
def get_arp_entries():

    arp_table = {}

    try:

        output = subprocess.check_output(
            "arp -a",
            shell=True,
            text=True
        )

        pattern = r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F\-]{17})"

        matches = re.findall(pattern, output)

        for ip, mac in matches:
            arp_table[ip] = mac.upper()

    except Exception:
        pass

    return arp_table

# =========================
# PING FUNCTION
# =========================
def ping(ip):

    param = "-n 1" if platform.system().lower() == "windows" else "-c 1"

    result = subprocess.run(
        f"ping {param} -w {PING_TIMEOUT_MS} {ip}",
        shell=True,
        capture_output=True,
        text=True
    )

    if "TTL=" in result.stdout:

        import re

        ttl_match = re.search(
            r"TTL=(\d+)",
            result.stdout
        )

        if ttl_match:
            ttl_values[ip] = ttl_match.group(1)

        return True

    return False


def ping_worker(ip):

    if ping(ip):
        return ip

    return None


# =====================================
# Port Scanning
# =====================================

# =========================
# check_port
# =========================
def check_port(ip, port):

    try:

        sock = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        sock.settimeout(PORT_TIMEOUT)

        result = sock.connect_ex(
            (ip, port)
        )

        sock.close()

        if result == 0:

            return (
                port,
                PORT_SERVICES[port]
            )

    except:
        pass

    return None

# =========================
# SCAN PORTS
# =========================
def scan_ports(ip):

    open_ports = []

    with ThreadPoolExecutor(
        max_workers=MAX_PORT_THREADS
    ) as executor:

        futures = []

        for port in PORT_SERVICES:

            futures.append(
                executor.submit(
                    check_port,
                    ip,
                    port
                )
            )

        for future in futures:

            result = future.result()

            if result:

                port, service = result

                open_ports.append(
                    f"{port}/{service}"
                )

    return open_ports


# =====================================
# Device Analysis
# =====================================

# =========================
# Device_GUESS
# =========================
def get_device_guess(ttl, vendor):

    vendor = vendor.lower()

    try:
        ttl = int(ttl)

    except:
        return "Unknown"

    # Router / Modem
    if any(x in vendor for x in DEVICE_TYPES["Router"]):
        return "Router"

    # Printer
    if any(x in vendor for x in DEVICE_TYPES["Printer"]):
        return "Printer"

    # Phone
    if any(x in vendor for x in DEVICE_TYPES["Phone"]):
        return "Phone"

    # Windows
    if ttl >= 120:
        return "Windows PC"

    # Linux / Android
    if ttl >= 60:
        return "Linux/Unix"

    return "Unknown"


# =========================
# SMART DEVICE GUESS
# =========================
def improve_guess(
    current_guess,
    open_ports
):

    STRONG_GUESSES = [

        "Router",
        "Printer",
        "Phone",
        "IP Camera"

    ]

    if current_guess in STRONG_GUESSES:
        return current_guess

    ports = []

    for item in open_ports:

        try:

            port = int(
                item.split("(")[0]
            )

            ports.append(port)

        except:
            pass

    # Printer
    if 9100 in ports:
        return "Printer"

    # IP Camera
    if 554 in ports:
        return "IP Camera"

    # Windows Host
    if (
        445 in ports
        and 139 in ports
    ):
        return "Windows PC"

    # Router
    if (
        53 in ports
        and (
            80 in ports
            or 443 in ports
        )
    ):
        return "Router"

    # Linux Server
    if (
        22 in ports
        and (
            80 in ports
            or 443 in ports
        )
    ):
        return "Linux Server"

    return current_guess


# =========================
# ANALYZE HOST
# =========================
def analyze_host(
    host,
    index,
    arp_entries,
    local_ip,
    gateway_ip
):

    if host == local_ip:
        mac = "This Device"
    else:
        mac = arp_entries.get(
            host,
            "Unknown"
        )

    ttl = ttl_values.get(
        host,
        "-"
    )

    vendor = get_vendor(mac)

    guess = get_device_guess(
        ttl,
        vendor
    )

    ports = scan_ports(host)

    guess = improve_guess(
        guess,
        ports
    )

    ports_text = ", ".join(
        ports
    )

    if not ports_text:
        ports_text = "-"

    if len(vendor) > MAX_VENDOR_LENGTH:
        vendor = vendor[:MAX_VENDOR_LENGTH - 3] + "…"

    return {

        "index": index,
        "ip": host,
        "mac": mac,
        "ttl": ttl,
        "vendor": vendor,
        "guess": guess,
        "ports": ports_text

    }


# =====================================
# Scanner
# =====================================

# =========================
# SCANNER
# =========================
def scan():
    global stop_scan, alive_hosts, results

    stop_scan = False
    alive_hosts = []
    results = []

    network = get_network()
    start_time = time.time()

    print(f"\n[+] Detected Network: {network}0/24\n")

    ip_list = []

    for i in range(1, 255):

        ip_list.append(
            network + str(i)
        )

    with ThreadPoolExecutor(
        max_workers=MAX_PING_THREADS
    ) as executor:

        ping_results = executor.map(
            ping_worker,
            ip_list
        )

        for result in tqdm(
            ping_results,
            total=len(ip_list),
            desc="Scanning Network"
        ):

            if result:
                alive_hosts.append(
                    result
                )

    end_time = time.time()

    scan_duration = round(
        end_time - start_time,
        2
    )

    print(Fore.YELLOW + "\n\n================ Scan Results ================\n" + Style.RESET_ALL)

    arp_entries = get_arp_entries()

    if not alive_hosts:

        print("No hosts found.")

    else:

        print(
            f"{'#':<4}"
            f"{'IP Address':<18}"
            f"{'MAC Address':<20}"
            f"{'Vendor':<15}"
            f"{'Guess':<15}"
            f"{'Port Services'}"
        )
        
        print(Fore.YELLOW + "-" * 85 + Style.RESET_ALL)

        local_ip = get_local_ip()
        gateway_ip = get_default_gateway()

        with ThreadPoolExecutor(
            max_workers=MAX_PORT_THREADS
        ) as executor:

            futures = []

            for index, host in enumerate(
                alive_hosts,
                start=1
            ):

                futures.append(

                    executor.submit(

                        analyze_host,

                        host,
                        index,
                        arp_entries,
                        local_ip,
                        gateway_ip

                    )

                )

            for future in futures:

                results.append(
                    future.result()
                )

        
        for item in results:

            print(
                f"{item['index']:<4}"
                f"{item['ip']:<18}"
                f"{item['mac']:<20}"
                f"{item['vendor']:<15}"
                f"{item['guess']:<15}"
                f"{item['ports']}"
            )

    print(Fore.YELLOW + "\n==============================================\n" + Style.RESET_ALL)

    
    print(Fore.CYAN + "\n──────── Summary ────────\n" + Style.RESET_ALL)
    
    print(f"Devices Found : {len(alive_hosts)}")
    print(f"Scan Duration : {scan_duration} sec")

    print(Fore.CYAN + "\n─────────────────────────\n" + Style.RESET_ALL)
    

# =====================================
# UI
# =====================================

# =========================
# MENU
# =========================
def menu():
    print("[1] Start Scan")
    print("[2] Exit")

    choice = input("\nSelect: ")

    if choice == "1":
        scan()

    else:
        print("Bye :)")
        exit()


# =====================================
# main
# =====================================

# =========================
# MAIN
# =========================
if __name__ == "__main__":

    load_vendor_database()

    banner()
    menu()

    input("\nPress Enter to exit...")
