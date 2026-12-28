#!/usr/bin/env python3
import socket, concurrent.futures, datetime, warnings, subprocess, re, platform
warnings.filterwarnings("ignore")
from fpdf import FPDF

print("="*60)
print("JALIONS Scan - V1 - FULL POWER")
print("Created by: Jalal Din Jonyor")
print("TCP 65535 + UDP + OS Detection + Safe Scripts + PDF")
print("="*60)
target = input("Enter target to scan (ex: 127.0.0.1): ").strip()

# --- OS DETECTION ---
print(f"\n[+] Detecting OS for {target}...")    
os_name = "Unknown"    
try:    
    param = "-n" if platform.system().lower() == "windows" else "-c"   
    out = subprocess.run(["ping", param, "1", target], capture_output=True, text=True, timeout=3).stdout   
    m = re.search(r"ttl=(\d+)", out.lower())   
    if m:
        ttl = int(m.group(1))    
        if ttl <= 64: os_name = "Linux / MacOS (TTL ~64)"    
        elif ttl <= 128: os_name = "Windows (TTL ~128)"    
        else: os_name = "Network Device (TTL ~255)"    
    print(f"[+] Detected OS: {os_name}")    
except:    
    print("[+] OS Detection: Unknown")    
import urllib.request    

def check_website(target):    
    print("\n--- WEB CHECK ---")    
    url = target if target.startswith("http") else "https://" + target    
    try:    
        req = urllib.request.Request(url, headers={'User-Agent': 'JALIONS-V2'})   
        with urllib.request.urlopen(req, timeout=10) as r:    
            print("[+] Site is online: " + url)    
            print("[+] Status: " + str(r.status))    
            headers = r.headers    
            checks = ["X-Frame-Options", "Content-Security-Policy", "Strict-Transport-Security", "X-Content-Type-Options"]    
            for h in checks:    
                if h in headers:    
                    print("[+] GOOD: " + h + " FOUND")    
                else:    
                    print("[-] MISSING: " + h + " NOT FOUND")    
    except Exception as e:    
        print("[-] Site error: " + str(e))    

check_website(target)    
# --- TCP SCAN 65535 ---
print(f"\n[+] Scanning TCP {target} - 65535 ports...")
SERVICES = {21:("FTP","HIGH","Disable FTP, use SFTP."),22:("SSH","LOW","Safe if strong password."),23:("Telnet","CRITICAL","DANGER! Close it NOW."),25:("SMTP","MEDIUM","Close if not needed."),53:("DNS","LOW","Normal."),80:("HTTP","MEDIUM","Use HTTPS."),443:("HTTPS","LOW","Safe."),445:("SMB","HIGH","Close if not sharing."),3306:("MySQL","HIGH","Do not expose DB."),3389:("RDP","HIGH","Use VPN."),5900:("VNC","HIGH","Use VPN."),8080:("HTTP-Proxy","MEDIUM","Check proxy.")}

open_tcp = []
def scan_tcp(port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.3)
        if s.connect_ex((target, port)) == 0:
            s.close()
            return port
        s.close()
    except: pass
    return None

with concurrent.futures.ThreadPoolExecutor(max_workers=300) as ex:
    for r in ex.map(scan_tcp, range(1, 65536)):
        if r: open_tcp.append(r)

# --- UDP SCAN - Top UDP ports ---
print(f"[+] Scanning UDP {target} - Top UDP ports...")
UDP_PORTS = [53,67,68,69,123,137,138,161,162,500,514,520,1701,4500,5353]
open_udp = []
def scan_udp(port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1)
        s.sendto(b"\x00", (target, port))
        try:
            data, _ = s.recvfrom(1024)
            s.close()
            return port
        except socket.timeout:
            s.close()
            return None
    except: return None

with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
    for r in ex.map(scan_udp, UDP_PORTS):
        if r: open_udp.append(r)

# --- SAFE SCRIPTS ---
print("\n--- SAFE SECURITY SCRIPTS ---")
scripts_results = []
if 23 in open_tcp:
    print("[SCRIPT] Telnet Open - CRITICAL - Attackers can sniff password!")
    scripts_results.append("Telnet Open - CRITICAL")
if 21 in open_tcp:
    print("[SCRIPT] FTP Open - Check if anonymous login allowed - HIGH RISK")
    scripts_results.append("FTP Open - HIGH")
if 445 in open_tcp:
    print("[SCRIPT] SMB Open - Check for file sharing exposure - HIGH RISK")
    scripts_results.append("SMB Open - HIGH")
if 53 in open_udp:
    print("[SCRIPT] DNS UDP Open - Normal, but check for DNS amplification")
    scripts_results.append("DNS UDP Open - LOW")
if not scripts_results:
    print("[SCRIPT] No critical vulnerabilities found - Good!")
    scripts_results.append("No critical issues")

print("\n" + "="*60)
print(f"Target OS: {os_name}")
print(f"TCP Open: {open_tcp}")
print(f"UDP Open: {open_udp}")
print(f"Scripts: {scripts_results}")
score = 100 - (len(open_tcp)*3) - (len(open_udp)*2)
if 23 in open_tcp: score -= 20
if score < 0: score = 0
print(f"Score: {score}/100")
status = "EXCELLENT" if score >= 90 else "GOOD" if score >= 70 else "WEAK"
print(f"Status: {status}")

pdf = FPDF()
pdf.add_page()
pdf.set_font("Helvetica", "B", 16)
pdf.cell(0, 10, "JALIONS Scan - V1 Report", new_x="LMARGIN", new_y="NEXT", align="C")
pdf.set_font("Helvetica", "", 12)
pdf.cell(0, 10, f"Target: {target} - Date: {datetime.datetime.now()}", new_x="LMARGIN", new_y="NEXT")
pdf.cell(0, 10, f"OS: {os_name}", new_x="LMARGIN", new_y="NEXT")
pdf.cell(0, 10, f"TCP Open: {open_tcp}", new_x="LMARGIN", new_y="NEXT")
pdf.cell(0, 10, f"UDP Open: {open_udp}", new_x="LMARGIN", new_y="NEXT")
pdf.cell(0, 10, f"Score: {score}/100 - {status}", new_x="LMARGIN", new_y="NEXT")
pdf.cell(0, 10, "Safe Scripts Results:", new_x="LMARGIN", new_y="NEXT")
for sres in scripts_results:
    pdf.set_x(10)
    pdf.multi_cell(0, 8, f"- {sres}")
pdf.output(f"JALIONS_V1_{target}.pdf")
print(f"PDF saved: JALIONS_V1_{target}.pdf")
with open("scan_history.txt", "a") as f:
    f.write(f"{datetime.datetime.now()} - {target} - OS {os_name} - TCP {open_tcp} - UDP {open_udp} - Score {score}\n")
print("History saved.")
print("="*60)
