#!/usr/bin/env python3
"""
JALIONS Security Inspector V2
Created by: Jalal Din Jonyor
Defensive security auditing tool.
"""

import socket
import ipaddress
import datetime
import os
import re
from concurrent.futures import ThreadPoolExecutor
from fpdf import FPDF

VERSION = "2.0"

PORTS = {
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MYSQL",
    3389: "RDP",
    5432: "POSTGRESQL",
    8080: "HTTP-ALT"
}

RECOMMENDATIONS = {
    21: "Review FTP exposure and prefer encrypted alternatives.",
    22: "Keep SSH updated and use strong authentication.",
    23: "Telnet is unencrypted. Disable if not required.",
    25: "Review mail server configuration.",
    80: "Use HTTPS where appropriate.",
    445: "Restrict SMB access to trusted networks.",
    3306: "Keep database services off public interfaces.",
    3389: "Restrict remote desktop access.",
    5432: "Restrict database access to trusted hosts."
}

def banner():
    print("=" * 55)
    print("       JALIONS SECURITY INSPECTOR V2")
    print("       Created by: Jalal Din Jonyor")
    print("       DEFENSIVE SECURITY AUDITING")
    print("=" * 55)

def validate_target(value):
    try:
        address = ipaddress.ip_address(value)

        if not (address.is_private or address.is_loopback):
            raise ValueError("Only private or localhost IPs are allowed.")

        return str(address)

    except ValueError as error:
        raise ValueError(f"Invalid or unauthorized target: {error}")

def scan_port(target, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.5)

            if sock.connect_ex((target, port)) == 0:
                return port

    except OSError:
        pass

    return None

def tcp_audit(target):
    print("\n[+] Running authorized TCP audit...")

    results = []

    with ThreadPoolExecutor(max_workers=20) as executor:
        for result in executor.map(
            lambda port: scan_port(target, port),
            PORTS.keys()
        ):
            if result:
                results.append(result)

    return sorted(results)

def create_findings(open_ports):
    findings = []

    for port in open_ports:
        service = PORTS[port]

        if port == 23:
            severity = "HIGH"
        elif port in (21, 445, 3306, 3389, 5432):
            severity = "REVIEW"
        else:
            severity = "INFO"

        findings.append({
            "port": port,
            "service": service,
            "severity": severity,
            "recommendation": RECOMMENDATIONS.get(
                port,
                "Review whether this service is necessary."
            )
        })

    return findings

def web_audit(target):
    print("\n[+] Checking local web security headers...")

    import urllib.request

    url = f"https://{target}"

    headers_to_check = [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "X-Frame-Options"
    ]

    results = []

    try:
        request = urllib.request.Request(
            url,
            headers={"User-Agent": "JALIONS-Security-Inspector"}
        )

        with urllib.request.urlopen(request, timeout=5) as response:
            print("[+] HTTPS response:", response.status)

            for header in headers_to_check:
                present = header in response.headers

                results.append({
                    "header": header,
                    "status": "PRESENT" if present else "MISSING"
                })

    except Exception as error:
        print("[-] Web check unavailable:", error)

    return results

def generate_pdf(target, ports, findings, web_results):
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 19)
    pdf.cell(0, 15, "JALIONS SECURITY INSPECTOR",
             new_x="LMARGIN", new_y="NEXT", align="C")

    pdf.set_font("Helvetica", "", 11)
    pdf.cell(0, 8, f"Version: {VERSION}",
             new_x="LMARGIN", new_y="NEXT")

    pdf.cell(0, 8, f"Target: {target}",
             new_x="LMARGIN", new_y="NEXT")

    pdf.cell(0, 8, f"Date: {datetime.datetime.now()}",
             new_x="LMARGIN", new_y="NEXT")

    pdf.ln(5)

    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(0, 10, "TCP AUDIT RESULTS",
             new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", "", 10)

    if not ports:
        pdf.multi_cell(0, 7, "No responding TCP services found.")
    else:
        for port in ports:
            pdf.multi_cell(
                0, 7,
                f"Port {port} - {PORTS[port]}"
            )

    pdf.ln(5)
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(0, 10, "SECURITY FINDINGS",
             new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", "", 10)

    if not findings:
        pdf.multi_cell(0, 7, "No findings generated.")
    else:
        for item in findings:
            pdf.multi_cell(
                0, 7,
                f"{item['service']} | {item['severity']}"
            )
            pdf.multi_cell(
                0, 7,
                "Recommendation: " + item["recommendation"]
            )
            pdf.ln(2)

    pdf.ln(5)
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(0, 10, "WEB SECURITY HEADERS",
             new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", "", 10)

    if not web_results:
        pdf.multi_cell(0, 7, "Web audit unavailable.")
    else:
        for item in web_results:
            pdf.multi_cell(
                0, 7,
                f"{item['header']}: {item['status']}"
            )

    pdf.ln(5)
    pdf.set_font("Helvetica", "I", 9)
    pdf.multi_cell(
        0, 6,
        "This report contains preliminary observations. "
        "An open port or missing header does not independently "
        "prove a vulnerability. Manual verification is required."
    )

    filename = f"JALIONS_V2_{target.replace('.', '_')}.pdf"
    pdf.output(filename)

    print("\n[+] PDF generated:", filename)

def main():
    banner()

    target_input = input(
        "\nEnter authorized private IP (127.0.0.1): "
    ).strip()

    try:
        target = validate_target(target_input)
    except ValueError as error:
        print("[-]", error)
        return

    confirmation = input(
        "Confirm you own or have permission to audit this IP (YES): "
    ).strip()

    if confirmation != "YES":
        print("[-] Audit cancelled.")
        return

    ports = tcp_audit(target)
    findings = create_findings(ports)
    web_results = web_audit(target)

    print("\n" + "=" * 55)
    print("JALIONS AUDIT SUMMARY")
    print("=" * 55)

    print("Target:", target)
    print("TCP services found:", len(ports))

    for item in findings:
        print(
            f"{item['service']} - {item['severity']}"
        )

    generate_pdf(target, ports, findings, web_results)

    with open("scan_history.txt", "a", encoding="utf-8") as file:
        file.write(
            f"{datetime.datetime.now()} | "
            f"{target} | TCP: {ports}\n"
        )

    print("[+] History saved.")
    print("[+] Audit completed.")

if __name__ == "__main__":
    main()
