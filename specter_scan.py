#!/usr/bin/env python3
"""Cybertek :: specter_scan.py — scanner de reconhecimento + vuln (lab doméstico)."""

import sys
import ipaddress
import datetime
import nmap
from colorama import Fore, Style, init

init(autoreset=True)

NMAP_VULN_ARGS = "-Pn -sV -O --script vuln --script-timeout 90s --host-timeout 10m"
TOP_PORTS = 100

def discovery_scan(nm, target):
    print(f"{Fore.CYAN}[*] Discover + port scan em {target} ...")
    nm.scan(hosts=target, arguments=f"-sn -PE -PS22,80,443")
    active = nm.all_hosts()

    if not active:
        print(f"{Fore.YELLOW}[!] Nenhum host respondeu ao ping, tentando -Pn no range.")
        nm.scan(hosts=target, arguments=f"-Pn --top-ports {TOP_PORTS} --open")
        active = [h for h in nm.all_hosts() if nm[h].state() == "up"]

    hosts = {}
    for host in active:
        try:
            nm.scan(hosts=host, arguments=f"-Pn --top-ports {TOP_PORTS} --open")
            if nm[host].state() == 'up':
                hosts[host] = nm[host]
                print(f"{Fore.GREEN}[+] Host ativo: {host}")
        except Exception:
            pass
    return hosts

def vuln_scan(nm, host):
    try:
        nm.scan(hosts=host, arguments=NMAP_VULN_ARGS)
        if nm[host].state() == 'up':
            return nm[host]
        return None
    except Exception as e:
        print(f"{Fore.RED}[!] Erro no vuln scan de {host}: {e}")
        return None

def parse_host(nm_host):
    ip_addr = nm_host.get('addresses', {}).get('ipv4', 'Desconhecido')
    data = {
        "ip": ip_addr,
        "mac": nm_host.get("addresses", {}).get("mac", "N/A"),
        "vendor": "",
        "os": "Desconhecido",
        "ports": [],
        "vulns": [],
    }

    vendors = nm_host.get("vendor", {})
    if vendors:
        data["vendor"] = next(iter(vendors.values()), "")

    osmatch = nm_host.get("osmatch", [])
    if osmatch:
        data["os"] = f"{osmatch[0].get('name','?')} ({osmatch[0].get('accuracy','?')}%)"

    for proto in ("tcp", "udp"):
        for port, info in nm_host.get(proto, {}).items():
            if info.get("state") != "open":
                continue
            data["ports"].append({
                "port": port,
                "proto": proto,
                "service": info.get("name", ""),
                "product": info.get("product", ""),
                "version": info.get("version", ""),
            })

            scripts = info.get("script", {})
            for sname, soutput in scripts.items():
                if sname.startswith("vulners") or "CVE" in soutput:
                    for line in soutput.splitlines():
                        line = line.strip()
                        if "CVE-" in line or "ID:" in line:
                            data["vulns"].append({
                                "port": port,
                                "script": sname,
                                "detail": line,
                            })
    return data

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<title>Cybertek :: Specter Report</title>
<style>
  body {{ background:#0d1117; color:#c9d1d9; font-family:'Consolas','Courier New',monospace; margin:0; padding:24px; }}
  h1 {{ color:#39d353; border-bottom:2px solid #39d353; padding-bottom:8px; }}
  h2 {{ color:#58a6ff; margin-top:32px; }}
  .host {{ background:#161b22; border:1px solid #30363d; border-radius:8px; padding:16px; margin:16px 0; }}
  .ip {{ color:#39d353; font-size:1.3em; font-weight:bold; }}
  table {{ width:100%; border-collapse:collapse; margin-top:8px; }}
  th, td {{ border:1px solid #30363d; padding:6px 10px; text-align:left; font-size:0.9em; }}
  th {{ background:#21262d; color:#58a6ff; }}
  tr:hover {{ background:#1f2630; }}
  .vuln {{ color:#f85149; }}
  .badge {{ background:#21262d; border:1px solid #39d353; color:#39d353; padding:2px 8px; border-radius:12px; font-size:0.8em; }}
  .meta {{ color:#8b949e; font-size:0.85em; }}
</style></head><body>
<h1>&gt;_ CYBERTEK :: SPECTER SCAN</h1>
<p class="meta">Gerado em: {date} | Alvo: {target} | Hosts: {count}</p>
{hosts}
</body></html>
"""

HOST_TEMPLATE = """
<div class="host">
  <div class="ip">{ip} <span class="badge">{os}</span></div>
  <div class="meta">MAC: {mac} {vendor}</div>
  <h2>Portas abertas</h2>
  <table>
    <tr><th>Porta</th><th>Proto</th><th>Serviço</th><th>Produto</th><th>Versão</th></tr>
    {ports_rows}
  </table>
  <h2>Vulnerabilidades (NSE vuln)</h2>
  {vuln_block}
</div>
"""

def build_report(hosts_data, target):
    blocks = []
    for h in hosts_data:
        rows = "".join(
            f"<tr><td>{p['port']}</td><td>{p['proto']}</td>"
            f"<td>{p['service']}</td><td>{p['product']}</td><td>{p['version']}</td></tr>"
            for p in h["ports"]
        ) or "<tr><td colspan='5'>Nenhuma porta aberta</td></tr>"

        if h["vulns"]:
            vblock = "<ul>" + "".join(
                f"<li class='vuln'>[porta {v['port']}] <b>{v['script']}</b> — {v['detail']}</li>"
                for v in h["vulns"]
            ) + "</ul>"
        else:
            vblock = "<p class='meta'>Nenhuma vuln reportada pelo NSE.</p>"

        blocks.append(HOST_TEMPLATE.format(
            ip=h["ip"], os=h["os"], mac=h["mac"],
            vendor=f"({h['vendor']})" if h["vendor"] else "",
            ports_rows=rows, vuln_block=vblock,
        ))

    return HTML_TEMPLATE.format(
        date=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        target=target, count=len(hosts_data), hosts="\n".join(blocks),
    )

def save_report(html, filename):
    with open(filename, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"{Fore.GREEN}[+] Relatório salvo em: {filename}")

def print_summary(hosts_data):
    print(f"\n{Fore.CYAN}{'='*60}\n{Fore.CYAN} RESUMO\n{'='*60}")
    for h in hosts_data:
        print(f"{Fore.GREEN}[{h['ip']}] {h['os']} | MAC {h['mac']}")
        for p in h["ports"]:
            print(f"    {Fore.YELLOW}{p['port']}/{p['proto']}{Style.RESET_ALL} "
                  f"{p['service']} {p['product']} {p['version']}")
        if h["vulns"]:
            print(f"    {Fore.RED}Vulns: {len(h['vulns'])}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'='*60}")

def main():
    if len(sys.argv) != 2:
        print("Uso: sudo python3 specter_scan.py 192.168.1.0/24")
        sys.exit(1)

    target = sys.argv[1]
    try:
        ipaddress.ip_network(target, strict=False)
    except ValueError:
        print(f"{Fore.RED}[!] Range inválido: {target}")
        sys.exit(1)

    nm = nmap.PortScanner()
    found = discovery_scan(nm, target)
    if not found:
        print(f"{Fore.RED}[!] Nenhum host encontrado.")
        sys.exit(0)

    hosts_data = []
    for host in found:
        print(f"{Fore.CYAN}[*] Vuln scan de {host} ...")
        result = vuln_scan(nm, host)
        if result:
            hosts_data.append(parse_host(result))

    out = f"specter_report_{datetime.datetime.now():%Y%m%d_%H%M%S}.html"
    save_report(build_report(hosts_data, target), out)
    print_summary(hosts_data)

if __name__ == "__main__":
    main()
