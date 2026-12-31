
import subprocess
import xml.etree.ElementTree as ET
import sys
import json
import os
from datetime import datetime
import glob

def scan_target(target, ports="21,22,80,443,8080,8443"):
    """Сканирование указанных портов через Nmap."""

    command = [
        "nmap",
        "-sV",
        "-p", ports,
        "-oX", "-",
        target
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=120
        )

        if result.returncode != 0:
            print("[!] Ошибка Nmap:", result.stderr)
            return None

        return result.stdout

    except subprocess.TimeoutExpired:
        print("[!] Время сканирования истекло.")
        return None

    except FileNotFoundError:
        print("[!] Nmap не установлен.")
        sys.exit(1)


def parse_scan(xml_data):
    """Извлечение информации об открытых портах."""

    root = ET.fromstring(xml_data)

    open_ports = []

    for port in root.findall(".//port"):

        state = port.find("state")

        if state is None or state.get("state") != "open":
            continue

        service = port.find("service")

        open_ports.append({
            "port": int(port.get("portid")),
            "protocol": port.get("protocol"),
            "service": service.get("name", "unknown") if service is not None else "unknown",
            "version": service.get("product", "") + " " + service.get("version", "")
            if service is not None else ""
        })

    return open_ports

def save_report(target, open_ports):
    """Сохранение результатов сканирования в JSON."""

    os.makedirs("reports", exist_ok=True)

    report = {
        "target": target,
        "scan_date": datetime.now().isoformat(timespec="seconds"),
        "open_ports": open_ports
    }

    filename = f"reports/scan_{target}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

    with open(filename, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    print(f"\n[+] Отчёт сохранён: {filename}")

def compare_scans(old_report, new_report):
    """Сравнение двух результатов сканирования."""

    old_ports = {
        port["port"]: port
        for port in old_report["open_ports"]
    }

    new_ports = {
        port["port"]: port
        for port in new_report["open_ports"]
    }

    old_numbers = set(old_ports)
    new_numbers = set(new_ports)

    added = new_numbers - old_numbers
    removed = old_numbers - new_numbers
    common = old_numbers & new_numbers

    print()
    print("=" * 60)
    print("              Сравнение результатов сканирования")
    print("=" * 60)

    for port in sorted(added):
        print(f"[+] NEW: {port}/tcp")

    for port in sorted(removed):
        print(f"[-] CLOSED: {port}/tcp")

    for port in sorted(common):
        old = old_ports[port]
        new = new_ports[port]

        if old["service"] != new["service"] or old["version"] != new["version"]:
            print(f"[!] CHANGED: {port}/tcp")
            print(f"    Old: {old['service']} {old['version']}")
            print(f"    New: {new['service']} {new['version']}")

    if not added and not removed and all(
        old_ports[p]["service"] == new_ports[p]["service"]
        and old_ports[p]["version"] == new_ports[p]["version"]
        for p in common
    ):

        print("\n[=] Изменения не зафиксированы.")


def load_previous_report(target):
    """Поиск и загрузка предыдущего отчёта."""

    files = glob.glob(f"reports/scan_{target}_*.json")

    if not files:
        return None

    latest_file = max(files, key=os.path.getmtime)

    with open(latest_file, "r", encoding="utf-8") as file:
        return json.load(file)



if __name__ == "__main__":

    target = sys.argv[1] if len(sys.argv) > 1 else "192.168.56.10"

    print("=" * 60)
    print("                     NMAP NETWORK MONITOR")
    print("=" * 60)

    print(f"\n[*] Сканируемая цель: {target}")

    old_report = load_previous_report(target)

    xml_data = scan_target(target)

    if xml_data:
        ports = parse_scan(xml_data)

        print("\nОткрытые порты:")

        for port in ports:
            print(
                f"{port['port']}/{port['protocol']} "
                f"- {port['service']} {port['version']}"
            )

        print(f"\n[+] Обнаружено открытых портов: {len(ports)}")

        save_report(target, ports)

        if old_report:
            new_report = {
                "target": target,
                "open_ports": ports
            }

            compare_scans(old_report, new_report)

        else:
            print("\n[*] Предыдущее сканирование не найдено.")
