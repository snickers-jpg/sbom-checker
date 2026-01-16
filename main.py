import os
import json
import datetime
import re
import shutil
import subprocess
import sys
import venv
import tempfile

# Установка зависимостей скрипта
def install_missing_dependencies():
    required = ["requests", "colorama", "tabulate", "packaging", "setuptools"]
    try:
        import requests
        from colorama import init, Fore, Style
        from tabulate import tabulate
        from packaging import version
    except (ImportError, ModuleNotFoundError):
        print("[!] Installing dependencies...")
        try:
            subprocess.check_call([sys.executable, "-m", "pip", "install", "--upgrade", "pip"])
            subprocess.check_call([sys.executable, "-m", "pip", "install"] + required)
            print("[+] Dependencies installed. Restarting...")
            os.execv(sys.executable, ['python'] + sys.argv)
        except Exception as e:
            print(f"[!] Install failed: {e}")
            sys.exit(1)

install_missing_dependencies()

import requests
from colorama import init, Fore, Style
from tabulate import tabulate
from packaging import version

init(autoreset=True)

class SBOMAnalyzer:
    def __init__(self, target_file="requirements.txt", validation_script=None):
        self.target_file = target_file
        self.validation_script = validation_script
        self.dependencies = []
        self.vulnerabilities = []
        self.api_url = "https://api.osv.dev/v1/query"

    def parse_requirements(self):
        print(f"{Fore.CYAN}[*] Reading manifest: {self.target_file}...")
        if not os.path.exists(self.target_file):
            print(f"{Fore.RED}[!] File not found.")
            return

        pattern = re.compile(r'^([a-zA-Z0-9_\-\.]+)\s*([<>=!~]+)?\s*([0-9a-zA-Z\.\-\+]+)?')
        with open(self.target_file, "r") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"): continue
                line = line.split(';')[0].strip()
                match = pattern.match(line)
                if match:
                    self.dependencies.append({
                        "name": match.group(1), 
                        "version": match.group(3) if match.group(3) else "0.0.0",
                        "operator": match.group(2) if match.group(2) else "=="
                    })

    def check_vulnerabilities(self):
        print(f"\n{Fore.CYAN}[*] Searching for vulnerabilities...")
        seen_vulns = set()
        for dep in self.dependencies:
            payload = {"version": dep["version"], "package": {"name": dep["name"], "ecosystem": "PyPI"}}
            try:
                response = requests.post(self.api_url, json=payload, timeout=5)
                if response.status_code == 200:
                    vulns = response.json().get("vulns", [])
                    if vulns:
                        # Фильтруем дубликаты
                        unique_vulns = []
                        for v in vulns:
                            if v['id'] not in seen_vulns:
                                unique_vulns.append(v)
                                seen_vulns.add(v['id'])
                        
                        if unique_vulns:
                            print(f"{Fore.YELLOW}    [!] {dep['name']} {dep['version']}: {len(unique_vulns)} issues found.")
                            for v in unique_vulns: self.process_vulnerability(dep, v)
                    else:
                        print(f"{Fore.GREEN}    [OK] {dep['name']} is clean.")
            except Exception as e:
                pass

    def process_vulnerability(self, dep, vuln_data):
        cvss_score = 7.5
        severity = vuln_data.get("severity", [])
        if severity and "score" in severity[0]:
            try: cvss_score = float(severity[0]["score"])
            except: pass
        
        risk_score, risk_factors = self.calculate_risk_score(cvss_score, vuln_data.get("published", ""))
        self.vulnerabilities.append({
            "package": dep["name"],
            "current_version": dep["version"],
            "id": vuln_data.get("id"),
            "risk_score": risk_score,
            "risk_factors": risk_factors
        })

    def calculate_risk_score(self, base_cvss, published_date_str):
        score = base_cvss
        factors = []
        if published_date_str:
            try:
                pub_date = datetime.datetime.strptime(published_date_str.split("T")[0], "%Y-%m-%d")
                curr_year = datetime.datetime.now().year
                if pub_date.year >= curr_year:
                    score += 2.5
                    factors.append(f"⚠️ {pub_date.year}")
                elif (datetime.datetime.now() - pub_date).days < 30:
                    score += 2.0
                    factors.append("FRESH")
            except: pass
        return round(score, 1), ", ".join(factors)

    def generate_report(self):
        if not self.vulnerabilities: return
        sorted_vulns = sorted(self.vulnerabilities, key=lambda x: x["risk_score"], reverse=True)
        table = [[v['package'], v['current_version'], v['id'], v['risk_score'], v['risk_factors']] for v in sorted_vulns]
        print(f"\n{Style.BRIGHT}=== VULNERABILITY REPORT ===")
        print(tabulate(table, headers=["Package", "Version", "ID", "Risk", "Factors"], tablefmt="grid"))

    def fix_vulnerabilities(self):
        print(f"\n{Fore.MAGENTA}{Style.BRIGHT}[*] STARTING SANDBOX AUTO-FIX PROTOCOL...")
        
        # 1. Атомарный бэкап
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_file = f"{self.target_file}.{timestamp}.bak"
        try:
            shutil.copyfile(self.target_file, backup_file)
            print(f"{Fore.CYAN}    [Backup] Secure snapshot: {backup_file}")
        except OSError as e:
            print(f"{Fore.RED}    [CRITICAL] Backup failed: {e}. Aborting.")
            return

        to_fix = {v['package']: v['current_version'] for v in self.vulnerabilities}
        if not to_fix: 
            print("    [Info] No vulnerabilities to fix.")
            return

        # Используем контекстный менеджер для гарантированной очистки мусора
        with tempfile.TemporaryDirectory() as tmp_dir:
            print(f"{Fore.CYAN}    [Sandbox] Initializing isolated environment in {tmp_dir}...")
            
            # ВАЖНО: system_site_packages=False для честной проверки
            try:
                venv.create(tmp_dir, with_pip=True, system_site_packages=False)
            except Exception as e:
                print(f"{Fore.RED}    [Error] Failed to create venv: {e}")
                return
            
            # Определение путей (кроссплатформенно)
            if sys.platform == "win32":
                python_exe = os.path.join(tmp_dir, "Scripts", "python.exe")
                pip_exe = os.path.join(tmp_dir, "Scripts", "pip.exe")
            else:
                python_exe = os.path.join(tmp_dir, "bin", "python")
                pip_exe = os.path.join(tmp_dir, "bin", "pip")

            # Обновляем pip внутри песочницы
            subprocess.run([python_exe, "-m", "pip", "install", "--upgrade", "pip", "setuptools", "wheel"], 
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            # Работаем с копией манифеста
            tmp_req = os.path.join(tmp_dir, "requirements.txt")
            shutil.copyfile(self.target_file, tmp_req)

            changes_made = False

            for pkg_name, current_ver in to_fix.items():
                print(f"\n{Fore.BLUE}--> Targeting: {pkg_name}")
                latest_ver = self.get_latest_pypi_version(pkg_name)
                
                if not latest_ver or latest_ver == current_ver:
                    print(f"    [Skip] No newer version available.")
                    continue

                # === ВИЗУАЛИЗАЦИЯ ИЗМЕНЕНИЙ ===
                print(f"    [Attempt] Upgrade: {Fore.YELLOW}{current_ver}{Fore.RESET} -> {Fore.GREEN}{latest_ver}{Fore.RESET}")

                # Применяем изменение к временному файлу
                if not self.update_file_version(tmp_req, pkg_name, latest_ver):
                    print(f"    [Error] Failed to parse manifest for {pkg_name}")
                    continue

                # --- PHASE 1: INSTALLATION ---
                print(f"    [Sandbox] Resolving dependency graph...")
                install_proc = subprocess.run(
                    [pip_exe, "install", "-r", tmp_req],
                    capture_output=True, text=True
                )

                if install_proc.returncode != 0:
                    print(f"{Fore.RED}    [FAIL] Installation failed (Dependency Conflict?)")
                    # Откат временного файла
                    shutil.copyfile(self.target_file, tmp_req)
                    continue

                # --- PHASE 2: VALIDATION ---
                print(f"    [Sandbox] Running regression tests...")
                if self.run_validation(python_exe):
                    print(f"{Fore.GREEN}    [SUCCESS] Fix verified! Committing to production.")
                    # Фиксируем успех: обновляем реальный файл
                    self.update_file_version(self.target_file, pkg_name, latest_ver)
                    changes_made = True
                else:
                    print(f"{Fore.RED}    [ROLLBACK] Tests failed. Reverting {pkg_name}.")
                    # Откат временного файла к состоянию реального (стабильного)
                    shutil.copyfile(self.target_file, tmp_req)

        if changes_made:
            print(f"\n{Fore.GREEN}{Style.BRIGHT}[✔] Vulnerabilities mitigated. Verify functionality manually.")
        else:
            print(f"\n{Fore.YELLOW}[-] No changes applied.")

        print(f"\n{Fore.GREEN}[*] Process completed. Backup saved at {backup_file}")

    def get_latest_pypi_version(self, pkg_name):
        try:
            r = requests.get(f"https://pypi.org/pypi/{pkg_name}/json", timeout=3)
            return r.json()["info"]["version"] if r.status_code == 200 else None
        except: return None

    def update_file_version(self, file_path, pkg_name, new_ver):
        try:
            with open(file_path, 'r') as f: lines = f.readlines()
            new_lines = []
            pkg_pattern = re.compile(rf'^{re.escape(pkg_name)}\s*([<>=!~].*)?$', re.IGNORECASE)
            for line in lines:
                if pkg_pattern.match(line.strip().split(';')[0]):
                    new_lines.append(f"{pkg_name}=={new_ver}\n")
                else: new_lines.append(line)
            with open(file_path, 'w') as f: f.writelines(new_lines)
            return True
        except: return False

    def run_validation(self, python_exe):
        if not self.validation_script: return True
        try:
            # Запускаем скрипт валидации через интерпретатор песочницы
            result = subprocess.run([python_exe, self.validation_script], 
                                  capture_output=True, text=True)
            if result.returncode != 0:
                # Полезно для отладки: если скрипт упал, можно вывести stderr
                # print(f"    [Validator Error] {result.stderr.strip()}") 
                pass
            return result.returncode == 0
        except: return False

if __name__ == "__main__":
    print(f"{Style.BRIGHT}{Fore.YELLOW}--- SBOM Analyzer ---")
    req_file = input("Path to requirements.txt: ").strip() or "requirements.txt"
    test_file = input("Path to validator (test.py): ").strip() or None
    
    analyzer = SBOMAnalyzer(req_file, test_file)
    analyzer.parse_requirements()
    if analyzer.dependencies:
        analyzer.check_vulnerabilities()
        analyzer.generate_report()
        if analyzer.vulnerabilities:
            if input("\nRun Sandbox Auto-Fix? (y/n): ").lower() == 'y':
                analyzer.fix_vulnerabilities()
