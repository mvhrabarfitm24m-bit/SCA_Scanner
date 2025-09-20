#!/usr/bin/env python3
"""
SCA (Dependency) Scanner
Performs software composition analysis (SCA) to detect vulnerable dependencies.
No third-party SCA tools required; uses custom checks and public APIs.
"""

import re
import json
import logging
from pathlib import Path
from typing import List, Dict, Optional
from datetime import datetime
import hashlib
import requests

logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')

class SCAScanner:
    def __init__(self, project_path: str = "."):
        self.project_path = Path(project_path).resolve()
        self.results = {
            "scan_timestamp": datetime.now().isoformat(),
            "project_path": str(self.project_path),
            "findings": [],
            "summary": {},
            "scan_methods": []
        }

    def scan_project(self):
        print(f"🔍 Starting SCA scan for: {self.project_path}")
        dependencies = self._extract_dependencies()
        findings = self._check_dependencies(dependencies)
        self.results["findings"] = findings
        self.results["scan_methods"] = ["dependency_check"]
        self._generate_summary()
        return self.results

    def _extract_dependencies(self) -> List[Dict]:
        """Extract dependencies from supported files (Python, PHP, JS, Go)."""
        deps = []
        files_to_check = []
        if self.project_path.is_dir():
            # Look for all supported dependency files in the directory
            for fname in ["requirements.txt", "composer.json", "package.json", "go.mod"]:
                f = self.project_path / fname
                if f.exists():
                    files_to_check.append(f)
        else:
            files_to_check.append(self.project_path)

        for dep_file in files_to_check:
            if dep_file.name == "requirements.txt":
                with open(dep_file, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        match = re.match(r"([a-zA-Z0-9_\-]+)([=<>!~]+[\d\.]+)?", line)
                        if match:
                            name = match.group(1)
                            version = match.group(2)[1:] if match.group(2) else ""
                            deps.append({"name": name, "version": version, "file": str(dep_file), "ecosystem": "PyPI"})
            elif dep_file.name == "composer.json":
                try:
                    with open(dep_file, "r", encoding="utf-8") as f:
                        data = json.load(f)
                        for name, version in data.get("require", {}).items():
                            if name == "php":
                                continue
                            deps.append({"name": name, "version": version.lstrip("^~>=<"), "file": str(dep_file), "ecosystem": "Packagist"})
                except Exception as e:
                    logging.warning(f"Error parsing composer.json: {e}")
            elif dep_file.name == "package.json":
                try:
                    with open(dep_file, "r", encoding="utf-8") as f:
                        data = json.load(f)
                        for name, version in data.get("dependencies", {}).items():
                            deps.append({"name": name, "version": version.lstrip("^~>=<"), "file": str(dep_file), "ecosystem": "npm"})
                        for name, version in data.get("devDependencies", {}).items():
                            deps.append({"name": name, "version": version.lstrip("^~>=<"), "file": str(dep_file), "ecosystem": "npm"})
                except Exception as e:
                    logging.warning(f"Error parsing package.json: {e}")
            elif dep_file.name == "go.mod":
                try:
                    with open(dep_file, "r", encoding="utf-8") as f:
                        in_block = False
                        for line in f:
                            line = line.strip()
                            if line.startswith("require ("):
                                in_block = True
                                continue
                            if in_block and line == ")":
                                in_block = False
                                continue
                            if in_block or (line.startswith("require") and not line.startswith("require (") ):
                                # Remove 'require' keyword if present
                                if line.startswith("require"):
                                    line = line[len("require"):].strip()
                                # Skip empty lines
                                if not line or line.startswith("//"):
                                    continue
                                match = re.match(r"([a-zA-Z0-9_\-./]+)\s+v([\d\.\-a-zA-Z]+)", line)
                                if match:
                                    name = match.group(1)
                                    version = match.group(2)
                                    deps.append({"name": name, "version": version, "file": str(dep_file), "ecosystem": "Go"})
                except Exception as e:
                    logging.warning(f"Error parsing go.mod: {e}")
        print("[DEBUG] Extracted dependencies:", deps)
        return deps

    def _check_dependencies(self, dependencies: List[Dict]) -> List[Dict]:
        """Check dependencies for vulnerabilities using external APIs only (OSV)."""
        findings = []
        for dep in dependencies:
            vuln = self._query_osv(dep["name"], dep["version"], dep["ecosystem"])
            if vuln:
                findings.append(self._make_finding(dep, vuln["severity"], vuln["summary"], "osv"))
        return findings

    def _query_osv(self, name: str, version: str, ecosystem: str = "PyPI") -> Optional[Dict]:
        """Query OSV.dev for vulnerabilities (multi-ecosystem)."""
        try:
            url = "https://api.osv.dev/v1/query"
            payload = {
                "package": {"name": name, "ecosystem": ecosystem},
                "version": version
            }
            resp = requests.post(url, json=payload, timeout=10)
            if resp.status_code == 200:
                data = resp.json()
                vulns = data.get("vulns", [])
                if vulns:
                    v = vulns[0]
                    return {
                        "severity": "high" if "HIGH" in v.get("severity", "") else "medium",
                        "summary": v.get("summary", "Vulnerability found")
                    }
        except Exception as e:
            logging.warning(f"Error querying OSV for {name} ({ecosystem}): {e}")
        return None

    def _make_finding(self, dep, severity, message, source):
        finding_id = hashlib.md5(f"{dep['name']}:{dep['version']}:{message}".encode()).hexdigest()
        return {
            "id": finding_id,
            "type": "dependency_vulnerability",
            "severity": severity,
            "dependency": dep["name"],
            "version": dep["version"],
            "file": dep["file"],
            "message": message,
            "source": source
        }

    def _generate_summary(self):
        total = len(self.results["findings"])
        high = len([f for f in self.results["findings"] if f["severity"] == "high"])
        medium = len([f for f in self.results["findings"] if f["severity"] == "medium"])
        low = len([f for f in self.results["findings"] if f["severity"] == "low"])
        self.results["summary"] = {
            "total_findings": total,
            "high": high,
            "medium": medium,
            "low": low,
            "scan_methods": self.results["scan_methods"]
        }

    def save_results(self, output_file: str = ""):
        if not output_file:
            output_file = str(Path(__file__).parent / "sca_scan_results.json")
        try:
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump(self.results, f, indent=2)
            print(f"💾 Results saved to: {output_file}")
        except Exception as e:
            logging.error(f"Error saving results: {e}")

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="SCA (Dependency) Scanner")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--file", type=str, help="Scan a specific dependency file")
    group.add_argument("--dir", type=str, help="Scan a specific directory for dependencies")
    parser.add_argument("--output", type=str, default="", help="Output file for results (default: sca_scan_results.json)")
    parser.add_argument("--output-dir", type=str, default="", help="Directory to save the results file in")
    parser.add_argument("--path", nargs="?", default=".", help="Path to the project to scan (default: current directory)")
    args = parser.parse_args()

    # Determine scan target
    if args.file:
        scan_path = args.file
    elif args.dir:
        scan_path = args.dir
    else:
        scan_path = args.path

    scanner = SCAScanner(scan_path)
    scanner.scan_project()

    # Determine output file path
    output_file = args.output
    if args.output_dir:
        output_dir = Path(args.output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        if not output_file:
            output_file = output_dir / "sca_scan_results.json"
        else:
            output_file = output_dir / Path(output_file).name
    scanner.save_results(str(output_file) if output_file else "") 