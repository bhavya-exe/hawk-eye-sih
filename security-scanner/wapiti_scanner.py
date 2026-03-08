#!/usr/bin/env python3
"""
Wapiti Scanner - Consolidated scanning functionality
"""
import subprocess
import json
import sys
import os
from pathlib import Path
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Any, List, Optional

# Result sender integration
try:
    from result_sender import send_result
    RESULT_SENDER_AVAILABLE = True
except ImportError:
    RESULT_SENDER_AVAILABLE = False
    send_result = None

# Configuration - use current directory for results
RESULTS_DIR = Path("./results")
REPORTS_DIR = Path("./reports")
RESULTS_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

MODULES = {
    "sql": "SQL Injection",
    "xss": "Cross-Site Scripting (XSS)",
    "file": "File Inclusion (LFI/RFI)",
    "exec": "Command Injection",
    "ssrf": "Server-Side Request Forgery",
    "path": "Directory Traversal",
    "upload": "File Upload Vulnerabilities",
    "auth": "Weak/Missing Authentication",
    "crlf": "CRLF Injection",
    "redirect": "Open Redirects",
    "methods": "Dangerous HTTP Methods",
    "backup": "Backup File Exposure",
    "cors": "CORS/Cookie Issues"
}


class WapitiScanner:
    """Main scanner class with all functionality"""
    
    def __init__(self, use_docker: bool = True, docker_image: str = "cyberwatch/wapiti:latest"):
        """
        Initialize Wapiti scanner
        
        Args:
            use_docker: Use Docker image (recommended)
            docker_image: Docker image name
        """
        self.use_docker = use_docker
        self.docker_image = docker_image
        self.wapiti_cmd = "wapiti"
    
    def scan(self, target: str, module: str = "xss,sql,file", depth: int = 3) -> Dict[str, Any]:
        """
        Execute a Wapiti vulnerability check
        
        PURPOSE: Web vulnerability scanning
        USE WHEN: Need XSS/SQLi/LFI checks
        AVOID: Large-scale scanning
        
        Args:
            target: Target URL
            module: Quick check modules (default: xss,sql,file)
            depth: Crawl depth (1-10, default: 3)
        
        Returns:
            Scan results dictionary
        """
        # Validate depth
        depth = max(1, min(10, depth))
        return self._scan_quick(target, module, depth)
    
    def _scan_quick(self, target: str, modules: str, depth: int = 3) -> Dict[str, Any]:
        """Quick scan with limited modules"""
        sys.stderr.write(f"[*] Starting Wapiti scan on {target}\n")
        sys.stderr.write(f"[*] Modules: {modules}, Depth: {depth}\n")
        
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        
        output_file = str(RESULTS_DIR / f"wapiti_quick_scan.json")
        
        # Map depth to scope: 1-2=url, 3-5=page, 6-8=folder, 9-10=domain
        if depth <= 2:
            scope = "url"
        elif depth <= 5:
            scope = "page"
        elif depth <= 8:
            scope = "folder"
        else:
            scope = "domain"
        
        if self.use_docker:
            results_path = str(RESULTS_DIR.absolute()).replace('\\', '/')
            if ':' in results_path:
                drive = results_path[0].lower()
                results_path = f'/{drive}{results_path[2:]}'
            
            cmd = [
                "docker", "run", "--rm",
                "-v", f"{results_path}:/results",
                self.docker_image,
                "-u", target,
                "-m", modules,
                "--scope", scope,
                "--max-depth", str(depth),
                "--max-links-per-page", str(10 + depth * 5),  # Scale links with depth
                "-f", "json",
                "-o", f"/results/wapiti_quick_scan.json"
            ]
        else:
            cmd = [
                self.wapiti_cmd,
                "-u", target,
                "-m", modules,
                "--scope", scope,
                "-d", str(depth),
                "-f", "json",
                "-o", output_file
            ]
        
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300  # 5 min max for quick scan
            )
            
            # Parse findings from output file
            findings = None
            vulnerabilities = []
            
            if Path(output_file).exists():
                try:
                    with open(output_file, 'r') as f:
                        findings = json.load(f)
                    
                    # Extract vulnerabilities from Wapiti JSON format
                    if findings and isinstance(findings, dict):
                        vuln_data = findings.get('vulnerabilities', findings.get('classifications', {}))
                        if isinstance(vuln_data, dict):
                            for vuln_type, vuln_list in vuln_data.items():
                                if isinstance(vuln_list, list):
                                    for v in vuln_list:
                                        vulnerabilities.append({
                                            'type': vuln_type,
                                            'path': v.get('path', v.get('url', '')),
                                            'method': v.get('method', 'GET'),
                                            'parameter': v.get('parameter', ''),
                                            'info': v.get('info', v.get('description', '')),
                                            'http_request': v.get('http_request', ''),
                                            'curl_command': v.get('curl_command', ''),
                                            'wstg': v.get('wstg', ''),
                                            'severity': self._get_severity(vuln_type)
                                        })
                except Exception as e:
                    sys.stderr.write(f"[-] Error parsing output: {e}\n")
            
            scan_result = {
                "success": result.returncode == 0 or len(vulnerabilities) > 0,
                "tool": "wapiti",
                "role": "speed",
                "purpose": "Web vulnerability scanning",
                "target": target,
                "host": target.replace('https://', '').replace('http://', '').split('/')[0],
                "modules": modules,
                "output_file": output_file,
                "timestamp": datetime.now().isoformat(),
                "vulnerabilities_found": len(vulnerabilities),
                "vulnerabilities": vulnerabilities,
                "findings": findings,
                "stdout": result.stdout,
                "stderr": result.stderr,
                "exit_code": result.returncode
            }
            
            if scan_result["success"]:
                sys.stderr.write(f"[+] Scan completed - {len(vulnerabilities)} vulnerabilities found\n")
            else:
                sys.stderr.write(f"[-] Scan failed\n")
            
            return scan_result
            
        except subprocess.TimeoutExpired:
            return {"success": False, "error": "Quick scan timeout (300s)", "target": target, "modules": modules}
        except Exception as e:
            return {"success": False, "error": str(e), "target": target, "modules": modules}
    
    # Quick scan method only


def list_modules():
    """List all available modules"""
    print("\nAvailable Wapiti Modules:")
    print("-" * 60)
    for module, description in MODULES.items():
        print(f"  {module:15} - {description}")
    print("-" * 60)
    print(f"\nTotal modules: {len(MODULES)}")
