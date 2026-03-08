#!/usr/bin/env python3
"""
Nikto Scanner - Full Integration (100%)
Web server vulnerability scanner with complete feature support
"""
import subprocess
import json
import time
import logging
import re
import os
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional, Any, Union

# Import result sender for DB storage
try:
    from result_sender import ResultSender, send_result
    RESULT_SENDER_AVAILABLE = True
except ImportError:
    RESULT_SENDER_AVAILABLE = False

logger = logging.getLogger(__name__)


class NiktoScanner:
    """
    Full-featured Nikto scanner with 100% integration
    
    Supports:
    - All tuning options (0-9, a-c)
    - Plugin selection
    - Authentication (Basic, NTLM, cookies)
    - Evasion techniques (1-8)
    - Custom User-Agent
    - Proxy support
    - Multiple output formats (txt, csv, html, xml, json)
    - Database updates
    - Virtual host scanning
    - CGI directory scanning
    - SSL/TLS options
    """
    
    # Tuning Options
    TUNING_OPTIONS = {
        '0': 'File Upload',
        '1': 'Interesting File / Seen in logs',
        '2': 'Misconfiguration / Default File',
        '3': 'Information Disclosure',
        '4': 'Injection (XSS/Script/HTML)',
        '5': 'Remote File Retrieval - Inside Web Root',
        '6': 'Denial of Service',
        '7': 'Remote File Retrieval - Server Wide',
        '8': 'Command Execution / Remote Shell',
        '9': 'SQL Injection',
        'a': 'Authentication Bypass',
        'b': 'Software Identification',
        'c': 'Remote Source Inclusion',
        'x': 'Reverse Tuning (exclude specified)'
    }
    
    # Evasion Techniques
    EVASION_TECHNIQUES = {
        '1': 'Random URI encoding (non-UTF8)',
        '2': 'Directory self-reference (/./)',
        '3': 'Premature URL ending',
        '4': 'Prepend long random string',
        '5': 'Fake parameter',
        '6': 'TAB as request spacer',
        '7': 'Change the case of the URL',
        '8': 'Use Windows directory separator (\\)',
        'A': 'Use a carriage return (0x0d) as a request spacer',
        'B': 'Use binary value 0x0b as a request spacer'
    }
    
    # Output Formats
    OUTPUT_FORMATS = ['txt', 'csv', 'html', 'xml', 'json', 'nbe', 'msf']
    
    def __init__(
        self,
        use_docker: bool = True,
        docker_image: str = "securecodebox/nikto:latest",
        results_dir: str = "./nikto-results"
    ):
        """
        Initialize Nikto scanner
        
        Args:
            use_docker: Use Docker (recommended)
            docker_image: Nikto Docker image
            results_dir: Directory for scan results
        """
        # Auto-detect Docker environment
        if os.path.exists('/.dockerenv'):
            self.use_docker = False
            logger.info("Running inside Docker - using local Nikto")
        else:
            self.use_docker = use_docker
        
        self.docker_image = docker_image
        default_dir = "/scanner/results/nikto" if os.path.exists('/.dockerenv') else "./results/nikto"
        self.results_dir = Path(results_dir) if results_dir != "./nikto-results" else Path(default_dir)
        self.results_dir.mkdir(parents=True, exist_ok=True)
        self.scan_history = []
        
        logger.info(f"Nikto Scanner initialized (Docker: {self.use_docker})")
    
    def is_available(self) -> bool:
        """Check if Nikto is available"""
        try:
            if self.use_docker:
                cmd = ["docker", "run", "--rm", self.docker_image, "-Version"]
            else:
                cmd = ["nikto", "-Version"]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            return result.returncode == 0 or "Nikto" in result.stdout
        except Exception as e:
            logger.error(f"Nikto availability check failed: {e}")
            return False
    
    def scan(
        self,
        target: str,
        # Port & SSL
        port: Optional[int] = None,
        ssl: bool = False,
        # Tuning
        tuning: Optional[str] = None,  # 0-9, a-c, x (exclude)
        # Plugins
        plugins: Optional[Union[str, List[str]]] = None,
        # Authentication
        auth_id: Optional[str] = None,  # user:password for Basic auth
        auth_type: Optional[str] = None,  # Basic, NTLM
        cookies: Optional[str] = None,
        # Evasion
        evasion: Optional[str] = None,  # 1-8, A, B
        # Headers
        user_agent: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        # Proxy
        proxy: Optional[str] = None,  # http://host:port
        proxy_auth: Optional[str] = None,  # user:password
        # Output
        output_format: str = "json",  # txt, csv, html, xml, json
        output_file: Optional[str] = None,
        # Virtual Host
        vhost: Optional[str] = None,
        # CGI
        cgi_dirs: Optional[Union[str, List[str]]] = None,  # 'all', 'none', or list
        # Scanning Options
        no_cache: bool = False,
        no_interactive: bool = True,
        no_404: bool = False,
        follow_redirects: bool = False,
        max_time: Optional[str] = None,  # e.g., "30m", "1h"
        pause: Optional[int] = None,  # Pause between tests (seconds)
        # Database
        db_check: bool = False,
        update: bool = False,
        # Misc
        display: Optional[str] = None,  # 1234EPVD
        single: bool = False,  # Single request mode
        timeout: int = 600,
        extra_args: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Run comprehensive Nikto scan with full feature support
        
        Args:
            target: Target URL or hostname
            port: Target port
            ssl: Use SSL/HTTPS
            tuning: Scan tuning (0-9, a-c, x for exclude)
            plugins: Plugins to use
            auth_id: Basic auth credentials (user:password)
            auth_type: Authentication type (Basic, NTLM)
            cookies: Cookie string
            evasion: Evasion technique (1-8, A, B)
            user_agent: Custom User-Agent
            headers: Custom headers
            proxy: Proxy URL
            proxy_auth: Proxy authentication
            output_format: Output format
            output_file: Output filename
            vhost: Virtual host header
            cgi_dirs: CGI directories to scan
            no_cache: Disable response caching
            no_interactive: Disable interactive features
            no_404: Disable 404 guessing
            follow_redirects: Follow redirects
            max_time: Maximum scan time
            pause: Pause between tests
            db_check: Check database version
            update: Update databases
            display: Display options
            single: Single request mode
            timeout: Command timeout
            extra_args: Additional arguments
            
        Returns:
            Dict with scan results
        """
        start_time = datetime.now()
        scan_id = f"nikto_{int(start_time.timestamp())}"
        
        # Clean target
        clean_target = target.replace('http://', '').replace('https://', '').strip('/')
        if '/' in clean_target:
            clean_target = clean_target.split('/')[0]
        
        # Determine output file
        if output_file:
            out_file = self.results_dir / output_file
        else:
            out_file = self.results_dir / f"{scan_id}.{output_format}"
        
        # Build command
        cmd = []
        
        if self.use_docker:
            # Convert path for Docker
            results_path = str(self.results_dir.absolute()).replace('\\', '/')
            if ':' in results_path:  # Windows path
                drive = results_path[0].lower()
                results_path = f'/{drive}{results_path[2:]}'
            
            cmd = [
                "docker", "run", "--rm",
                "-v", f"{results_path}:/results",
                self.docker_image
            ]
            docker_output = f"/results/{out_file.name}"
        else:
            cmd = ["nikto"]
            docker_output = str(out_file)
        
        # Target
        cmd.extend(["-h", clean_target])
        
        # Port
        if port:
            cmd.extend(["-p", str(port)])
        elif ssl:
            cmd.extend(["-p", "443"])
        
        # SSL
        if ssl:
            cmd.append("-ssl")
        
        # Tuning
        if tuning:
            cmd.extend(["-Tuning", tuning])
        
        # Plugins
        if plugins:
            if isinstance(plugins, list):
                plugins = ";".join(plugins)
            cmd.extend(["-Plugins", plugins])
        
        # Authentication
        if auth_id:
            cmd.extend(["-id", auth_id])
        if auth_type:
            cmd.extend(["-authtype", auth_type])
        if cookies:
            cmd.extend(["-cookies", cookies])
        
        # Evasion
        if evasion:
            cmd.extend(["-evasion", evasion])
        
        # Headers
        if user_agent:
            cmd.extend(["-useragent", user_agent])
        if headers:
            for key, value in headers.items():
                cmd.extend(["-header", f"{key}: {value}"])
        
        # Proxy
        if proxy:
            cmd.extend(["-useproxy", proxy])
        if proxy_auth:
            cmd.extend(["-proxyauth", proxy_auth])
        
        # Virtual Host
        if vhost:
            cmd.extend(["-vhost", vhost])
        
        # CGI Directories
        if cgi_dirs:
            if isinstance(cgi_dirs, list):
                cgi_dirs = " ".join(cgi_dirs)
            cmd.extend(["-Cgidirs", cgi_dirs])
        
        # Scanning Options
        if no_cache:
            cmd.append("-nocache")
        if no_interactive:
            cmd.append("-nointeractive")
        if no_404:
            cmd.append("-no404")
        if follow_redirects:
            cmd.append("-followredirects")
        if max_time:
            cmd.extend(["-maxtime", max_time])
        if pause:
            cmd.extend(["-Pause", str(pause)])
        
        # Database
        if db_check:
            cmd.append("-dbcheck")
        if update:
            cmd.append("-update")
        
        # Display
        if display:
            cmd.extend(["-Display", display])
        
        # Single request mode
        if single:
            cmd.append("-Single")
        
        # Output
        cmd.extend(["-Format", output_format])
        cmd.extend(["-output", docker_output])
        
        # Extra arguments
        if extra_args:
            cmd.extend(extra_args.split())
        
        logger.info(f"Running Nikto: {' '.join(cmd)}")
        
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout
            )
            
            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds()
            
            # Parse results
            findings = self._parse_results(out_file, output_format)
            
            # Normalize findings for consistent output
            normalized_findings = []
            for f in findings:
                normalized_findings.append({
                    'id': f.get('id', f.get('osvdb', '')),
                    'osvdb': f.get('osvdb', ''),
                    'method': f.get('method', 'GET'),
                    'url': f.get('url', '/'),
                    'msg': f.get('description', f.get('msg', '')),
                    'description': f.get('description', f.get('msg', '')),
                    'references': f.get('references', ''),
                    'severity': f.get('severity', 'medium')
                })
            
            scan_result = {
                'scan_id': scan_id,
                'tool': 'nikto',
                'success': True,  # Nikto often returns non-zero even on success
                'target': target,
                'host': clean_target,
                'ip': clean_target,
                'port': port or (443 if ssl else 80),
                'ssl': ssl,
                'tuning': tuning,
                'start_time': start_time.isoformat(),
                'end_time': end_time.isoformat(),
                'duration_seconds': duration,
                'findings_count': len(normalized_findings),
                'findings': normalized_findings,
                'vulnerabilities': normalized_findings,  # Alias for parser compatibility
                'output_file': str(out_file),
                'output_format': output_format,
                'command': ' '.join(cmd),
                'stdout': result.stdout,
                'stderr': result.stderr,
                'exit_code': result.returncode
            }
            
            # Save JSON results locally (backup)
            json_file = self.results_dir / f"{scan_id}_results.json"
            with open(json_file, 'w') as f:
                json.dump(scan_result, f, indent=2)
            
            # Send results to API for DB storage
            if RESULT_SENDER_AVAILABLE:
                try:
                    # Prepare raw output for API - proper JSON structure
                    # Each finding should be a complete vulnerability object
                    normalized_findings = []
                    for f in findings:
                        normalized_findings.append({
                            'id': f.get('id', f.get('osvdb', '')),
                            'osvdb': f.get('osvdb', ''),
                            'method': f.get('method', 'GET'),
                            'url': f.get('url', '/'),
                            'msg': f.get('description', f.get('msg', '')),
                            'description': f.get('description', f.get('msg', '')),
                            'references': f.get('references', ''),
                            'severity': f.get('severity', 'medium')
                        })
                    
                    raw_output = {
                        'host': clean_target,
                        'ip': clean_target,
                        'port': port or (443 if ssl else 80),
                        'ssl': ssl,
                        'banner': '',
                        'vulnerabilities': normalized_findings,
                        'findings_count': len(normalized_findings)
                    }
                    
                    send_result(
                        scan_id=scan_id,
                        tool='nikto',
                        target=target,
                        raw_output=raw_output,
                        success=True,
                        start_time=start_time.isoformat(),
                        end_time=end_time.isoformat(),
                        duration=duration,
                        exit_code=result.returncode,
                        command=' '.join(cmd),
                        output_format='json'
                    )
                    logger.info(f"Nikto results sent to API for DB storage")
                except Exception as e:
                    logger.warning(f"Failed to send results to API: {e}")
            
            self.scan_history.append(scan_result)
            
            logger.info(f"Nikto scan completed: {len(findings)} findings in {duration:.2f}s")
            return scan_result
            
        except subprocess.TimeoutExpired:
            logger.error(f"Scan timeout after {timeout}s")
            return {
                'scan_id': scan_id,
                'success': False,
                'error': f'Scan timeout after {timeout}s',
                'target': target
            }
        except Exception as e:
            logger.error(f"Scan failed: {e}")
            return {
                'scan_id': scan_id,
                'success': False,
                'error': str(e),
                'target': target
            }

    def _parse_results(self, output_file: Path, format: str) -> List[Dict]:
        """Parse Nikto output based on format"""
        findings = []
        
        try:
            if not output_file.exists():
                logger.warning(f"Output file not found: {output_file}")
                return findings
            
            with open(output_file, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            if format == 'json':
                findings = self._parse_json(content)
            elif format == 'xml':
                findings = self._parse_xml(content)
            elif format == 'csv':
                findings = self._parse_csv(content)
            else:  # txt, html, etc.
                findings = self._parse_text(content)
                
        except Exception as e:
            logger.warning(f"Could not parse results: {e}")
        
        return findings
    
    def _parse_json(self, content: str) -> List[Dict]:
        """Parse JSON output from Nikto"""
        findings = []
        
        # First, try to convert Python dict string to JSON if needed
        # Nikto sometimes outputs Python-style dicts with single quotes
        try:
            # Try standard JSON first
            data = json.loads(content)
        except json.JSONDecodeError:
            # Try converting Python dict string to JSON
            try:
                # Replace Python-style syntax with JSON
                json_content = content.replace("'", '"')
                json_content = json_content.replace('None', 'null')
                json_content = json_content.replace('True', 'true')
                json_content = json_content.replace('False', 'false')
                data = json.loads(json_content)
            except json.JSONDecodeError as e:
                logger.warning(f"JSON parse error: {e}, falling back to text parsing")
                return self._parse_text(content)
        
        # Extract vulnerabilities from the parsed data
        findings = self._extract_vulnerabilities(data)
        return findings
    
    def _extract_vulnerabilities(self, data) -> List[Dict]:
        """Extract vulnerabilities from parsed Nikto data"""
        findings = []
        
        if isinstance(data, dict):
            # Check for direct vulnerabilities array
            vulns = data.get('vulnerabilities', [])
            
            for vuln in vulns:
                findings.append({
                    'id': vuln.get('id', ''),
                    'osvdb': vuln.get('OSVDB', vuln.get('osvdb', '')),
                    'method': vuln.get('method', 'GET'),
                    'url': vuln.get('url', '/'),
                    'description': vuln.get('msg', vuln.get('description', '')),
                    'references': vuln.get('references', ''),
                    'severity': self._determine_severity(vuln.get('msg', vuln.get('description', '')))
                })
                    
        elif isinstance(data, list):
            # Array of findings or hosts
            for item in data:
                if isinstance(item, dict):
                    # Check if item has vulnerabilities nested
                    if 'vulnerabilities' in item:
                        for vuln in item.get('vulnerabilities', []):
                            findings.append({
                                'id': vuln.get('id', ''),
                                'osvdb': vuln.get('OSVDB', vuln.get('osvdb', '')),
                                'method': vuln.get('method', 'GET'),
                                'url': vuln.get('url', '/'),
                                'description': vuln.get('msg', vuln.get('description', '')),
                                'references': vuln.get('references', ''),
                                'severity': self._determine_severity(vuln.get('msg', ''))
                            })
                    else:
                        # Direct vulnerability item
                        findings.append({
                            'id': item.get('id', ''),
                            'osvdb': item.get('OSVDB', item.get('osvdb', '')),
                            'method': item.get('method', 'GET'),
                            'url': item.get('url', '/'),
                            'description': item.get('msg', item.get('description', str(item))),
                            'references': item.get('references', ''),
                            'severity': self._determine_severity(item.get('msg', ''))
                        })
                else:
                    findings.append({
                        'description': str(item),
                        'severity': 'info'
                    })
        
        return findings
    
    def _parse_xml(self, content: str) -> List[Dict]:
        """Parse XML output"""
        import xml.etree.ElementTree as ET
        findings = []
        try:
            root = ET.fromstring(content)
            for item in root.findall('.//item'):
                findings.append({
                    'id': item.get('id', ''),
                    'osvdb': item.get('osvdb', ''),
                    'method': item.get('method', ''),
                    'url': item.findtext('uri', ''),
                    'description': item.findtext('description', ''),
                    'severity': self._determine_severity(item.findtext('description', ''))
                })
        except ET.ParseError:
            findings = self._parse_text(content)
        return findings
    
    def _parse_csv(self, content: str) -> List[Dict]:
        """Parse CSV output"""
        import csv
        from io import StringIO
        findings = []
        try:
            reader = csv.DictReader(StringIO(content))
            for row in reader:
                findings.append({
                    'url': row.get('URI', row.get('url', '')),
                    'method': row.get('Method', row.get('method', '')),
                    'description': row.get('Description', row.get('msg', '')),
                    'severity': self._determine_severity(row.get('Description', ''))
                })
        except Exception:
            findings = self._parse_text(content)
        return findings
    
    def _parse_text(self, content: str) -> List[Dict]:
        """Parse text output"""
        findings = []
        for line in content.split('\n'):
            line = line.strip()
            if line.startswith('+ ') and not line.startswith('+ Target'):
                finding_text = line[2:].strip()
                
                # Extract OSVDB ID
                osvdb_match = re.search(r'OSVDB-(\d+)', finding_text)
                osvdb = osvdb_match.group(1) if osvdb_match else None
                
                # Extract URL if present
                url_match = re.search(r'(/[^\s:]+)', finding_text)
                url = url_match.group(1) if url_match else None
                
                findings.append({
                    'description': finding_text,
                    'osvdb': osvdb,
                    'url': url,
                    'severity': self._determine_severity(finding_text)
                })
        return findings
    
    def _determine_severity(self, finding: str) -> str:
        """Determine severity based on finding text"""
        if not finding:
            return 'info'
        
        finding_lower = finding.lower()
        
        # Critical
        if any(word in finding_lower for word in [
            'remote code', 'rce', 'command execution', 'shell', 'backdoor'
        ]):
            return 'critical'
        
        # High
        if any(word in finding_lower for word in [
            'sql injection', 'sqli', 'xss', 'cross-site', 'injection',
            'authentication bypass', 'file inclusion', 'lfi', 'rfi'
        ]):
            return 'high'
        
        # Medium
        if any(word in finding_lower for word in [
            'disclosure', 'exposure', 'sensitive', 'password', 'credential',
            'directory listing', 'backup', 'config'
        ]):
            return 'medium'
        
        # Low
        if any(word in finding_lower for word in [
            'misconfiguration', 'outdated', 'version', 'header', 'cookie'
        ]):
            return 'low'
        
        return 'info'
    
    # =========================================================================
    # Convenience Methods - Predefined Scan Types
    # =========================================================================
    
    def quick_scan(self, target: str, ssl: bool = False) -> Dict[str, Any]:
        """Quick scan - Basic checks only"""
        return self.scan(
            target,
            ssl=ssl,
            tuning="23b",  # Misconfig, Info Disclosure, Software ID
            max_time="10m"
        )
    
    def full_scan(self, target: str, ssl: bool = False) -> Dict[str, Any]:
        """Full comprehensive scan"""
        return self.scan(
            target,
            ssl=ssl,
            tuning="0123456789abc",  # All tuning options
            timeout=1800
        )
    
    def vuln_scan(self, target: str, ssl: bool = False) -> Dict[str, Any]:
        """Vulnerability-focused scan"""
        return self.scan(
            target,
            ssl=ssl,
            tuning="4589a",  # Injection, File Retrieval, SQL, Auth Bypass
        )
    
    def misconfig_scan(self, target: str, ssl: bool = False) -> Dict[str, Any]:
        """Misconfiguration scan"""
        return self.scan(
            target,
            ssl=ssl,
            tuning="2"  # Misconfiguration only
        )
    
    def info_scan(self, target: str, ssl: bool = False) -> Dict[str, Any]:
        """Information disclosure scan"""
        return self.scan(
            target,
            ssl=ssl,
            tuning="3b"  # Info Disclosure, Software ID
        )
    
    def injection_scan(self, target: str, ssl: bool = False) -> Dict[str, Any]:
        """Injection vulnerability scan"""
        return self.scan(
            target,
            ssl=ssl,
            tuning="49c"  # XSS, SQL Injection, Remote Source Inclusion
        )
    
    def evasive_scan(self, target: str, ssl: bool = False, evasion: str = "1234") -> Dict[str, Any]:
        """Evasive scan with IDS bypass techniques"""
        return self.scan(
            target,
            ssl=ssl,
            evasion=evasion,
            pause=2
        )
    
    def auth_scan(self, target: str, username: str, password: str, 
                  ssl: bool = False, auth_type: str = "Basic") -> Dict[str, Any]:
        """Authenticated scan"""
        return self.scan(
            target,
            ssl=ssl,
            auth_id=f"{username}:{password}",
            auth_type=auth_type
        )
    
    def proxy_scan(self, target: str, proxy: str, ssl: bool = False,
                   proxy_auth: Optional[str] = None) -> Dict[str, Any]:
        """Scan through proxy"""
        return self.scan(
            target,
            ssl=ssl,
            proxy=proxy,
            proxy_auth=proxy_auth
        )
    
    def vhost_scan(self, target: str, vhost: str, ssl: bool = False) -> Dict[str, Any]:
        """Virtual host scan"""
        return self.scan(
            target,
            ssl=ssl,
            vhost=vhost
        )
    
    def cgi_scan(self, target: str, ssl: bool = False) -> Dict[str, Any]:
        """CGI directory scan"""
        return self.scan(
            target,
            ssl=ssl,
            cgi_dirs="all",
            tuning="0578"  # File Upload, Remote File Retrieval, Command Exec
        )
    
    # =========================================================================
    # Utility Methods
    # =========================================================================
    
    def update_database(self) -> Dict[str, Any]:
        """Update Nikto databases"""
        if self.use_docker:
            cmd = ["docker", "run", "--rm", self.docker_image, "-update"]
        else:
            cmd = ["nikto", "-update"]
        
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            return {
                "success": result.returncode == 0,
                "output": result.stdout,
                "error": result.stderr if result.returncode != 0 else None
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    def check_database(self) -> Dict[str, Any]:
        """Check database version"""
        if self.use_docker:
            cmd = ["docker", "run", "--rm", self.docker_image, "-dbcheck"]
        else:
            cmd = ["nikto", "-dbcheck"]
        
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            return {
                "success": result.returncode == 0,
                "output": result.stdout,
                "error": result.stderr if result.returncode != 0 else None
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    def list_plugins(self) -> Dict[str, Any]:
        """List available plugins"""
        if self.use_docker:
            cmd = ["docker", "run", "--rm", self.docker_image, "-list-plugins"]
        else:
            cmd = ["nikto", "-list-plugins"]
        
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            return {
                "success": True,
                "plugins": result.stdout
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    def get_scan_history(self) -> List[Dict]:
        """Get all scan history"""
        return self.scan_history
    
    def generate_summary(self) -> str:
        """Generate summary of all scans"""
        if not self.scan_history:
            return "No Nikto scans performed yet"
        
        total_scans = len(self.scan_history)
        successful = sum(1 for s in self.scan_history if s.get('success'))
        total_findings = sum(s.get('findings_count', 0) for s in self.scan_history)
        
        # Count by severity
        severity_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
        for scan in self.scan_history:
            for finding in scan.get('findings', []):
                sev = finding.get('severity', 'info')
                if sev in severity_counts:
                    severity_counts[sev] += 1
        
        return f"""
Nikto Scanner Summary
{'=' * 50}
Total Scans: {total_scans}
Successful: {successful}
Failed: {total_scans - successful}
Total Findings: {total_findings}

Severity Breakdown:
  Critical: {severity_counts['critical']}
  High:     {severity_counts['high']}
  Medium:   {severity_counts['medium']}
  Low:      {severity_counts['low']}
  Info:     {severity_counts['info']}
{'=' * 50}
"""


# Example usage and testing
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    
    scanner = NiktoScanner(use_docker=False)
    
    print("Testing Nikto availability...")
    if scanner.is_available():
        print("✓ Nikto is available")
        
        # Test quick scan
        print("\nRunning quick scan on example.com...")
        result = scanner.quick_scan("example.com", ssl=True)
        
        if result["success"]:
            print(f"✓ Scan completed in {result['duration_seconds']:.2f}s")
            print(f"  Findings: {result['findings_count']}")
        else:
            print(f"✗ Scan failed: {result.get('error')}")
    else:
        print("✗ Nikto not available")
    
    print(scanner.generate_summary())
