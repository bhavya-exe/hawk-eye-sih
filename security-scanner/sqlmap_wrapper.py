#!/usr/bin/env python3
"""
SQLMap Wrapper - SQL Injection Detection Tool
Automated SQL injection and database takeover tool
"""
import subprocess
import json
import os
import re
import logging
import time
from typing import Dict, List, Any, Optional
from datetime import datetime
from pathlib import Path

# Result sender integration
try:
    from result_sender import send_result
    RESULT_SENDER_AVAILABLE = True
except ImportError:
    RESULT_SENDER_AVAILABLE = False
    send_result = None

logger = logging.getLogger(__name__)


class SQLMapWrapper:
    """
    Wrapper for SQLMap - SQL Injection Scanner
    
    Purpose: Detect and exploit SQL injection vulnerabilities
    Use when: Testing web forms, URL parameters, cookies for SQLi
    """
    
    def __init__(self, results_dir: str = "./sqlmap-results"):
        """Initialize SQLMap wrapper"""
        # Auto-detect Docker environment
        if os.path.exists('/.dockerenv'):
            default_dir = "/scanner/results/sqlmap"
        else:
            default_dir = "./results/sqlmap"
        
        self.results_dir = Path(results_dir) if results_dir != "./sqlmap-results" else Path(default_dir)
        self.results_dir.mkdir(parents=True, exist_ok=True)
        self.scan_history = []
        
        logger.info("SQLMap wrapper initialized")
    
    def is_available(self) -> bool:
        """Check if SQLMap is available"""
        try:
            result = subprocess.run(
                ["sqlmap", "--version"],
                capture_output=True,
                text=True,
                timeout=10
            )
            return result.returncode == 0 or "sqlmap" in result.stdout.lower()
        except Exception as e:
            logger.error(f"SQLMap availability check failed: {e}")
            return False
    
    def scan(
        self,
        url: str,
        # Target specification
        data: Optional[str] = None,  # POST data
        cookie: Optional[str] = None,
        # Detection
        level: int = 1,  # 1-5 (higher = more tests)
        risk: int = 1,   # 1-3 (higher = more dangerous tests)
        # Techniques
        technique: Optional[str] = None,  # BEUSTQ
        # Injection
        param: Optional[str] = None,  # Parameter to test
        dbms: Optional[str] = None,   # Target DBMS
        # Enumeration
        dbs: bool = False,      # Enumerate databases
        tables: bool = False,   # Enumerate tables
        columns: bool = False,  # Enumerate columns
        dump: bool = False,     # Dump data
        # Output
        batch: bool = True,     # Non-interactive
        forms: bool = False,    # Parse forms
        crawl: int = 0,         # Crawl depth
        # Misc
        random_agent: bool = True,
        timeout: int = 300,
        threads: int = 1,
        proxy: Optional[str] = None,
        tor: bool = False,
        extra_args: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Run SQLMap scan
        
        Args:
            url: Target URL with parameter (e.g., "http://site.com/page?id=1")
            data: POST data string
            cookie: Cookie string
            level: Test level (1-5)
            risk: Risk level (1-3)
            technique: SQLi techniques (B=Boolean, E=Error, U=Union, S=Stacked, T=Time, Q=Inline)
            param: Specific parameter to test
            dbms: Target database type (mysql, postgresql, mssql, oracle, sqlite)
            dbs: Enumerate databases
            tables: Enumerate tables
            columns: Enumerate columns
            dump: Dump table data
            batch: Non-interactive mode
            forms: Auto-parse and test forms
            crawl: Crawl depth for finding injection points
            random_agent: Use random User-Agent
            timeout: Command timeout
            threads: Number of threads
            proxy: Proxy URL
            tor: Use Tor network
            extra_args: Additional arguments
            
        Returns:
            Dict with scan results
        """
        start_time = datetime.now()
        scan_id = f"sqlmap_{int(start_time.timestamp())}"
        
        # Output directory for this scan
        output_dir = self.results_dir / scan_id
        output_dir.mkdir(parents=True, exist_ok=True)
        
        # Build command
        cmd = [
            "sqlmap",
            "-u", url,
            "--output-dir", str(output_dir),
            "--level", str(level),
            "--risk", str(risk),
            "--threads", str(threads)
        ]
        
        # POST data
        if data:
            cmd.extend(["--data", data])
        
        # Cookie
        if cookie:
            cmd.extend(["--cookie", cookie])
        
        # Technique
        if technique:
            cmd.extend(["--technique", technique])
        
        # Parameter
        if param:
            cmd.extend(["-p", param])
        
        # DBMS
        if dbms:
            cmd.extend(["--dbms", dbms])
        
        # Enumeration
        if dbs:
            cmd.append("--dbs")
        if tables:
            cmd.append("--tables")
        if columns:
            cmd.append("--columns")
        if dump:
            cmd.append("--dump")
        
        # Batch mode
        if batch:
            cmd.append("--batch")
        
        # Forms
        if forms:
            cmd.append("--forms")
        
        # Crawl
        if crawl > 0:
            cmd.extend(["--crawl", str(crawl)])
        
        # Random agent
        if random_agent:
            cmd.append("--random-agent")
        
        # Proxy
        if proxy:
            cmd.extend(["--proxy", proxy])
        
        # Tor
        if tor:
            cmd.append("--tor")
        
        # Extra args
        if extra_args:
            cmd.extend(extra_args.split())
        
        logger.info(f"Running SQLMap: {' '.join(cmd)}")
        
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
            vulnerabilities = self._parse_output(result.stdout, output_dir)
            
            scan_result = {
                'success': True,
                'scan_id': scan_id,
                'tool': 'sqlmap',
                'target': url,
                'level': level,
                'risk': risk,
                'start_time': start_time.isoformat(),
                'end_time': end_time.isoformat(),
                'duration_seconds': duration,
                'vulnerabilities_found': len(vulnerabilities),
                'vulnerabilities': vulnerabilities,
                'injectable': len(vulnerabilities) > 0,
                'output_dir': str(output_dir),
                'command': ' '.join(cmd),
                'stdout': result.stdout[-2000:] if len(result.stdout) > 2000 else result.stdout,
                'stderr': result.stderr[-500:] if len(result.stderr) > 500 else result.stderr,
                'exit_code': result.returncode
            }
            
            # Save JSON results
            results_file = output_dir / "scan_results.json"
            with open(results_file, 'w') as f:
                json.dump(scan_result, f, indent=2)
            
            self.scan_history.append(scan_result)
            
            logger.info(f"SQLMap scan completed: {len(vulnerabilities)} injection points in {duration:.2f}s")
            return scan_result
            
        except subprocess.TimeoutExpired:
            return {
                'success': False,
                'scan_id': scan_id,
                'error': f'Scan timeout after {timeout}s',
                'target': url
            }
        except Exception as e:
            logger.error(f"SQLMap scan failed: {e}")
            return {
                'success': False,
                'scan_id': scan_id,
                'error': str(e),
                'target': url
            }
    
    def _parse_output(self, stdout: str, output_dir: Path) -> List[Dict[str, Any]]:
        """Parse SQLMap output for vulnerabilities"""
        vulnerabilities = []
        
        # Check for injection patterns in output
        injectable_patterns = [
            r"Parameter: (\S+) \((.*?)\)",
            r"Type: (.*?)\n.*?Title: (.*?)\n",
            r"Payload: (.*?)(?:\n|$)"
        ]
        
        # Find injectable parameters
        param_matches = re.findall(r"Parameter: (\S+) \(([^)]+)\)", stdout)
        for param, method in param_matches:
            vuln = {
                'parameter': param,
                'method': method,
                'types': [],
                'payloads': []
            }
            vulnerabilities.append(vuln)
        
        # Find injection types
        type_matches = re.findall(r"Type: (.*?)\n\s+Title: (.*?)\n", stdout)
        for inj_type, title in type_matches:
            if vulnerabilities:
                vulnerabilities[-1]['types'].append({
                    'type': inj_type.strip(),
                    'title': title.strip()
                })
        
        # Find payloads
        payload_matches = re.findall(r"Payload: (.*?)(?:\n|$)", stdout)
        for payload in payload_matches:
            if vulnerabilities:
                vulnerabilities[-1]['payloads'].append(payload.strip())
        
        # Check for database info
        if "available databases" in stdout.lower():
            db_matches = re.findall(r"\[\*\] (\w+)", stdout)
            for vuln in vulnerabilities:
                vuln['databases'] = db_matches
        
        # Also check log file if exists
        log_file = output_dir / "log"
        if log_file.exists():
            try:
                with open(log_file, 'r') as f:
                    log_content = f.read()
                    # Additional parsing from log
            except Exception:
                pass
        
        return vulnerabilities
    
    # =========================================================================
    # Convenience Methods
    # =========================================================================
    
    def quick_scan(self, url: str) -> Dict[str, Any]:
        """Quick scan with default settings"""
        return self.scan(url, level=1, risk=1)
    
    def deep_scan(self, url: str) -> Dict[str, Any]:
        """Deep scan with higher level/risk"""
        return self.scan(url, level=3, risk=2, timeout=600)
    
    def full_scan(self, url: str) -> Dict[str, Any]:
        """Full scan with maximum detection"""
        return self.scan(url, level=5, risk=3, timeout=900)
    
    def form_scan(self, url: str, crawl_depth: int = 2) -> Dict[str, Any]:
        """Scan forms on a page"""
        return self.scan(url, forms=True, crawl=crawl_depth)
    
    def post_scan(self, url: str, data: str) -> Dict[str, Any]:
        """Scan POST parameters"""
        return self.scan(url, data=data)
    
    def cookie_scan(self, url: str, cookie: str) -> Dict[str, Any]:
        """Scan cookie parameters"""
        return self.scan(url, cookie=cookie, level=2)
    
    def enumerate_dbs(self, url: str) -> Dict[str, Any]:
        """Enumerate databases after finding injection"""
        return self.scan(url, dbs=True)
    
    def enumerate_tables(self, url: str, database: str) -> Dict[str, Any]:
        """Enumerate tables in a database"""
        return self.scan(url, tables=True, extra_args=f"-D {database}")
    
    def dump_table(self, url: str, database: str, table: str) -> Dict[str, Any]:
        """Dump data from a table"""
        return self.scan(url, dump=True, extra_args=f"-D {database} -T {table}")
    
    def get_scan_history(self) -> List[Dict]:
        """Get scan history"""
        return self.scan_history


# Example usage
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    
    scanner = SQLMapWrapper()
    
    print("Testing SQLMap availability...")
    if scanner.is_available():
        print("✓ SQLMap is available")
        
        # Note: Only test on authorized targets!
        # Example: result = scanner.quick_scan("http://testphp.vulnweb.com/listproducts.php?cat=1")
        print("  Ready for SQL injection testing")
        print("  Example: scanner.quick_scan('http://target.com/page?id=1')")
    else:
        print("✗ SQLMap not available")
