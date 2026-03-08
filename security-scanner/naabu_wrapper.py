#!/usr/bin/env python3
"""
Naabu Wrapper - Web-Focused Domain Port Scanner
Clean JSON API output for web GUI integration
"""
import subprocess
import json
import re
import os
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


class NaabuWrapper:
    """
    Wrapper for Naabu - Domain/Subdomain Web Port Scanner
    
    Purpose: Clean JSON output for API/automation
    Focus: HTTP/HTTPS ports, domain-based scanning
    NOT for: IP range scanning (use Masscan), detailed service detection (use Nmap)
    """
    
    # Common web ports
    WEB_PORTS = "80,81,443,8000,8008,8080,8443,8888,9000,9090,3000,5000"
    
    def __init__(self, results_dir: str = "./naabu-results"):
        """Initialize Naabu wrapper"""
        # Auto-detect Docker environment
        if os.path.exists('/.dockerenv'):
            logger.info("Running inside Docker - using local Naabu")
        
        default_dir = "/scanner/results/naabu" if os.path.exists('/.dockerenv') else "./results/naabu"
        self.results_dir = Path(results_dir) if results_dir != "./naabu-results" else Path(default_dir)
        self.results_dir.mkdir(parents=True, exist_ok=True)
        self.scan_history = []
    
    def is_available(self) -> bool:
        """Check if Naabu is available"""
        try:
            result = subprocess.run(
                ["naabu", "-version"],
                capture_output=True,
                text=True,
                timeout=10
            )
            return result.returncode == 0
        except Exception as e:
            logger.error(f"Naabu availability check failed: {e}")
            return False
    
    def scan(
        self,
        target: str,
        ports: Optional[str] = None,
        top_ports: Optional[int] = None,
        rate: int = 1000,
        timeout_seconds: int = 10,
        retries: int = 1,
        scan_timeout: int = 120
    ) -> Dict[str, Any]:
        """
        Scan domain for open ports - Clean JSON output
        
        Args:
            target: Domain name (e.g., "example.com")
            ports: Specific ports to scan (default: web ports)
            top_ports: Scan top N ports instead
            rate: Packets per second
            timeout_seconds: Per-host timeout
            retries: Number of retries
            scan_timeout: Total scan timeout
            
        Returns:
            Dict with clean JSON port data
        """
        start_time = datetime.now()
        scan_id = f"naabu_{int(start_time.timestamp())}"
        
        # Clean domain (remove protocol/path)
        domain = target.replace('https://', '').replace('http://', '').split('/')[0]
        
        # Validate domain (not IP)
        if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', domain):
            logger.warning("Naabu works best with domains. For IPs, consider RustScan/Masscan.")
        
        # Output file
        output_file = self.results_dir / f"{scan_id}.json"
        
        # Build command
        cmd = [
            'naabu',
            '-host', domain,
            '-json',
            '-silent',
            '-rate', str(rate),
            '-timeout', str(timeout_seconds),
            '-retries', str(retries),
            '-o', str(output_file)
        ]
        
        # Port specification
        if top_ports:
            cmd.extend(['-top-ports', str(top_ports)])
        elif ports:
            cmd.extend(['-p', ports])
        else:
            cmd.extend(['-p', self.WEB_PORTS])
        
        logger.info(f"Running Naabu: {' '.join(cmd)}")
        
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=scan_timeout
            )
            
            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds()
            
            # Parse results
            open_ports = self._parse_output(output_file, result.stdout)
            
            scan_result = {
                'success': True,
                'scan_id': scan_id,
                'tool': 'naabu',
                'role': 'api',
                'purpose': 'Clean JSON output for web GUI',
                'domain': domain,
                'ports_scanned': ports or self.WEB_PORTS,
                'open_ports': open_ports,
                'total_ports': len(open_ports),
                'api_friendly': True,
                'start_time': start_time.isoformat(),
                'end_time': end_time.isoformat(),
                'duration_seconds': duration,
                'output_file': str(output_file),
                'command': ' '.join(cmd),
                'exit_code': result.returncode
            }
            
            self.scan_history.append(scan_result)
            return scan_result
            
        except subprocess.TimeoutExpired:
            return {
                'success': False,
                'error': f'Naabu timeout after {scan_timeout}s',
                'domain': domain
            }
        except Exception as e:
            return {
                'success': False,
                'error': str(e),
                'domain': domain
            }
    
    def scan_subdomains(self, domains: List[str], **kwargs) -> Dict[str, Any]:
        """
        Scan multiple subdomains
        
        Args:
            domains: List of domain/subdomain names
            **kwargs: Additional arguments for scan()
            
        Returns:
            Dict with aggregated results
        """
        results = []
        
        for domain in domains:
            result = self.scan(domain, **kwargs)
            results.append(result)
        
        successful = [r for r in results if r.get('success')]
        total_ports = sum(r.get('total_ports', 0) for r in successful)
        
        return {
            'success': len(successful) > 0,
            'tool': 'naabu',
            'scan_type': 'subdomain_batch',
            'total_domains': len(domains),
            'successful_scans': len(successful),
            'failed_scans': len(results) - len(successful),
            'total_ports_found': total_ports,
            'results': results
        }
    
    def _parse_output(self, output_file: Path, stdout: str) -> List[Dict[str, Any]]:
        """Parse Naabu JSON output"""
        ports = []
        
        # Try file first
        content = ""
        if output_file.exists():
            try:
                with open(output_file, 'r') as f:
                    content = f.read()
            except Exception:
                pass
        
        # Fall back to stdout
        if not content:
            content = stdout
        
        # Parse JSON lines
        for line in content.strip().split('\n'):
            if not line:
                continue
            
            try:
                data = json.loads(line)
                
                if 'port' in data:
                    port_info = {
                        'port': data['port'],
                        'protocol': data.get('protocol', 'tcp'),
                        'host': data.get('host', ''),
                        'service_type': 'web' if self._is_web_port(data['port']) else 'other'
                    }
                    ports.append(port_info)
            
            except json.JSONDecodeError:
                continue
        
        # Sort by port number
        return sorted(ports, key=lambda x: x['port'])
    
    def _is_web_port(self, port: int) -> bool:
        """Check if port is a common web port"""
        web_ports = [80, 81, 443, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 3000, 5000]
        return port in web_ports
    
    def format_for_nmap(self, scan_result: Dict[str, Any]) -> str:
        """
        Format Naabu results for Nmap follow-up scan
        
        Args:
            scan_result: Result from scan()
            
        Returns:
            Comma-separated port string for Nmap
        """
        if not scan_result.get('success'):
            return ""
        
        ports = scan_result.get('open_ports', [])
        return ','.join(str(p['port']) for p in ports)
    
    def get_scan_history(self) -> List[Dict]:
        """Get scan history"""
        return self.scan_history


# Example usage
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    
    scanner = NaabuWrapper()
    
    print("Testing Naabu availability...")
    if scanner.is_available():
        print("✓ Naabu is available")
        
        print("\nRunning scan on example.com...")
        result = scanner.scan("example.com")
        
        if result.get('success'):
            print(f"✓ Found {result['total_ports']} open ports")
            for port in result.get('open_ports', []):
                print(f"  - {port['port']}/{port['protocol']}")
        else:
            print(f"✗ Scan failed: {result.get('error')}")
    else:
        print("✗ Naabu not available")
