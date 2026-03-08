#!/usr/bin/env python3
"""
Masscan Wrapper - High-Speed IP Range Scanner
ONLY for large-scale port discovery on IP ranges (/16, /24 networks)
"""
import subprocess
import json
import re
import sys
import os
import logging
from typing import Dict, List, Any, Optional
from datetime import datetime
from pathlib import Path

# Import result sender for DB storage
try:
    from result_sender import ResultSender, send_result
    RESULT_SENDER_AVAILABLE = True
except ImportError:
    RESULT_SENDER_AVAILABLE = False

logger = logging.getLogger(__name__)


class MasscanWrapper:
    """
    Wrapper for Masscan - Internet-scale port scanning
    
    Purpose: Scan large IP ranges at high speed (10M packets/sec)
    Use when: Scanning /16, /24 networks or 1000+ IPs
    Avoid: Single targets (use RustScan instead)
    """
    
    def __init__(self, results_dir: str = "./masscan-results"):
        """Initialize Masscan wrapper"""
        # Auto-detect Docker environment
        if os.path.exists('/.dockerenv'):
            logger.info("Running inside Docker - using local Masscan")
        
        default_dir = "/scanner/results/masscan" if os.path.exists('/.dockerenv') else "./results/masscan"
        self.results_dir = Path(results_dir) if results_dir != "./masscan-results" else Path(default_dir)
        self.results_dir.mkdir(parents=True, exist_ok=True)
        self.scan_history = []
    
    def is_available(self) -> bool:
        """Check if Masscan is available"""
        try:
            result = subprocess.run(
                ["masscan", "--version"],
                capture_output=True,
                text=True,
                timeout=5
            )
            return result.returncode == 0 or "masscan" in result.stdout.lower()
        except Exception as e:
            logger.error(f"Masscan availability check failed: {e}")
            return False
    
    def scan(
        self,
        ip_range: str,
        ports: str = "80,443,22,21,25,3389,8080,8443",
        rate: Optional[int] = None,
        timeout: int = 300
    ) -> Dict[str, Any]:
        """
        Masscan LARGE IP RANGE scan ONLY
        
        Args:
            ip_range: IP range in CIDR (e.g., "192.168.1.0/24", "10.0.0.0/16")
            ports: Ports to scan (comma-separated or range)
            rate: Packets per second (auto-calculated if None)
            timeout: Command timeout in seconds
        
        Returns:
            Dict with discovered IPs and their open ports
        """
        start_time = datetime.now()
        scan_id = f"masscan_{int(start_time.timestamp())}"
        
        # Validate and convert IP range
        if '/' not in ip_range:
            # Check if it's a valid IP - convert to /32
            if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', ip_range):
                ip_range = f"{ip_range}/32"
                logger.info(f"Auto-converted to CIDR: {ip_range}")
            else:
                return {
                    'success': False,
                    'error': 'Masscan requires IP address or CIDR notation. Use RustScan for domains.',
                    'tool': 'masscan',
                    'role': 'scale'
                }
        
        # Auto-calculate rate based on range size
        cidr_size = int(ip_range.split('/')[-1])
        if rate is None:
            rate = self._get_recommended_rate(cidr_size)
        
        # Output file
        output_file = self.results_dir / f"{scan_id}.json"
        
        # Build masscan command
        cmd = [
            'masscan',
            ip_range,
            '-p', ports,
            '--rate', str(rate),
            '-oJ', str(output_file),
            '--open-only'
        ]
        
        logger.info(f"Running Masscan: {' '.join(cmd)}")
        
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
            discovered = self._parse_output(output_file)
            
            scan_result = {
                'success': True,
                'scan_id': scan_id,
                'tool': 'masscan',
                'role': 'scale',
                'purpose': 'Large-scale IP range discovery',
                'ip_range': ip_range,
                'cidr_size': cidr_size,
                'ports_scanned': ports,
                'rate': rate,
                'discovered': discovered,
                'total_ips': len(discovered),
                'total_ports': sum(len(d.get('open_ports', [])) for d in discovered),
                'feed_to_nmap': True,
                'start_time': start_time.isoformat(),
                'end_time': end_time.isoformat(),
                'duration_seconds': duration,
                'output_file': str(output_file),
                'command': ' '.join(cmd),
                'exit_code': result.returncode
            }
            
            # Send results to API for DB storage
            if RESULT_SENDER_AVAILABLE:
                try:
                    send_result(
                        scan_id=scan_id,
                        tool='masscan',
                        target=ip_range,
                        raw_output={'discovered': discovered, 'ip_range': ip_range},
                        success=True,
                        start_time=start_time.isoformat(),
                        end_time=end_time.isoformat(),
                        duration=duration,
                        exit_code=result.returncode,
                        command=' '.join(cmd)
                    )
                    logger.info(f"Masscan results sent to API for DB storage")
                except Exception as e:
                    logger.warning(f"Failed to send results to API: {e}")
            
            self.scan_history.append(scan_result)
            return scan_result
            
        except subprocess.TimeoutExpired:
            return {
                'success': False,
                'error': f'Masscan timeout after {timeout}s',
                'command': ' '.join(cmd)
            }
        except Exception as e:
            return {
                'success': False,
                'error': str(e),
                'command': ' '.join(cmd) if 'cmd' in locals() else 'N/A'
            }
    
    def _parse_output(self, output_file: Path) -> List[Dict[str, Any]]:
        """Parse masscan JSON output"""
        discovered = {}
        
        if not output_file.exists():
            return []
        
        try:
            with open(output_file, 'r') as f:
                content = f.read()
            
            # Masscan outputs one JSON object per line (or array)
            for line in content.strip().split('\n'):
                if not line or line.startswith('#') or line in ['[', ']']:
                    continue
                
                line = line.rstrip(',')
                
                try:
                    data = json.loads(line)
                    
                    if 'ip' in data and 'ports' in data:
                        ip = data['ip']
                        
                        if ip not in discovered:
                            discovered[ip] = {
                                'ip': ip,
                                'open_ports': [],
                                'source': 'masscan'
                            }
                        
                        for port_info in data['ports']:
                            discovered[ip]['open_ports'].append({
                                'port': port_info.get('port'),
                                'protocol': port_info.get('proto', 'tcp'),
                                'status': port_info.get('status', 'open')
                            })
                
                except json.JSONDecodeError:
                    continue
        
        except Exception as e:
            logger.error(f"Error parsing Masscan output: {e}")
        
        # Convert to list and sort
        result = list(discovered.values())
        for item in result:
            item['open_ports'] = sorted(item['open_ports'], key=lambda x: x['port'])
        
        return sorted(result, key=lambda x: x['ip'])
    
    def _get_recommended_rate(self, cidr_size: int) -> int:
        """Get recommended scan rate based on CIDR size"""
        if cidr_size >= 24:      # /24 or smaller (256 IPs)
            return 10000
        elif cidr_size >= 20:    # /20 to /23 (1K-4K IPs)
            return 50000
        elif cidr_size >= 16:    # /16 to /19 (4K-64K IPs)
            return 100000
        else:                    # Larger than /16
            return 500000
    
    def get_scan_history(self) -> List[Dict]:
        """Get scan history"""
        return self.scan_history


# Example usage
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    
    scanner = MasscanWrapper()
    
    print("Testing Masscan availability...")
    if scanner.is_available():
        print("✓ Masscan is available")
        print("\nNote: Masscan requires root/sudo for raw socket access")
    else:
        print("✗ Masscan not available")
