#!/usr/bin/env python3
"""
Nmap Wrapper - Full Integration (100%)
Network scanning, service detection, NSE scripts, and more
"""
import subprocess
import xml.etree.ElementTree as ET
import logging
import os
import shlex
from typing import Dict, List, Optional, Union
from datetime import datetime
from pathlib import Path

# Import result sender for DB storage
try:
    from result_sender import ResultSender, send_result
    RESULT_SENDER_AVAILABLE = True
except ImportError:
    RESULT_SENDER_AVAILABLE = False

logger = logging.getLogger(__name__)


class NmapWrapper:
    """
    Full-featured Nmap wrapper with 100% integration
    
    Supports:
    - All scan types (SYN, TCP, UDP, ACK, etc.)
    - NSE script categories and custom scripts
    - Timing templates (T0-T5)
    - IPv6 support
    - Multiple output formats
    - Scan resume
    - Traceroute
    - OS/Service detection
    """
    
    # NSE Script Categories
    SCRIPT_CATEGORIES = [
        'auth', 'broadcast', 'brute', 'default', 'discovery',
        'dos', 'exploit', 'external', 'fuzzer', 'intrusive',
        'malware', 'safe', 'version', 'vuln'
    ]
    
    # Timing Templates
    TIMING_TEMPLATES = {
        'paranoid': 0,    # T0 - IDS evasion
        'sneaky': 1,      # T1 - IDS evasion
        'polite': 2,      # T2 - Less bandwidth
        'normal': 3,      # T3 - Default
        'aggressive': 4,  # T4 - Fast networks
        'insane': 5       # T5 - Very fast networks
    }
    
    def __init__(self, docker_mode: bool = True, container_name: str = "security-scanner"):
        """
        Initialize Nmap wrapper
        
        Args:
            docker_mode: If True, run Nmap in Docker container
            container_name: Docker container name
        """
        # Auto-detect if running inside Docker
        if os.path.exists('/.dockerenv'):
            self.docker_mode = False
            logger.info("Running inside Docker - using local Nmap")
        else:
            self.docker_mode = docker_mode
        
        self.container_name = container_name
        self.results_dir = Path("/scanner/results/nmap") if os.path.exists('/.dockerenv') else Path("./results/nmap")
        self.results_dir.mkdir(parents=True, exist_ok=True)
        self.scan_history = []
        
    def is_available(self) -> bool:
        """Check if Nmap is available"""
        try:
            cmd = ["nmap", "--version"]
            if self.docker_mode:
                cmd = ["docker", "exec", self.container_name] + cmd
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            return result.returncode == 0
        except Exception as e:
            logger.error(f"Nmap availability check failed: {e}")
            return False
    
    def scan(
        self,
        target: str,
        # Scan Types
        scan_type: str = "sV",  # sS, sT, sU, sA, sW, sM, sN, sF, sX
        # Port Specification
        ports: Optional[Union[str, List[int]]] = None,
        top_ports: Optional[int] = None,
        port_ratio: Optional[float] = None,
        # Timing & Performance
        timing: Union[int, str] = 3,  # T0-T5 or name
        min_rate: Optional[int] = None,
        max_rate: Optional[int] = None,
        max_retries: Optional[int] = None,
        host_timeout: Optional[str] = None,
        scan_delay: Optional[str] = None,
        # Detection
        service_detection: bool = True,
        version_intensity: Optional[int] = None,  # 0-9
        os_detection: bool = False,
        # NSE Scripts
        scripts: Optional[Union[str, List[str]]] = None,
        script_args: Optional[Dict[str, str]] = None,
        script_timeout: Optional[str] = None,
        # IPv6
        ipv6: bool = False,
        # Output
        output_format: str = "xml",  # xml, grepable, normal, all
        output_file: Optional[str] = None,
        # Advanced
        traceroute: bool = False,
        reason: bool = False,
        privileged: bool = False,
        # Evasion
        fragment: bool = False,
        mtu: Optional[int] = None,
        decoys: Optional[List[str]] = None,
        spoof_ip: Optional[str] = None,
        spoof_mac: Optional[str] = None,
        # Misc
        no_ping: bool = False,
        no_dns: bool = False,
        dns_servers: Optional[List[str]] = None,
        exclude_hosts: Optional[List[str]] = None,
        resume_file: Optional[str] = None,
        timeout: int = 600,
        extra_args: Optional[str] = None
    ) -> Dict:
        """
        Run comprehensive Nmap scan with full feature support
        
        Args:
            target: Target IP, hostname, or CIDR range
            scan_type: Scan technique (sS=SYN, sT=TCP, sU=UDP, etc.)
            ports: Port specification (e.g., "22,80,443" or [22, 80, 443] or "1-1000")
            top_ports: Scan top N most common ports
            port_ratio: Scan ports with ratio above this (0.0-1.0)
            timing: Timing template (0-5 or name like 'aggressive')
            min_rate: Minimum packets per second
            max_rate: Maximum packets per second
            max_retries: Max probe retransmissions
            host_timeout: Give up on host after this time
            scan_delay: Delay between probes
            service_detection: Enable service/version detection
            version_intensity: Version detection intensity (0-9)
            os_detection: Enable OS detection
            scripts: NSE scripts to run (category, script name, or list)
            script_args: Arguments for NSE scripts
            script_timeout: Timeout for scripts
            ipv6: Enable IPv6 scanning
            output_format: Output format (xml, grepable, normal, all)
            output_file: Save output to file
            traceroute: Enable traceroute
            reason: Show reason for port state
            privileged: Assume privileged user
            fragment: Fragment packets
            mtu: Set custom MTU
            decoys: Use decoy addresses
            spoof_ip: Spoof source IP
            spoof_mac: Spoof source MAC
            no_ping: Skip host discovery
            no_dns: Skip DNS resolution
            dns_servers: Custom DNS servers
            exclude_hosts: Hosts to exclude
            resume_file: Resume from file
            timeout: Command timeout in seconds
            extra_args: Additional raw arguments
            
        Returns:
            Dict with scan results
        """
        start_time = datetime.now()
        scan_id = f"nmap_{int(start_time.timestamp())}"
        
        # Build command
        cmd = ["nmap"]
        
        # Resume from previous scan
        if resume_file:
            cmd.extend(["--resume", resume_file])
            # When resuming, most other options are ignored
        else:
            # Scan type
            if scan_type:
                cmd.append(f"-{scan_type}")
            
            # IPv6
            if ipv6:
                cmd.append("-6")
            
            # Port specification
            if ports:
                if isinstance(ports, list):
                    ports = ",".join(map(str, ports))
                cmd.extend(["-p", ports])
            elif top_ports:
                cmd.extend(["--top-ports", str(top_ports)])
            elif port_ratio:
                cmd.extend(["--port-ratio", str(port_ratio)])
            
            # Timing
            if isinstance(timing, str):
                timing = self.TIMING_TEMPLATES.get(timing.lower(), 3)
            cmd.append(f"-T{timing}")
            
            # Rate limiting
            if min_rate:
                cmd.extend(["--min-rate", str(min_rate)])
            if max_rate:
                cmd.extend(["--max-rate", str(max_rate)])
            if max_retries:
                cmd.extend(["--max-retries", str(max_retries)])
            if host_timeout:
                cmd.extend(["--host-timeout", host_timeout])
            if scan_delay:
                cmd.extend(["--scan-delay", scan_delay])
            
            # Service detection
            if service_detection:
                cmd.append("-sV")
                if version_intensity is not None:
                    cmd.extend(["--version-intensity", str(version_intensity)])
            
            # OS detection
            if os_detection:
                cmd.append("-O")
            
            # NSE Scripts
            if scripts:
                if isinstance(scripts, list):
                    scripts = ",".join(scripts)
                cmd.extend(["--script", scripts])
                
                if script_args:
                    args_str = ",".join(f"{k}={v}" for k, v in script_args.items())
                    cmd.extend(["--script-args", args_str])
                
                if script_timeout:
                    cmd.extend(["--script-timeout", script_timeout])
            
            # Traceroute
            if traceroute:
                cmd.append("--traceroute")
            
            # Reason
            if reason:
                cmd.append("--reason")
            
            # Privileged
            if privileged:
                cmd.append("--privileged")
            
            # Evasion
            if fragment:
                cmd.append("-f")
            if mtu:
                cmd.extend(["--mtu", str(mtu)])
            if decoys:
                cmd.extend(["-D", ",".join(decoys)])
            if spoof_ip:
                cmd.extend(["-S", spoof_ip])
            if spoof_mac:
                cmd.extend(["--spoof-mac", spoof_mac])
            
            # Host discovery
            if no_ping:
                cmd.append("-Pn")
            if no_dns:
                cmd.append("-n")
            if dns_servers:
                cmd.extend(["--dns-servers", ",".join(dns_servers)])
            
            # Exclusions
            if exclude_hosts:
                cmd.extend(["--exclude", ",".join(exclude_hosts)])
            
            # Extra arguments
            if extra_args:
                cmd.extend(shlex.split(extra_args))
        
        # Output format
        if output_file:
            output_path = self.results_dir / output_file
        else:
            output_path = self.results_dir / f"{scan_id}.xml"
        
        if output_format == "xml":
            cmd.extend(["-oX", str(output_path)])
        elif output_format == "grepable":
            cmd.extend(["-oG", str(output_path)])
        elif output_format == "normal":
            cmd.extend(["-oN", str(output_path)])
        elif output_format == "all":
            cmd.extend(["-oA", str(output_path.with_suffix(''))])
        else:
            cmd.extend(["-oX", "-"])  # XML to stdout
        
        # Target
        cmd.append(target)
        
        # Execute in Docker or locally
        if self.docker_mode:
            cmd = ["docker", "exec", self.container_name] + cmd
        
        logger.info(f"Running Nmap: {' '.join(cmd)}")
        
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
            scan_data = {}
            if output_format == "xml" or "-oX" in cmd:
                if output_path.exists():
                    with open(output_path, 'r') as f:
                        scan_data = self._parse_xml(f.read())
                elif result.stdout:
                    scan_data = self._parse_xml(result.stdout)
            
            scan_result = {
                "scan_id": scan_id,
                "success": result.returncode == 0,
                "tool": "nmap",
                "target": target,
                "scan_type": scan_type,
                "data": scan_data,
                "start_time": start_time.isoformat(),
                "end_time": end_time.isoformat(),
                "duration_seconds": duration,
                "output_file": str(output_path) if output_path.exists() else None,
                "command": " ".join(cmd),
                "stdout": result.stdout,
                "stderr": result.stderr,
                "exit_code": result.returncode
            }
            
            # Send results to API for DB storage
            if RESULT_SENDER_AVAILABLE:
                try:
                    send_result(
                        scan_id=scan_id,
                        tool='nmap',
                        target=target,
                        raw_output=scan_data,
                        success=result.returncode == 0,
                        start_time=start_time.isoformat(),
                        end_time=end_time.isoformat(),
                        duration=duration,
                        exit_code=result.returncode,
                        command=" ".join(cmd)
                    )
                    logger.info(f"Nmap results sent to API for DB storage")
                except Exception as e:
                    logger.warning(f"Failed to send results to API: {e}")
            
            self.scan_history.append(scan_result)
            return scan_result
            
        except subprocess.TimeoutExpired:
            return {
                "scan_id": scan_id,
                "success": False,
                "error": f"Scan timed out after {timeout}s",
                "target": target
            }
        except Exception as e:
            logger.error(f"Nmap scan failed: {e}")
            return {
                "scan_id": scan_id,
                "success": False,
                "error": str(e),
                "target": target
            }

    def _parse_xml(self, xml_output: str) -> Dict:
        """Parse Nmap XML output into structured data"""
        try:
            root = ET.fromstring(xml_output)
            
            scan_data = {
                "hosts": [],
                "scan_info": {},
                "run_stats": {},
                "command_line": root.get("args", "")
            }
            
            # Parse scan info
            scaninfo = root.find("scaninfo")
            if scaninfo is not None:
                scan_data["scan_info"] = {
                    "type": scaninfo.get("type", ""),
                    "protocol": scaninfo.get("protocol", ""),
                    "services": scaninfo.get("services", "")
                }
            
            # Parse run stats
            runstats = root.find("runstats")
            if runstats is not None:
                finished = runstats.find("finished")
                hosts_elem = runstats.find("hosts")
                if finished is not None:
                    scan_data["run_stats"]["elapsed"] = finished.get("elapsed", "0")
                    scan_data["run_stats"]["exit"] = finished.get("exit", "unknown")
                if hosts_elem is not None:
                    scan_data["run_stats"]["hosts_up"] = hosts_elem.get("up", "0")
                    scan_data["run_stats"]["hosts_down"] = hosts_elem.get("down", "0")
                    scan_data["run_stats"]["hosts_total"] = hosts_elem.get("total", "0")
            
            # Parse hosts
            for host in root.findall("host"):
                host_data = self._parse_host(host)
                if host_data:
                    scan_data["hosts"].append(host_data)
            
            return scan_data
            
        except ET.ParseError as e:
            logger.error(f"XML parsing failed: {e}")
            return {"error": str(e), "raw": xml_output[:1000]}
    
    def _parse_host(self, host_elem) -> Dict:
        """Parse individual host element"""
        host_data = {
            "addresses": [],
            "hostnames": [],
            "status": {},
            "ports": [],
            "os": [],
            "scripts": [],
            "trace": []
        }
        
        # Addresses (IPv4, IPv6, MAC)
        for addr in host_elem.findall("address"):
            host_data["addresses"].append({
                "addr": addr.get("addr", ""),
                "type": addr.get("addrtype", ""),
                "vendor": addr.get("vendor", "")
            })
        
        # Hostnames
        hostnames = host_elem.find("hostnames")
        if hostnames is not None:
            for hostname in hostnames.findall("hostname"):
                host_data["hostnames"].append({
                    "name": hostname.get("name", ""),
                    "type": hostname.get("type", "")
                })
        
        # Status
        status = host_elem.find("status")
        if status is not None:
            host_data["status"] = {
                "state": status.get("state", ""),
                "reason": status.get("reason", "")
            }
        
        # Ports
        ports_elem = host_elem.find("ports")
        if ports_elem is not None:
            for port in ports_elem.findall("port"):
                host_data["ports"].append(self._parse_port(port))
        
        # OS Detection
        os_elem = host_elem.find("os")
        if os_elem is not None:
            for osmatch in os_elem.findall("osmatch"):
                os_info = {
                    "name": osmatch.get("name", ""),
                    "accuracy": osmatch.get("accuracy", ""),
                    "classes": []
                }
                for osclass in osmatch.findall("osclass"):
                    os_info["classes"].append({
                        "type": osclass.get("type", ""),
                        "vendor": osclass.get("vendor", ""),
                        "osfamily": osclass.get("osfamily", ""),
                        "osgen": osclass.get("osgen", ""),
                        "accuracy": osclass.get("accuracy", "")
                    })
                host_data["os"].append(os_info)
        
        # Host scripts
        hostscript = host_elem.find("hostscript")
        if hostscript is not None:
            for script in hostscript.findall("script"):
                host_data["scripts"].append({
                    "id": script.get("id", ""),
                    "output": script.get("output", "")
                })
        
        # Traceroute
        trace = host_elem.find("trace")
        if trace is not None:
            for hop in trace.findall("hop"):
                host_data["trace"].append({
                    "ttl": hop.get("ttl", ""),
                    "ipaddr": hop.get("ipaddr", ""),
                    "rtt": hop.get("rtt", ""),
                    "host": hop.get("host", "")
                })
        
        return host_data
    
    def _parse_port(self, port_elem) -> Dict:
        """Parse individual port element"""
        port_data = {
            "port": port_elem.get("portid", ""),
            "protocol": port_elem.get("protocol", ""),
            "state": {},
            "service": {},
            "scripts": []
        }
        
        # State
        state = port_elem.find("state")
        if state is not None:
            port_data["state"] = {
                "state": state.get("state", ""),
                "reason": state.get("reason", ""),
                "reason_ttl": state.get("reason_ttl", "")
            }
        
        # Service
        service = port_elem.find("service")
        if service is not None:
            port_data["service"] = {
                "name": service.get("name", ""),
                "product": service.get("product", ""),
                "version": service.get("version", ""),
                "extrainfo": service.get("extrainfo", ""),
                "ostype": service.get("ostype", ""),
                "method": service.get("method", ""),
                "conf": service.get("conf", "")
            }
        
        # Port scripts
        for script in port_elem.findall("script"):
            port_data["scripts"].append({
                "id": script.get("id", ""),
                "output": script.get("output", "")
            })
        
        return port_data
    
    # =========================================================================
    # Convenience Methods - Predefined Scan Types
    # =========================================================================
    
    def quick_scan(self, target: str, top_ports: int = 100) -> Dict:
        """Quick scan - Top N ports with fast timing"""
        return self.scan(target, top_ports=top_ports, timing='aggressive')
    
    def full_scan(self, target: str) -> Dict:
        """Full port scan - All 65535 ports"""
        return self.scan(target, ports="1-65535", timing='aggressive', timeout=1800)
    
    def service_scan(self, target: str, ports: Optional[str] = None) -> Dict:
        """Service version detection"""
        return self.scan(target, ports=ports, service_detection=True, version_intensity=7)
    
    def os_scan(self, target: str) -> Dict:
        """OS detection scan"""
        return self.scan(target, os_detection=True, service_detection=True)
    
    def aggressive_scan(self, target: str) -> Dict:
        """Aggressive scan - OS, version, scripts, traceroute"""
        return self.scan(
            target,
            os_detection=True,
            service_detection=True,
            scripts="default",
            traceroute=True,
            timing='aggressive'
        )
    
    def stealth_scan(self, target: str, ports: Optional[str] = None) -> Dict:
        """Stealth SYN scan"""
        return self.scan(target, scan_type="sS", ports=ports, timing='polite')
    
    def udp_scan(self, target: str, top_ports: int = 100) -> Dict:
        """UDP scan"""
        return self.scan(target, scan_type="sU", top_ports=top_ports, timeout=900)
    
    def vuln_scan(self, target: str, ports: Optional[str] = None) -> Dict:
        """Vulnerability scan using NSE vuln scripts"""
        return self.scan(
            target,
            ports=ports,
            service_detection=True,
            scripts="vuln",
            script_timeout="10m"
        )
    
    def script_scan(self, target: str, scripts: Union[str, List[str]], 
                    ports: Optional[str] = None, script_args: Optional[Dict] = None) -> Dict:
        """Custom NSE script scan"""
        return self.scan(
            target,
            ports=ports,
            scripts=scripts,
            script_args=script_args,
            service_detection=True
        )
    
    def auth_scan(self, target: str, ports: Optional[str] = None) -> Dict:
        """Authentication-related scripts"""
        return self.script_scan(target, "auth", ports)
    
    def brute_scan(self, target: str, ports: Optional[str] = None) -> Dict:
        """Brute force scripts"""
        return self.script_scan(target, "brute", ports)
    
    def discovery_scan(self, target: str) -> Dict:
        """Discovery scripts"""
        return self.script_scan(target, "discovery")
    
    def exploit_scan(self, target: str, ports: Optional[str] = None) -> Dict:
        """Exploit scripts (use with caution)"""
        return self.script_scan(target, "exploit", ports)
    
    def malware_scan(self, target: str, ports: Optional[str] = None) -> Dict:
        """Malware detection scripts"""
        return self.script_scan(target, "malware", ports)
    
    def safe_scan(self, target: str) -> Dict:
        """Safe scripts only"""
        return self.script_scan(target, "safe")
    
    def ipv6_scan(self, target: str, ports: Optional[str] = None) -> Dict:
        """IPv6 scan"""
        return self.scan(target, ports=ports, ipv6=True)
    
    def traceroute_scan(self, target: str) -> Dict:
        """Traceroute scan"""
        return self.scan(target, traceroute=True, no_ping=False)
    
    def evasion_scan(self, target: str, ports: Optional[str] = None) -> Dict:
        """Evasive scan with fragmentation"""
        return self.scan(
            target,
            ports=ports,
            timing='sneaky',
            fragment=True,
            scan_delay="1s"
        )
    
    # =========================================================================
    # Utility Methods
    # =========================================================================
    
    def get_scan_history(self) -> List[Dict]:
        """Get all scan history"""
        return self.scan_history
    
    def list_scripts(self, category: Optional[str] = None) -> Dict:
        """List available NSE scripts"""
        cmd = ["nmap", "--script-help"]
        if category:
            cmd.append(category)
        else:
            cmd.append("all")
        
        if self.docker_mode:
            cmd = ["docker", "exec", self.container_name] + cmd
        
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            return {
                "success": True,
                "scripts": result.stdout
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    def update_scripts(self) -> Dict:
        """Update NSE script database"""
        cmd = ["nmap", "--script-updatedb"]
        
        if self.docker_mode:
            cmd = ["docker", "exec", self.container_name] + cmd
        
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            return {
                "success": result.returncode == 0,
                "output": result.stdout,
                "error": result.stderr if result.returncode != 0 else None
            }
        except Exception as e:
            return {"success": False, "error": str(e)}


# Example usage and testing
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    
    scanner = NmapWrapper(docker_mode=False)
    
    print("Testing Nmap availability...")
    if scanner.is_available():
        print("✓ Nmap is available")
        
        # Test quick scan
        print("\nRunning quick scan on scanme.nmap.org...")
        result = scanner.quick_scan("scanme.nmap.org", top_ports=10)
        
        if result["success"]:
            print(f"✓ Scan completed in {result['duration_seconds']:.2f}s")
            print(f"  Hosts found: {len(result['data'].get('hosts', []))}")
        else:
            print(f"✗ Scan failed: {result.get('error')}")
    else:
        print("✗ Nmap not available")
