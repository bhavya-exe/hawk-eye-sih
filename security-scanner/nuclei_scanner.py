#!/usr/bin/env python3
"""
Nuclei Security Scanner - Full Integration (100%)
Template-based vulnerability scanner with complete feature support
"""

import subprocess
import json
import os
from pathlib import Path
from typing import List, Dict, Optional, Union
from datetime import datetime
import logging

# Import result sender for DB storage
try:
    from result_sender import ResultSender, send_result
    RESULT_SENDER_AVAILABLE = True
except ImportError:
    RESULT_SENDER_AVAILABLE = False

logger = logging.getLogger(__name__)


class NucleiScanner:
    """
    Full-featured Nuclei scanner with 100% integration
    
    Supports:
    - All template options
    - Severity/tag filtering
    - Rate limiting & concurrency
    - Proxy support
    - Custom headers
    - Interactsh (OAST)
    - Multiple output formats
    - Docker volume mounting for persistence
    """
    
    def __init__(
        self,
        use_docker: bool = True,
        binary_path: Optional[str] = None,
        docker_image: str = "projectdiscovery/nuclei:latest",
        results_dir: str = "./nuclei-results"
    ):
        """
        Initialize Nuclei scanner
        
        Args:
            use_docker: Use Docker image (recommended)
            binary_path: Path to nuclei binary if not using Docker
            docker_image: Docker image name
            results_dir: Directory for scan results
        """
        # Auto-detect Docker environment
        if os.path.exists('/.dockerenv'):
            self.use_docker = False
            logger.info("Running inside Docker - using local Nuclei")
        else:
            self.use_docker = use_docker
        
        self.binary_path = binary_path or "nuclei"
        self.docker_image = docker_image
        default_dir = "/scanner/results/nuclei" if os.path.exists('/.dockerenv') else "./results/nuclei"
        self.results_dir = Path(results_dir) if results_dir != "./nuclei-results" else Path(default_dir)
        self.results_dir.mkdir(parents=True, exist_ok=True)
        self.scan_history = []
        
        logger.info(f"Nuclei Scanner initialized (Docker: {self.use_docker})")
    
    def is_available(self) -> bool:
        """Check if Nuclei is available"""
        try:
            if self.use_docker:
                cmd = ["docker", "run", "--rm", self.docker_image, "-version"]
            else:
                cmd = [self.binary_path, "-version"]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            return result.returncode == 0
        except Exception as e:
            logger.error(f"Nuclei availability check failed: {e}")
            return False
    
    def scan(self,
             target: str,
             templates: Optional[str] = None,
             severity: Optional[List[str]] = None,
             output_file: Optional[str] = None,
             json_output: bool = True,
             verbose: bool = False,
             rate_limit: Optional[int] = 100,  # Reduced from None for stability
             concurrency: int = 10,  # Reduced from 25 for stability
             timeout: int = 15,  # Increased from 5 for slow targets
             retries: int = 3,  # Increased from 1 for reliability
             proxy: Optional[str] = None,
             headers: Optional[List[str]] = None,
             tags: Optional[List[str]] = None,
             exclude_tags: Optional[List[str]] = None,
             author: Optional[List[str]] = None,
             include_templates: Optional[List[str]] = None,
             exclude_templates: Optional[List[str]] = None,
             workflows: Optional[str] = None,
             no_color: bool = True,
             silent: bool = False,
             stats: bool = False,
             update_templates: bool = False,
             # Additional Nuclei features
             follow_redirects: bool = True,  # Follow all redirects for better coverage
             follow_host_redirects: bool = False,  # Can't use both - use follow_redirects instead
             max_redirects: int = 10,
             disable_redirects: bool = False,
             report_config: Optional[str] = None,
             variables: Optional[Dict[str, str]] = None,
             system_resolvers: bool = False,
             passive: bool = False,
             env_vars: bool = False,
             client_cert: Optional[str] = None,
             client_key: Optional[str] = None,
             client_ca: Optional[str] = None,
             ztls: bool = False,
             sni: Optional[str] = None,
             sandbox: bool = False,
             interface: Optional[str] = None,
             attack_type: Optional[str] = None,
             source_ip: Optional[str] = None,
             config: Optional[str] = None,
             interactsh_server: Optional[str] = None,
             no_interactsh: bool = False,
             interactions_cache_size: int = 5000,
             interactions_eviction: int = 60,
             interactions_poll_duration: int = 5,
             interactions_cooldown_period: int = 5,
             no_httpx: bool = False,
             no_stdin: bool = False,
             max_host_error: int = 100,  # Increased from 30 to prevent premature skip
             track_error: Optional[str] = None,
             bulk_size: int = 10,  # Reduced from 25 for stability
             template_threads: int = 10) -> Dict:  # Reduced from 25 for stability
        """
        Run Nuclei vulnerability scan with FULL feature support
        
        Args:
            target: Target URL or host (e.g., 'https://example.com')
            templates: Template or template directory to use
            severity: Filter by severity (critical, high, medium, low, info)
            output_file: Output file for results
            json_output: Output in JSON format
            verbose: Enable verbose output
            rate_limit: Maximum requests per second
            concurrency: Maximum number of templates to run concurrently
            timeout: Timeout in seconds
            retries: Number of retries for failed requests
            proxy: Proxy URL (e.g., 'http://127.0.0.1:8080')
            headers: Custom headers (e.g., ['X-Custom: value'])
            tags: Filter templates by tags
            exclude_tags: Exclude templates by tags
            author: Filter templates by author
            include_templates: Include specific templates
            exclude_templates: Exclude specific templates
            workflows: Workflow file or directory
            no_color: Disable colored output
            silent: Silent mode (only show findings)
            stats: Show scan statistics
            update_templates: Update templates before scanning
            follow_redirects: Follow all redirects
            follow_host_redirects: Follow redirects on same host
            max_redirects: Maximum redirects to follow
            disable_redirects: Disable redirect following
            report_config: Report configuration file
            variables: Template variables (e.g., {'key': 'value'})
            system_resolvers: Use system DNS resolvers
            passive: Enable passive HTTP response processing
            env_vars: Enable environment variables support
            client_cert: Client certificate file
            client_key: Client key file
            client_ca: Client CA certificate file
            ztls: Use ztls library
            sni: TLS SNI hostname
            sandbox: Enable sandbox mode
            interface: Network interface to use
            attack_type: Attack type (batteringram, pitchfork, clusterbomb)
            source_ip: Source IP address
            config: Nuclei configuration file
            interactsh_server: Interactsh server URL
            no_interactsh: Disable interactsh
            interactions_cache_size: Interactions cache size
            interactions_eviction: Interactions eviction time
            interactions_poll_duration: Interactions poll duration
            interactions_cooldown_period: Interactions cooldown period
            no_httpx: Disable httpx probe
            no_stdin: Disable stdin processing
            max_host_error: Maximum host errors
            track_error: Track error file
            bulk_size: Bulk size for parallel processing
            template_threads: Template threads
            
        Returns:
            Dict containing scan results and metadata
        """
        # Normalize target - prefer HTTP over HTTPS for reliability
        # Many targets have HTTPS issues (self-signed certs, unresponsive, etc.)
        original_target = target
        if target.startswith('https://'):
            # Convert HTTPS to HTTP for more reliable scanning
            target = target.replace('https://', 'http://', 1)
            logger.info(f"Converted HTTPS to HTTP for reliability: {original_target} -> {target}")
        elif not target.startswith('http://') and not target.startswith('https://'):
            # Add http:// if no scheme
            target = f"http://{target}"
            logger.info(f"Added HTTP scheme: {original_target} -> {target}")
        
        logger.info(f"Starting Nuclei scan on {target}")
        start_time = datetime.now()
        scan_id = f"nuclei_{int(start_time.timestamp())}"
        
        # Determine output file
        if not output_file:
            output_file = str(self.results_dir / f"{scan_id}.json")
        
        # Build command with ALL parameters
        params = locals().copy()
        params.pop('self', None)
        params.pop('original_target', None)  # Remove helper variable
        params['output_file'] = output_file
        cmd = self._build_command(**params)
        
        # Execute scan with timeout
        logger.debug(f"Command: {' '.join(cmd)}")
        
        try:
            result = subprocess.run(
                cmd, 
                capture_output=True, 
                text=True,
                timeout=timeout * 60 if timeout < 100 else timeout  # Convert minutes to seconds if small
            )
        except subprocess.TimeoutExpired:
            return {
                'success': False,
                'scan_id': scan_id,
                'target': target,
                'error': f'Scan timed out after {timeout} minutes',
                'start_time': start_time.isoformat()
            }
        
        end_time = datetime.now()
        duration = (end_time - start_time).total_seconds()
        
        # Parse results
        vulnerabilities = []
        if json_output and result.stdout:
            # Parse JSON output (one JSON object per line)
            for line in result.stdout.strip().split('\n'):
                if line.strip():
                    try:
                        vuln = json.loads(line)
                        vulnerabilities.append(vuln)
                    except json.JSONDecodeError:
                        pass
        
        # Also try to read from output file if it exists
        if output_file and Path(output_file).exists():
            try:
                with open(output_file, 'r') as f:
                    for line in f:
                        if line.strip():
                            try:
                                vuln = json.loads(line)
                                if vuln not in vulnerabilities:
                                    vulnerabilities.append(vuln)
                            except json.JSONDecodeError:
                                pass
            except Exception as e:
                logger.warning(f"Could not read output file: {e}")
        
        scan_result = {
            'success': result.returncode == 0 or len(vulnerabilities) > 0,
            'scan_id': scan_id,
            'tool': 'nuclei',
            'target': target,
            'start_time': start_time.isoformat(),
            'end_time': end_time.isoformat(),
            'duration_seconds': duration,
            'vulnerabilities_found': len(vulnerabilities),
            'vulnerabilities': vulnerabilities,
            'stdout': result.stdout,
            'stderr': result.stderr,
            'output_file': output_file,
            'command': ' '.join(cmd),
            'exit_code': result.returncode
        }
        
        # Send results to API for DB storage
        if RESULT_SENDER_AVAILABLE:
            try:
                send_result(
                    scan_id=scan_id,
                    tool='nuclei',
                    target=target,
                    raw_output={'vulnerabilities': vulnerabilities, 'target': target},
                    success=scan_result['success'],
                    start_time=start_time.isoformat(),
                    end_time=end_time.isoformat(),
                    duration=duration,
                    exit_code=result.returncode,
                    command=' '.join(cmd)
                )
                logger.info(f"Nuclei results sent to API for DB storage")
            except Exception as e:
                logger.warning(f"Failed to send results to API: {e}")
        
        self.scan_history.append(scan_result)
        
        if scan_result['success']:
            logger.info(f"Scan completed in {duration:.2f}s - Found {len(vulnerabilities)} issues")
        else:
            logger.error(f"Scan failed: {result.stderr}")
        
        return scan_result

    
    def scan_multiple(self, 
                     targets: List[str],
                     **kwargs) -> List[Dict]:
        """
        Scan multiple targets
        
        Args:
            targets: List of target URLs
            **kwargs: Additional arguments passed to scan()
            
        Returns:
            List of scan results
        """
        logger.info(f"Starting batch scan of {len(targets)} targets")
        results = []
        
        for i, target in enumerate(targets, 1):
            logger.info(f"[{i}/{len(targets)}] Scanning {target}")
            result = self.scan(target, **kwargs)
            results.append(result)
        
        logger.info(f"Batch scan completed: {len(results)} targets scanned")
        return results
    
    def scan_from_file(self,
                      file_path: str,
                      **kwargs) -> List[Dict]:
        """
        Scan targets from a file (one URL per line)
        
        Args:
            file_path: Path to file containing URLs
            **kwargs: Additional arguments passed to scan()
            
        Returns:
            List of scan results
        """
        with open(file_path, 'r') as f:
            targets = [line.strip() for line in f if line.strip()]
        
        return self.scan_multiple(targets, **kwargs)
    
    def quick_scan(self, target: str, prefer_http: bool = True, auto_fallback: bool = True) -> Dict:
        """
        Quick vulnerability scan with critical, high, and medium severity
        
        Args:
            target: Target URL or hostname
            prefer_http: If True and target has no scheme, use http:// (more reliable)
            auto_fallback: If True and HTTPS fails, automatically retry with HTTP
            
        Returns:
            Scan results
        """
        # Normalize target URL
        normalized_target = self._normalize_target(target, prefer_http)
        
        result = self.scan(
            target=normalized_target,
            severity=['critical', 'high', 'medium'],
            silent=True,
            json_output=True,
            rate_limit=200,  # Increased rate for faster scanning
            concurrency=50,  # More concurrent templates
            timeout=10,      # Longer timeout per request
            retries=2        # Retry failed requests
        )
        
        # Auto-fallback: If HTTPS scan found nothing and target was HTTPS, try HTTP
        if auto_fallback and result.get('vulnerabilities_found', 0) == 0:
            if normalized_target.startswith('https://'):
                # Check if stderr indicates host was unresponsive
                stderr = result.get('stderr', '')
                if 'unresponsive' in stderr.lower() or 'no results found' in stderr.lower():
                    logger.info(f"HTTPS target unresponsive, retrying with HTTP...")
                    http_target = normalized_target.replace('https://', 'http://', 1)
                    
                    http_result = self.scan(
                        target=http_target,
                        severity=['critical', 'high', 'medium'],
                        silent=True,
                        json_output=True,
                        rate_limit=200,
                        concurrency=50,
                        timeout=10,
                        retries=2
                    )
                    
                    # If HTTP found vulnerabilities, use that result
                    if http_result.get('vulnerabilities_found', 0) > 0:
                        http_result['fallback_from_https'] = True
                        http_result['original_target'] = normalized_target
                        return http_result
        
        return result
    
    def _normalize_target(self, target: str, prefer_http: bool = True, force_http: bool = False) -> str:
        """
        Normalize target URL to ensure proper format
        
        Args:
            target: Target URL or hostname
            prefer_http: If True and target has no scheme, use http://
            force_http: If True, convert https:// to http:// (for unreliable HTTPS targets)
            
        Returns:
            Normalized URL
        """
        target = target.strip()
        
        # If force_http is True, convert https to http
        if force_http and target.startswith('https://'):
            target = target.replace('https://', 'http://', 1)
            logger.info(f"Converted HTTPS to HTTP for reliability: {target}")
            return target
        
        # If already has a scheme, return as-is
        if target.startswith('http://') or target.startswith('https://'):
            return target
        
        # Add scheme based on preference
        if prefer_http:
            return f"http://{target}"
        else:
            return f"https://{target}"
    
    def full_scan(self, target: str) -> Dict:
        """
        Comprehensive vulnerability scan with all templates
        
        Args:
            target: Target URL
            
        Returns:
            Scan results
        """
        # Normalize target
        normalized_target = self._normalize_target(target, prefer_http=True)
        
        return self.scan(
            target=normalized_target,
            severity=['critical', 'high', 'medium', 'low', 'info'],
            verbose=True,
            json_output=True,
            stats=True
        )
    
    def scan_all_ports(self, target: str, ports: List[int] = None) -> Dict:
        """
        Scan target on multiple ports (HTTP and HTTPS)
        
        Args:
            target: Target hostname (without scheme)
            ports: List of ports to scan (default: [80, 443, 8080])
            
        Returns:
            Combined scan results
        """
        if ports is None:
            ports = [80, 443, 8080]
        
        # Remove any existing scheme
        hostname = target.replace('http://', '').replace('https://', '').split('/')[0].split(':')[0]
        
        all_vulnerabilities = []
        all_results = []
        
        for port in ports:
            scheme = 'https' if port == 443 else 'http'
            target_url = f"{scheme}://{hostname}:{port}" if port not in [80, 443] else f"{scheme}://{hostname}"
            
            logger.info(f"Scanning {target_url}")
            
            try:
                result = self.scan(
                    target=target_url,
                    severity=['critical', 'high', 'medium'],
                    silent=True,
                    json_output=True,
                    rate_limit=150,
                    concurrency=25,
                    timeout=5,
                    retries=1
                )
                
                all_results.append(result)
                all_vulnerabilities.extend(result.get('vulnerabilities', []))
                
            except Exception as e:
                logger.warning(f"Failed to scan {target_url}: {e}")
        
        # Combine results
        return {
            'success': any(r.get('success') for r in all_results),
            'tool': 'nuclei',
            'target': hostname,
            'ports_scanned': ports,
            'vulnerabilities_found': len(all_vulnerabilities),
            'vulnerabilities': all_vulnerabilities,
            'individual_results': all_results
        }
    
    def cve_scan(self, target: str, year: Optional[str] = None) -> Dict:
        """
        Scan for CVE vulnerabilities
        
        Args:
            target: Target URL
            year: Specific CVE year (e.g., '2024', '2023')
            
        Returns:
            Scan results
        """
        tags = ['cve']
        if year:
            tags.append(f'cve-{year}')
        
        return self.scan(
            target=target,
            tags=tags,
            json_output=True
        )
    
    def technology_scan(self, target: str, technology: str) -> Dict:
        """
        Scan for specific technology vulnerabilities
        
        Args:
            target: Target URL
            technology: Technology name (e.g., 'wordpress', 'jira', 'jenkins')
            
        Returns:
            Scan results
        """
        return self.scan(
            target=target,
            tags=[technology],
            json_output=True
        )
    
    def _build_command(self, **kwargs) -> List[str]:
        """Build command line arguments with FULL Nuclei feature support"""
        # Remove 'self' from kwargs if present
        kwargs.pop('self', None)
        
        if self.use_docker:
            # Mount results directory for output persistence
            results_path = str(self.results_dir.absolute()).replace('\\', '/')
            if ':' in results_path:  # Windows path
                drive = results_path[0].lower()
                results_path = f'/{drive}{results_path[2:]}'
            
            cmd = [
                'docker', 'run', '--rm',
                '-v', f'{results_path}:/results',
                self.docker_image
            ]
            
            # Adjust output file path for Docker
            if kwargs.get('output_file'):
                output_name = Path(kwargs['output_file']).name
                kwargs['output_file'] = f'/results/{output_name}'
        else:
            cmd = [self.binary_path]
        
        # Target
        cmd.extend(['-u', kwargs['target']])
        
        # Templates
        if kwargs.get('templates'):
            cmd.extend(['-t', kwargs['templates']])
        
        # Severity
        if kwargs.get('severity'):
            for sev in kwargs['severity']:
                cmd.extend(['-s', sev])
        
        # Output
        if kwargs.get('output_file'):
            cmd.extend(['-o', kwargs['output_file']])
        
        # JSON output
        if kwargs.get('json_output'):
            cmd.append('-jsonl')
        
        # Verbose
        if kwargs.get('verbose'):
            cmd.append('-v')
        
        # Rate limit
        if kwargs.get('rate_limit'):
            cmd.extend(['-rl', str(kwargs['rate_limit'])])
        
        # Concurrency
        if kwargs.get('concurrency'):
            cmd.extend(['-c', str(kwargs['concurrency'])])
        
        # Timeout
        if kwargs.get('timeout'):
            cmd.extend(['-timeout', str(kwargs['timeout'])])
        
        # Retries
        if kwargs.get('retries'):
            cmd.extend(['-retries', str(kwargs['retries'])])
        
        # Proxy
        if kwargs.get('proxy'):
            cmd.extend(['-proxy', kwargs['proxy']])
        
        # Headers
        if kwargs.get('headers'):
            for header in kwargs['headers']:
                cmd.extend(['-H', header])
        
        # Tags
        if kwargs.get('tags'):
            cmd.extend(['-tags', ','.join(kwargs['tags'])])
        
        # Exclude tags
        if kwargs.get('exclude_tags'):
            cmd.extend(['-etags', ','.join(kwargs['exclude_tags'])])
        
        # Author
        if kwargs.get('author'):
            cmd.extend(['-author', ','.join(kwargs['author'])])
        
        # Include templates
        if kwargs.get('include_templates'):
            for template in kwargs['include_templates']:
                cmd.extend(['-it', template])
        
        # Exclude templates
        if kwargs.get('exclude_templates'):
            for template in kwargs['exclude_templates']:
                cmd.extend(['-et', template])
        
        # Workflows
        if kwargs.get('workflows'):
            cmd.extend(['-w', kwargs['workflows']])
        
        # No color
        if kwargs.get('no_color'):
            cmd.append('-nc')
        
        # Silent
        if kwargs.get('silent'):
            cmd.append('-silent')
        
        # Stats
        if kwargs.get('stats'):
            cmd.append('-stats')
        
        # Update templates
        if kwargs.get('update_templates'):
            cmd.append('-update-templates')
        
        # Redirect options
        if kwargs.get('follow_redirects'):
            cmd.append('-follow-redirects')
        
        if kwargs.get('follow_host_redirects'):
            cmd.append('-follow-host-redirects')
        
        if kwargs.get('max_redirects'):
            cmd.extend(['-max-redirects', str(kwargs['max_redirects'])])
        
        if kwargs.get('disable_redirects'):
            cmd.append('-disable-redirects')
        
        # Report config
        if kwargs.get('report_config'):
            cmd.extend(['-rc', kwargs['report_config']])
        
        # Variables
        if kwargs.get('variables'):
            for key, value in kwargs['variables'].items():
                cmd.extend(['-var', f'{key}={value}'])
        
        # System resolvers
        if kwargs.get('system_resolvers'):
            cmd.append('-system-resolvers')
        
        # Passive mode
        if kwargs.get('passive'):
            cmd.append('-passive')
        
        # Environment variables
        if kwargs.get('env_vars'):
            cmd.append('-env-vars')
        
        # TLS options
        if kwargs.get('client_cert'):
            cmd.extend(['-cc', kwargs['client_cert']])
        
        if kwargs.get('client_key'):
            cmd.extend(['-ck', kwargs['client_key']])
        
        if kwargs.get('client_ca'):
            cmd.extend(['-ca', kwargs['client_ca']])
        
        if kwargs.get('ztls'):
            cmd.append('-ztls')
        
        if kwargs.get('sni'):
            cmd.extend(['-sni', kwargs['sni']])
        
        # Sandbox
        if kwargs.get('sandbox'):
            cmd.append('-sandbox')
        
        # Network interface
        if kwargs.get('interface'):
            cmd.extend(['-interface', kwargs['interface']])
        
        # Attack type
        if kwargs.get('attack_type'):
            cmd.extend(['-at', kwargs['attack_type']])
        
        # Source IP
        if kwargs.get('source_ip'):
            cmd.extend(['-sip', kwargs['source_ip']])
        
        # Config file
        if kwargs.get('config'):
            cmd.extend(['-config', kwargs['config']])
        
        # Interactsh options
        if kwargs.get('interactsh_server'):
            cmd.extend(['-iserver', kwargs['interactsh_server']])
        
        if kwargs.get('no_interactsh'):
            cmd.append('-no-interactsh')
        
        if kwargs.get('interactions_cache_size'):
            cmd.extend(['-interactions-cache-size', str(kwargs['interactions_cache_size'])])
        
        if kwargs.get('interactions_eviction'):
            cmd.extend(['-interactions-eviction', str(kwargs['interactions_eviction'])])
        
        if kwargs.get('interactions_poll_duration'):
            cmd.extend(['-interactions-poll-duration', str(kwargs['interactions_poll_duration'])])
        
        if kwargs.get('interactions_cooldown_period'):
            cmd.extend(['-interactions-cooldown-period', str(kwargs['interactions_cooldown_period'])])
        
        # Other options
        if kwargs.get('no_httpx'):
            cmd.append('-no-httpx')
        
        if kwargs.get('no_stdin'):
            cmd.append('-no-stdin')
        
        if kwargs.get('max_host_error'):
            cmd.extend(['-max-host-error', str(kwargs['max_host_error'])])
        
        if kwargs.get('track_error'):
            cmd.extend(['-track-error', kwargs['track_error']])
        
        if kwargs.get('bulk_size'):
            cmd.extend(['-bs', str(kwargs['bulk_size'])])
        
        if kwargs.get('template_threads'):
            cmd.extend(['-headc', str(kwargs['template_threads'])])
        
        return cmd
    
    def get_scan_history(self) -> List[Dict]:
        """Get all scan history"""
        return self.scan_history
    
    def generate_summary(self) -> str:
        """Generate summary of all scans"""
        if not self.scan_history:
            return "No scans performed yet"
        
        total_scans = len(self.scan_history)
        successful = sum(1 for s in self.scan_history if s['success'])
        total_vulns = sum(s['vulnerabilities_found'] for s in self.scan_history)
        
        # Count by severity
        severity_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
        for scan in self.scan_history:
            for vuln in scan.get('vulnerabilities', []):
                severity = vuln.get('info', {}).get('severity', 'unknown').lower()
                if severity in severity_counts:
                    severity_counts[severity] += 1
        
        summary = f"""
Nuclei Scan Summary
{'=' * 50}
Total Scans: {total_scans}
Successful: {successful}
Failed: {total_scans - successful}
Total Vulnerabilities: {total_vulns}

Severity Breakdown:
  Critical: {severity_counts['critical']}
  High:     {severity_counts['high']}
  Medium:   {severity_counts['medium']}
  Low:      {severity_counts['low']}
  Info:     {severity_counts['info']}
{'=' * 50}
"""
        return summary
    
    def update_templates(self) -> bool:
        """Update Nuclei templates to latest version"""
        logger.info("Updating Nuclei templates...")
        
        if self.use_docker:
            cmd = ['docker', 'run', '--rm', self.docker_image, '-update-templates']
        else:
            cmd = [self.binary_path, '-update-templates']
        
        result = subprocess.run(cmd, capture_output=True, text=True)
        
        if result.returncode == 0:
            logger.info("Templates updated successfully")
            return True
        else:
            logger.error(f"Template update failed: {result.stderr}")
            return False


class NucleiTemplates:
    """Helper class for template management"""
    
    COMMON_TAGS = {
        'cve': 'CVE vulnerabilities',
        'oast': 'Out-of-band Application Security Testing',
        'xss': 'Cross-Site Scripting',
        'sqli': 'SQL Injection',
        'rce': 'Remote Code Execution',
        'lfi': 'Local File Inclusion',
        'ssrf': 'Server-Side Request Forgery',
        'xxe': 'XML External Entity',
        'wordpress': 'WordPress vulnerabilities',
        'jira': 'Jira vulnerabilities',
        'jenkins': 'Jenkins vulnerabilities',
        'apache': 'Apache vulnerabilities',
        'nginx': 'Nginx vulnerabilities',
        'tomcat': 'Tomcat vulnerabilities',
        'exposure': 'Information exposure',
        'misconfig': 'Misconfiguration',
        'default-login': 'Default credentials',
        'panel': 'Admin panels',
        'tech': 'Technology detection',
    }
    
    @classmethod
    def list_tags(cls) -> Dict[str, str]:
        """List available template tags"""
        return cls.COMMON_TAGS
    
    @classmethod
    def get_tag_description(cls, tag: str) -> str:
        """Get description for a tag"""
        return cls.COMMON_TAGS.get(tag, f"Templates tagged with '{tag}'")


# Example usage
if __name__ == "__main__":
    # Initialize scanner
    scanner = NucleiScanner(use_docker=True)
    
    # Quick scan
    print("Running quick scan...")
    result = scanner.quick_scan("https://example.com")
    
    print(f"\nScan Result:")
    print(f"Success: {result['success']}")
    print(f"Duration: {result['duration_seconds']:.2f}s")
    print(f"Vulnerabilities: {result['vulnerabilities_found']}")
    
    # Print summary
    print(scanner.generate_summary())
