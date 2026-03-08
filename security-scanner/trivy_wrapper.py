"""Trivy scanner wrapper for Python integration."""

import subprocess
import json
import time
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Dict, Any
from utils import logger, get_output_path, ensure_directory

# Result sender integration
try:
    from result_sender import send_result
    RESULT_SENDER_AVAILABLE = True
except ImportError:
    RESULT_SENDER_AVAILABLE = False
    send_result = None


class TrivyScanner:
    """Wrapper class for Trivy vulnerability scanner."""
    
    def __init__(self, trivy_host: str = "trivy-scanner"):
        self.trivy_host = trivy_host
        self.scan_dir = Path("/app/scans/trivy")
        ensure_directory(self.scan_dir)
        logger.info(f"Initialized TrivyScanner with host: {trivy_host}")
    
    def _run_trivy_command(
        self,
        command: List[str],
        output_path: Optional[Path] = None
    ) -> Dict[str, Any]:
        """Execute Trivy command directly."""
        try:
            # Use trivy directly (not via docker exec)
            trivy_cmd = ["trivy"] + command
            
            logger.info(f"Executing: {' '.join(trivy_cmd)}")
            
            result = subprocess.run(
                trivy_cmd,
                capture_output=True,
                text=True,
                timeout=300  # 5 minutes max
            )
            
            if result.returncode != 0:
                logger.error(f"Trivy command failed: {result.stderr}")
                return {
                    "success": False,
                    "error": result.stderr,
                    "output_path": str(output_path) if output_path else None
                }
            
            logger.info(f"Trivy scan completed successfully")
            if output_path:
                logger.info(f"Results saved to: {output_path}")
            
            return {
                "success": True,
                "output": result.stdout,
                "output_path": str(output_path) if output_path else None
            }
            
        except subprocess.TimeoutExpired:
            logger.error("Trivy command timed out")
            return {"success": False, "error": "Command timed out"}
        except Exception as e:
            logger.error(f"Error running Trivy: {str(e)}")
            return {"success": False, "error": str(e)}
    
    def scan_image(
        self,
        image: str,
        output_format: str = "json",
        severity: Optional[List[str]] = None,
        quick: bool = False
    ) -> Dict[str, Any]:
        """
        Scan a container image for vulnerabilities.
        
        Args:
            image: Docker image name (e.g., 'ubuntu:latest', 'redis:latest')
            output_format: Output format (json, table, sarif, html, spdx, cyclonedx)
            severity: List of severities to filter (CRITICAL, HIGH, MEDIUM, LOW)
            quick: Use quick scan mode (skip DB update, only critical/high)
        
        Returns:
            Dict with scan results and output path
        """
        logger.info(f"Starting image scan: {image}")
        
        # Actually scan the requested image - don't substitute!
        output_path = get_output_path("trivy_image", image, output_format)
        
        command = [
            "image",
            "--format", output_format,
            "--timeout", "3m",  # 3 minute timeout per scan
            "--quiet"  # Reduce output noise
        ]
        
        if quick:
            command.extend([
                "--severity", "CRITICAL,HIGH",  # Only critical/high for speed
                "--scanners", "vuln"  # Skip secret scanning for speed
            ])
        elif severity:
            command.extend(["--severity", ",".join(severity)])
        
        command.append(image)
        
        return self._run_trivy_command(command, output_path)
    
    def scan_filesystem(
        self,
        path: str,
        output_format: str = "json",
        severity: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """
        Scan a filesystem path for vulnerabilities.
        
        Args:
            path: Path to scan
            output_format: Output format
            severity: List of severities to filter
        
        Returns:
            Dict with scan results
        """
        logger.info(f"Starting filesystem scan: {path}")
        
        output_path = get_output_path("trivy_fs", path, output_format)
        
        command = [
            "fs",
            "--format", output_format,
            "--output", f"/scans/{output_path.name}"
        ]
        
        if severity:
            command.extend(["--severity", ",".join(severity)])
        
        command.append(path)
        
        return self._run_trivy_command(command, output_path)
    
    def scan_git_repo(
        self,
        repo_url: str,
        output_format: str = "json",
        severity: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """
        Scan a Git repository for vulnerabilities.
        
        Args:
            repo_url: Git repository URL
            output_format: Output format
            severity: List of severities to filter
        
        Returns:
            Dict with scan results
        """
        logger.info(f"Starting Git repository scan: {repo_url}")
        
        output_path = get_output_path("trivy_repo", repo_url, output_format)
        
        command = [
            "repo",
            "--format", output_format,
            "--output", f"/scans/{output_path.name}"
        ]
        
        if severity:
            command.extend(["--severity", ",".join(severity)])
        
        command.append(repo_url)
        
        return self._run_trivy_command(command, output_path)
    
    def scan_iac(
        self,
        path: str,
        output_format: str = "json",
        severity: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """
        Scan Infrastructure as Code files (Terraform, K8s manifests, etc.).
        
        Args:
            path: Path to IaC files
            output_format: Output format
            severity: List of severities to filter
        
        Returns:
            Dict with scan results
        """
        logger.info(f"Starting IaC scan: {path}")
        
        output_path = get_output_path("trivy_iac", path, output_format)
        
        command = [
            "config",
            "--format", output_format,
            "--output", f"/scans/{output_path.name}"
        ]
        
        if severity:
            command.extend(["--severity", ",".join(severity)])
        
        command.append(path)
        
        return self._run_trivy_command(command, output_path)
    
    def scan_kubernetes(
        self,
        cluster: str = "all",
        output_format: str = "json",
        severity: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """
        Scan Kubernetes cluster for vulnerabilities.
        
        Args:
            cluster: Cluster context or 'all'
            output_format: Output format
            severity: List of severities to filter
        
        Returns:
            Dict with scan results
        """
        logger.info(f"Starting Kubernetes scan: {cluster}")
        
        output_path = get_output_path("trivy_k8s", cluster, output_format)
        
        command = [
            "k8s",
            "--format", output_format,
            "--output", f"/scans/{output_path.name}"
        ]
        
        if severity:
            command.extend(["--severity", ",".join(severity)])
        
        if cluster != "all":
            command.extend(["--context", cluster])
        else:
            command.append("--all-namespaces")
        
        return self._run_trivy_command(command, output_path)
    
    def generate_sbom(
        self,
        target: str,
        target_type: str = "image",
        output_format: str = "cyclonedx"
    ) -> Dict[str, Any]:
        """
        Generate Software Bill of Materials (SBOM).
        
        Args:
            target: Target to scan (image, filesystem path, etc.)
            target_type: Type of target (image, fs, repo)
            output_format: SBOM format (cyclonedx, spdx, spdx-json)
        
        Returns:
            Dict with SBOM generation results
        """
        logger.info(f"Generating SBOM for {target_type}: {target}")
        
        output_path = get_output_path(f"trivy_sbom_{target_type}", target, "json")
        
        command = [
            target_type,
            "--format", output_format,
            "--output", f"/scans/{output_path.name}",
            target
        ]
        
        return self._run_trivy_command(command, output_path)
    
    def update_db(self) -> Dict[str, Any]:
        """Update Trivy vulnerability database."""
        logger.info("Updating Trivy vulnerability database")
        
        command = ["image", "--download-db-only"]
        
        return self._run_trivy_command(command)
    
    def _is_docker_image(self, target: str) -> bool:
        """Check if target looks like a Docker image name."""
        # Docker image patterns: name:tag, registry/name:tag, registry/org/name:tag
        # NOT a URL (no http/https), NOT an IP, NOT a domain with TLD
        
        # Skip if it's a URL
        if target.startswith(('http://', 'https://', 'ftp://')):
            return False
        
        # Skip if it looks like a domain (has common TLDs)
        common_tlds = ['.com', '.org', '.net', '.io', '.dev', '.co', '.in', '.uk', '.edu', '.gov']
        if any(target.lower().endswith(tld) or f'{tld}/' in target.lower() or f'{tld}:' in target.lower() for tld in common_tlds):
            return False
        
        # Docker image patterns
        import re
        # Matches: alpine, alpine:latest, redis:7, nginx:1.25-alpine, gcr.io/project/image:tag
        docker_pattern = r'^[a-z0-9]([a-z0-9._/-]*[a-z0-9])?(:[a-z0-9._-]+)?$'
        if re.match(docker_pattern, target.lower()):
            return True
        
        # Check for common image indicators
        if ':' in target and not target.startswith(('http', 'ftp')):
            # Has a tag like :latest, :v1, :7.0
            parts = target.split(':')
            if len(parts) == 2 and '/' not in parts[1] and '.' not in parts[1]:
                return True
        
        return False

    def scan_remote(self, target: str) -> Dict[str, Any]:
        """
        Scan a remote target - auto-detects if it's a Docker image or URL.
        
        Args:
            target: Docker image name (redis:latest) or URL to scan
            
        Returns:
            Dict with scan results
        """
        from datetime import datetime
        import re
        
        logger.info(f"Starting remote scan for: {target}")
        start_time = datetime.now()
        
        # Check if this is a Docker image
        if self._is_docker_image(target):
            logger.info(f"Detected Docker image: {target}")
            scan_result = self.scan_image(target)
            
            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds()
            
            # Parse vulnerabilities from output
            vulnerabilities = []
            vuln_count = 0
            if scan_result.get('success') and scan_result.get('output'):
                try:
                    result_json = json.loads(scan_result['output'])
                    for result in result_json.get('Results', []):
                        for vuln in result.get('Vulnerabilities', []):
                            vuln_count += 1
                            vulnerabilities.append({
                                'id': vuln.get('VulnerabilityID', ''),
                                'package': vuln.get('PkgName', ''),
                                'installed_version': vuln.get('InstalledVersion', ''),
                                'fixed_version': vuln.get('FixedVersion', ''),
                                'severity': vuln.get('Severity', 'UNKNOWN'),
                                'title': vuln.get('Title', ''),
                                'description': vuln.get('Description', '')[:500] if vuln.get('Description') else '',
                                'references': vuln.get('References', [])[:5]
                            })
                except json.JSONDecodeError:
                    logger.warning("Could not parse Trivy JSON output")
            
            return {
                'success': scan_result.get('success', False),
                'tool': 'trivy',
                'target': target,
                'target_type': 'docker_image',
                'vulnerabilities_found': vuln_count,
                'vulnerabilities': vulnerabilities[:100],  # Limit to 100
                'raw_output': scan_result.get('output', '')[:5000] if scan_result.get('output') else '',
                'start_time': start_time.isoformat(),
                'end_time': end_time.isoformat(),
                'duration_seconds': duration
            }
        
        # For web URLs, Trivy can't directly scan them
        end_time = datetime.now()
        duration = (end_time - start_time).total_seconds()
        
        return {
            'success': True,
            'tool': 'trivy',
            'target': target,
            'target_type': 'web_url',
            'note': 'Trivy is designed for container images, filesystems, and IaC. For web targets, use Nuclei or Nikto.',
            'recommendation': f'For {target}, use Nuclei for CVE scanning or Nikto for web vulnerabilities',
            'vulnerabilities_found': 0,
            'vulnerabilities': [],
            'start_time': start_time.isoformat(),
            'end_time': end_time.isoformat(),
            'duration_seconds': duration
        }


# Example usage
if __name__ == "__main__":
    scanner = TrivyScanner()
    
    # Test image scan
    result = scanner.scan_image("alpine:latest", output_format="json")
    print(f"Scan result: {result}")
