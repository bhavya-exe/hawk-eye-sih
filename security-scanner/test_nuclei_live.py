#!/usr/bin/env python3
"""Live test of Nuclei scanner on demo.testfire.net"""

import json
import sys
sys.path.insert(0, '/scanner')

from nuclei_scanner import NucleiScanner

def main():
    scanner = NucleiScanner()
    print("="*60)
    print("NUCLEI LIVE SCAN TEST")
    print("="*60)
    print("Target: http://demo.testfire.net")
    print("Settings: timeout=15s, retries=3, rate_limit=50, concurrency=5")
    print("="*60)
    
    result = scanner.scan(
        target='http://demo.testfire.net',
        severity=['critical', 'high', 'medium'],
        timeout=15,
        retries=3,
        rate_limit=50,
        concurrency=5,
        max_host_error=100,
        bulk_size=5,
        template_threads=5
    )
    
    print(f"\nResults:")
    print(f"  Success: {result.get('success')}")
    print(f"  Duration: {result.get('duration_seconds', 0):.1f}s")
    print(f"  Vulnerabilities found: {result.get('vulnerabilities_found', 0)}")
    print(f"  Exit code: {result.get('exit_code')}")
    
    # Show command used
    print(f"\nCommand: {result.get('command', 'N/A')}")
    
    # Show stderr summary
    if result.get('stderr'):
        stderr_lines = result['stderr'].strip().split('\n')
        print(f"\nStderr ({len(stderr_lines)} lines):")
        # Show important lines
        for line in stderr_lines:
            if any(x in line for x in ['[FTL]', '[ERR]', '[WRN]', '[INF] Skipped', '[INF] No results', 'unresponsive']):
                print(f"  {line}")
    
    # Show vulnerabilities if found
    if result.get('vulnerabilities'):
        print(f"\nVulnerabilities:")
        for i, vuln in enumerate(result['vulnerabilities'][:5], 1):
            name = vuln.get('info', {}).get('name', vuln.get('template-id', 'Unknown'))
            severity = vuln.get('info', {}).get('severity', 'unknown')
            print(f"  {i}. [{severity}] {name}")
    
    print("\n" + "="*60)
    
    if result.get('success') and result.get('exit_code') == 0:
        print("✅ Nuclei scan completed successfully!")
        return 0
    else:
        print("⚠ Nuclei scan completed with issues")
        return 1

if __name__ == "__main__":
    sys.exit(main())
