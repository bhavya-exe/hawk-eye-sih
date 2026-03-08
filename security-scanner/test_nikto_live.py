#!/usr/bin/env python3
"""Live test of Nikto scanner on demo.testfire.net"""

import json
import sys
sys.path.insert(0, '/scanner')

from nikto_scanner import NiktoScanner

def main():
    scanner = NiktoScanner()
    print('Starting Nikto scan on demo.testfire.net...')
    print('This will take a few minutes...')
    
    result = scanner.scan('demo.testfire.net', timeout=300, max_time='3m')
    
    print('\n' + '='*70)
    print('NIKTO SCAN RESULTS')
    print('='*70)
    print(f"Success: {result.get('success')}")
    print(f"Target: {result.get('target')}")
    print(f"Duration: {result.get('duration_seconds', 0):.1f}s")
    print(f"Findings Count: {result.get('findings_count', 0)}")
    
    print('\n--- VULNERABILITIES FOUND ---')
    vulns = result.get('vulnerabilities', [])
    for i, v in enumerate(vulns, 1):
        vid = v.get('id', 'N/A')
        desc = v.get('description', v.get('msg', ''))[:80]
        method = v.get('method', 'GET')
        url = v.get('url', '/')
        severity = v.get('severity', 'medium')
        print(f"{i}. [{vid}] [{severity}] {method} {url}")
        print(f"   {desc}...")
        print()
    
    print('='*70)
    print(f"Total: {len(vulns)} vulnerabilities parsed correctly")
    
    # Also output raw JSON for verification
    print('\n--- RAW JSON OUTPUT ---')
    output = {
        'success': result.get('success'),
        'target': result.get('target'),
        'findings_count': result.get('findings_count', 0),
        'vulnerabilities': vulns[:5]  # First 5 for brevity
    }
    print(json.dumps(output, indent=2))
    
    return 0 if result.get('success') else 1

if __name__ == "__main__":
    sys.exit(main())
