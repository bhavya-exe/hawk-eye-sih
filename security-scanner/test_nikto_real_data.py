#!/usr/bin/env python3
"""Test Nikto parser with real scan data from user's scan"""

import json
import sys
sys.path.insert(0, '/scanner')

from nikto_scanner import NiktoScanner

def main():
    # This is the exact format from the user's scan output
    # The vulnerabilities are in a Python dict string format
    real_nikto_json = """[{"host":"demo.testfire.net","ip":"65.61.137.117","port":"80","banner":"","vulnerabilities":[{"id": "999103","references": "https://www.netsparker.com/web-vulnerability-scanner/vulnerabilities/missing-content-type-header/","method":"GET","url":"/","msg":"The X-Content-Type-Options header is not set. This could allow the user agent to render the content of the site in a different fashion to the MIME type."},{"id": "013587","references": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy","method":"GET","url":"/","msg":"Suggested security header missing: referrer-policy."},{"id": "013587","references": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options","method":"GET","url":"/","msg":"Suggested security header missing: x-content-type-options."},{"id": "013587","references": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy","method":"GET","url":"/","msg":"Suggested security header missing: permissions-policy."},{"id": "013587","references": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security","method":"GET","url":"/","msg":"Suggested security header missing: strict-transport-security."},{"id": "013587","references": "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP","method":"GET","url":"/","msg":"Suggested security header missing: content-security-policy."},{"id": "999990","method":"OPTIONS","url":"/","msg":"OPTIONS: Allowed HTTP Methods: GET, HEAD, POST, PUT, DELETE, OPTIONS ."},{"id": "400001","method":"GET","url":"/","msg":"HTTP method ('Allow' Header): 'PUT' method could allow clients to save files on the web server."},{"id": "400000","method":"GET","url":"/","msg":"HTTP method ('Allow' Header): 'DELETE' may allow clients to remove files on the web server."},{"id": "999967","method":"ATFYKIGO","url":"/","msg":"Web Server returns a valid response with junk HTTP methods which may cause false positives."}]}]"""
    
    scanner = NiktoScanner()
    
    print("="*70)
    print("TESTING NIKTO PARSER WITH REAL SCAN DATA")
    print("="*70)
    
    # Test the _parse_json method directly
    findings = scanner._parse_json(real_nikto_json)
    
    print(f"\nParsed {len(findings)} vulnerabilities from Nikto JSON output:\n")
    
    for i, f in enumerate(findings, 1):
        vid = f.get('id', 'N/A')
        method = f.get('method', 'GET')
        url = f.get('url', '/')
        desc = f.get('description', '')[:60]
        severity = f.get('severity', 'medium')
        refs = f.get('references', '')[:40] if f.get('references') else ''
        
        print(f"{i:2}. [{vid:6}] [{severity:6}] {method:8} {url}")
        print(f"    Description: {desc}...")
        if refs:
            print(f"    References: {refs}...")
        print()
    
    print("="*70)
    print(f"TOTAL: {len(findings)} vulnerabilities parsed correctly!")
    print("="*70)
    
    # Verify the count
    if len(findings) == 10:
        print("\n✅ SUCCESS: All 10 vulnerabilities were parsed correctly!")
        return 0
    else:
        print(f"\n❌ FAILED: Expected 10 vulnerabilities, got {len(findings)}")
        return 1

if __name__ == "__main__":
    sys.exit(main())
