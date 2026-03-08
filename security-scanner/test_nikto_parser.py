#!/usr/bin/env python3
"""Test Nikto parser with actual scan output format"""

import json
import sys
sys.path.insert(0, '/scanner')

from nikto_scanner import NiktoScanner

def test_parse_python_dict_string():
    """Test parsing Python dict string format (what Nikto actually outputs)"""
    scanner = NiktoScanner()
    
    # This is the format that Nikto outputs (Python dict string with single quotes)
    test_content = """{'host': 'demo.testfire.net', 'ip': '65.61.137.117', 'port': '80', 'banner': '', 'vulnerabilities': [{'id': '999103', 'references': 'https://www.netsparker.com/web-vulnerability-scanner/vulnerabilities/missing-content-type-header/', 'method': 'GET', 'url': '/', 'msg': 'The X-Content-Type-Options header is not set.'}, {'id': '013587', 'references': 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy', 'method': 'GET', 'url': '/', 'msg': 'Suggested security header missing: referrer-policy.'}, {'id': '400001', 'method': 'GET', 'url': '/', 'msg': "HTTP method: PUT method could allow clients to save files."}]}"""
    
    findings = scanner._parse_json(test_content)
    
    print(f"Test 1: Parse Python dict string")
    print(f"  Input: Python dict with single quotes")
    print(f"  Found {len(findings)} vulnerabilities:")
    
    for i, f in enumerate(findings, 1):
        desc = f.get('description', '')[:50]
        print(f"    {i}. [{f.get('id', '')}] {desc}...")
    
    assert len(findings) == 3, f"Expected 3 findings, got {len(findings)}"
    print("  ✓ PASSED\n")

def test_parse_json_array():
    """Test parsing JSON array format"""
    scanner = NiktoScanner()
    
    # Standard JSON array format
    test_content = json.dumps([
        {"host": "demo.testfire.net", "ip": "65.61.137.117", "port": "80", "vulnerabilities": [
            {"id": "999103", "method": "GET", "url": "/", "msg": "Missing X-Content-Type-Options header"},
            {"id": "013587", "method": "GET", "url": "/", "msg": "Missing referrer-policy header"}
        ]}
    ])
    
    findings = scanner._parse_json(test_content)
    
    print(f"Test 2: Parse JSON array with nested vulnerabilities")
    print(f"  Found {len(findings)} vulnerabilities:")
    
    for i, f in enumerate(findings, 1):
        desc = f.get('description', '')[:50]
        print(f"    {i}. [{f.get('id', '')}] {desc}...")
    
    assert len(findings) == 2, f"Expected 2 findings, got {len(findings)}"
    print("  ✓ PASSED\n")

def test_parse_direct_vulnerabilities():
    """Test parsing direct vulnerabilities array"""
    scanner = NiktoScanner()
    
    # Direct vulnerabilities array
    test_content = json.dumps({
        "host": "demo.testfire.net",
        "vulnerabilities": [
            {"id": "999103", "method": "GET", "url": "/", "msg": "Missing header 1"},
            {"id": "013587", "method": "GET", "url": "/", "msg": "Missing header 2"},
            {"id": "400001", "method": "GET", "url": "/", "msg": "Dangerous HTTP method"}
        ]
    })
    
    findings = scanner._parse_json(test_content)
    
    print(f"Test 3: Parse direct vulnerabilities object")
    print(f"  Found {len(findings)} vulnerabilities:")
    
    for i, f in enumerate(findings, 1):
        desc = f.get('description', '')[:50]
        print(f"    {i}. [{f.get('id', '')}] {desc}...")
    
    assert len(findings) == 3, f"Expected 3 findings, got {len(findings)}"
    print("  ✓ PASSED\n")

def main():
    print("=" * 60)
    print("NIKTO PARSER TESTS")
    print("=" * 60 + "\n")
    
    try:
        test_parse_python_dict_string()
        test_parse_json_array()
        test_parse_direct_vulnerabilities()
        
        print("=" * 60)
        print("✅ ALL TESTS PASSED!")
        print("=" * 60)
        return 0
    except AssertionError as e:
        print(f"❌ TEST FAILED: {e}")
        return 1
    except Exception as e:
        print(f"❌ ERROR: {e}")
        import traceback
        traceback.print_exc()
        return 1

if __name__ == "__main__":
    sys.exit(main())
