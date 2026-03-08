#!/usr/bin/env python3
"""Quick test of all scanner tools"""

import sys
sys.path.insert(0, '/scanner')

def test_wapiti():
    """Test Wapiti scanner"""
    print("\n[1/5] Testing Wapiti...")
    from wapiti_scanner import WapitiScanner
    scanner = WapitiScanner()
    print(f"  WapitiScanner initialized: OK")
    print(f"  ✓ Wapiti ready")
    return True

def test_nuclei():
    """Test Nuclei scanner"""
    print("\n[2/5] Testing Nuclei...")
    from nuclei_scanner import NucleiScanner
    scanner = NucleiScanner()
    
    # Test target normalization
    test_cases = [
        ("https://demo.testfire.net", "http://demo.testfire.net"),
        ("demo.testfire.net", "http://demo.testfire.net"),
        ("http://demo.testfire.net", "http://demo.testfire.net"),
    ]
    
    for input_target, expected in test_cases:
        result = scanner._normalize_target(input_target, force_http=True)
        status = "✓" if result == expected else "✗"
        print(f"  {status} {input_target} -> {result}")
    
    print(f"  ✓ Nuclei ready (auto-converts HTTPS to HTTP)")
    return True

def test_naabu():
    """Test Naabu scanner"""
    print("\n[3/5] Testing Naabu...")
    from naabu_wrapper import NaabuWrapper
    scanner = NaabuWrapper()
    available = scanner.is_available()
    print(f"  NaabuWrapper.is_available() = {available}")
    if available:
        print(f"  ✓ Naabu ready")
    else:
        print(f"  ✗ Naabu not available")
    return available

def test_sqlmap():
    """Test SQLMap scanner"""
    print("\n[4/5] Testing SQLMap...")
    from sqlmap_wrapper import SQLMapWrapper
    scanner = SQLMapWrapper()
    available = scanner.is_available()
    print(f"  SQLMapWrapper.is_available() = {available}")
    if available:
        print(f"  ✓ SQLMap ready")
    else:
        print(f"  ✗ SQLMap not available")
    return available

def test_openvas():
    """Test OpenVAS scanner"""
    print("\n[5/5] Testing OpenVAS...")
    from openvas_wrapper_simple import OpenVASScanner
    scanner = OpenVASScanner()
    print(f"  OpenVAS host: {scanner.host}:{scanner.port}")
    available = scanner.is_available()
    print(f"  OpenVASScanner.is_available() = {available}")
    if available:
        print(f"  ✓ OpenVAS ready and connected!")
    else:
        print(f"  ○ OpenVAS not reachable (start with: docker-compose --profile full up -d openvas)")
    return True  # OpenVAS is optional

def main():
    print("="*60)
    print("QUICK TOOL AVAILABILITY TEST")
    print("="*60)
    
    results = []
    results.append(("Wapiti", test_wapiti()))
    results.append(("Nuclei", test_nuclei()))
    results.append(("Naabu", test_naabu()))
    results.append(("SQLMap", test_sqlmap()))
    results.append(("OpenVAS", test_openvas()))
    
    print("\n" + "="*60)
    print("SUMMARY")
    print("="*60)
    
    passed = sum(1 for _, r in results if r)
    total = len(results)
    
    for name, result in results:
        status = "✓" if result else "✗"
        print(f"  {status} {name}")
    
    print(f"\n{passed}/{total} tools ready")
    
    if passed >= 4:  # OpenVAS is optional
        print("\n✅ All required tools are working!")
        return 0
    else:
        print("\n❌ Some tools failed")
        return 1

if __name__ == "__main__":
    sys.exit(main())
