#!/usr/bin/env python3
"""
Quick Import Test - Verify all scanner modules can be imported
No actual scanning - just checks module structure
"""

import sys
import os

# Add current directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def test_import(module_name: str, class_name: str = None) -> bool:
    """Test if a module can be imported"""
    try:
        module = __import__(module_name)
        if class_name:
            if hasattr(module, class_name):
                print(f"  ✓ {module_name}.{class_name}")
                return True
            else:
                print(f"  ❌ {module_name}.{class_name} - Class not found")
                return False
        else:
            print(f"  ✓ {module_name}")
            return True
    except Exception as e:
        print(f"  ❌ {module_name} - {e}")
        return False


def main():
    print("\n" + "="*60)
    print("SECURITY SCANNER - IMPORT TESTS")
    print("="*60)
    
    results = []
    
    # Test all wrappers
    print("\nTesting module imports:")
    
    results.append(("nmap_wrapper", test_import("nmap_wrapper", "NmapWrapper")))
    results.append(("nuclei_scanner", test_import("nuclei_scanner", "NucleiScanner")))
    results.append(("nikto_scanner", test_import("nikto_scanner", "NiktoScanner")))
    results.append(("openvas_wrapper_simple", test_import("openvas_wrapper_simple", "OpenVASScanner")))
    results.append(("trivy_wrapper", test_import("trivy_wrapper", "TrivyScanner")))
    results.append(("rustscan_wrapper", test_import("rustscan_wrapper", "RustScanWrapper")))
    results.append(("masscan_wrapper", test_import("masscan_wrapper", "MasscanWrapper")))
    results.append(("naabu_wrapper", test_import("naabu_wrapper", "NaabuWrapper")))
    results.append(("wapiti_scanner", test_import("wapiti_scanner", "WapitiScanner")))
    results.append(("sqlmap_wrapper", test_import("sqlmap_wrapper", "SQLMapWrapper")))
    results.append(("passive_recon_v2", test_import("passive_recon_v2", "PassiveReconEngine")))
    results.append(("result_sender", test_import("result_sender", "ResultSender")))
    results.append(("utils", test_import("utils")))
    results.append(("exploit_api", test_import("exploit_api")))
    results.append(("unified_exploit_scraper", test_import("unified_exploit_scraper")))
    results.append(("batch_upload", test_import("batch_upload")))
    
    # Summary
    passed = sum(1 for _, r in results if r)
    total = len(results)
    
    print("\n" + "="*60)
    print(f"SUMMARY: {passed}/{total} modules imported successfully")
    print("="*60)
    
    if passed == total:
        print("✓ All modules OK!")
        return 0
    else:
        print("❌ Some modules failed to import")
        failed = [name for name, r in results if not r]
        print(f"   Failed: {', '.join(failed)}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
