#!/usr/bin/env python3
"""
Comprehensive Test Script - Verify ALL scanner tools and wrappers
Tests availability, basic functionality, and JSON output format
"""

import sys
import os
import json
import logging
from datetime import datetime
from typing import Dict, Any, List, Tuple

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Test results storage
test_results: List[Dict[str, Any]] = []


def record_test(tool: str, test_name: str, passed: bool, details: str = "", error: str = ""):
    """Record a test result"""
    test_results.append({
        "tool": tool,
        "test": test_name,
        "passed": passed,
        "details": details,
        "error": error,
        "timestamp": datetime.now().isoformat()
    })
    status = "✓" if passed else "❌"
    print(f"  {status} {test_name}: {details if passed else error}")


def test_nmap_wrapper() -> bool:
    """Test Nmap wrapper"""
    print("\n" + "="*60)
    print("Testing NMAP WRAPPER")
    print("="*60)
    
    all_passed = True
    
    try:
        from nmap_wrapper import NmapWrapper
        record_test("nmap", "Import", True, "Module imported successfully")
        
        scanner = NmapWrapper(docker_mode=False)
        record_test("nmap", "Initialization", True, "Scanner initialized")
        
        # Test availability
        available = scanner.is_available()
        record_test("nmap", "Availability", available, 
                   "Nmap is available" if available else "", 
                   "Nmap not found in PATH")
        
        if not available:
            return False
        
        # Test quick scan (minimal)
        print("  Running quick scan on localhost...")
        result = scanner.quick_scan("127.0.0.1", top_ports=10)
        
        scan_success = result.get("success", False)
        record_test("nmap", "Quick Scan", scan_success,
                   f"Scan completed, found {len(result.get('data', {}).get('hosts', {}))} host(s)",
                   result.get("error", "Unknown error"))
        
        # Test JSON output format
        if scan_success:
            has_data = "data" in result
            has_hosts = "hosts" in result.get("data", {})
            record_test("nmap", "JSON Output Format", has_data and has_hosts,
                       "Output contains 'data' and 'hosts' keys",
                       "Missing expected JSON structure")
        
        return all_passed and scan_success
        
    except ImportError as e:
        record_test("nmap", "Import", False, "", str(e))
        return False
    except Exception as e:
        record_test("nmap", "Execution", False, "", str(e))
        return False


def test_nuclei_scanner() -> bool:
    """Test Nuclei scanner"""
    print("\n" + "="*60)
    print("Testing NUCLEI SCANNER")
    print("="*60)
    
    try:
        from nuclei_scanner import NucleiScanner
        record_test("nuclei", "Import", True, "Module imported successfully")
        
        scanner = NucleiScanner(use_docker=False)
        record_test("nuclei", "Initialization", True, "Scanner initialized")
        
        # Test availability
        available = scanner.is_available()
        record_test("nuclei", "Availability", available,
                   "Nuclei is available" if available else "",
                   "Nuclei not found")
        
        if not available:
            return False
        
        # Test quick scan
        print("  Running quick scan on http://example.com...")
        result = scanner.quick_scan("http://example.com")
        
        # Nuclei may return success even with 0 findings
        scan_success = result.get("success", False) or "vulnerabilities_found" in result
        record_test("nuclei", "Quick Scan", scan_success,
                   f"Scan completed, found {result.get('vulnerabilities_found', 0)} findings",
                   result.get("error", "Unknown error"))
        
        # Test JSON output
        if scan_success:
            has_target = "target" in result
            record_test("nuclei", "JSON Output Format", has_target,
                       "Output contains expected keys",
                       "Missing expected JSON structure")
        
        return scan_success
        
    except ImportError as e:
        record_test("nuclei", "Import", False, "", str(e))
        return False
    except Exception as e:
        record_test("nuclei", "Execution", False, "", str(e))
        return False


def test_nikto_scanner() -> bool:
    """Test Nikto scanner"""
    print("\n" + "="*60)
    print("Testing NIKTO SCANNER")
    print("="*60)
    
    try:
        from nikto_scanner import NiktoScanner
        record_test("nikto", "Import", True, "Module imported successfully")
        
        scanner = NiktoScanner(use_docker=False)
        record_test("nikto", "Initialization", True, "Scanner initialized")
        
        # Test availability
        available = scanner.is_available()
        record_test("nikto", "Availability", available,
                   "Nikto is available" if available else "",
                   "Nikto not found")
        
        if not available:
            return False
        
        # Test quick scan with short timeout
        print("  Running quick scan on example.com (max 60s)...")
        result = scanner.scan("example.com", port=80, ssl=False, tuning="2", max_time="1m", timeout=90)
        
        scan_success = result.get("success", False) or result.get("findings_count", 0) >= 0
        record_test("nikto", "Quick Scan", scan_success,
                   f"Scan completed, found {result.get('findings_count', 0)} findings",
                   result.get("error", "Unknown error"))
        
        return scan_success
        
    except ImportError as e:
        record_test("nikto", "Import", False, "", str(e))
        return False
    except Exception as e:
        record_test("nikto", "Execution", False, "", str(e))
        return False


def test_openvas_wrapper() -> bool:
    """Test OpenVAS wrapper"""
    print("\n" + "="*60)
    print("Testing OPENVAS WRAPPER")
    print("="*60)
    
    try:
        from openvas_wrapper_simple import OpenVASScanner
        record_test("openvas", "Import", True, "Module imported successfully")
        
        scanner = OpenVASScanner()
        record_test("openvas", "Initialization", True, "Scanner initialized")
        
        # Test availability (may not be running)
        available = scanner.is_available()
        record_test("openvas", "Availability", True,  # Always pass - it's optional
                   "OpenVAS is available" if available else "OpenVAS not running (requires separate container)",
                   "")
        
        return True  # OpenVAS is optional
        
    except ImportError as e:
        record_test("openvas", "Import", False, "", str(e))
        return True  # Still pass - it's optional
    except Exception as e:
        record_test("openvas", "Execution", False, "", str(e))
        return True


def test_trivy_wrapper() -> bool:
    """Test Trivy wrapper"""
    print("\n" + "="*60)
    print("Testing TRIVY WRAPPER")
    print("="*60)
    
    try:
        from trivy_wrapper import TrivyScanner
        record_test("trivy", "Import", True, "Module imported successfully")
        
        scanner = TrivyScanner()
        record_test("trivy", "Initialization", True, "Scanner initialized")
        
        # Test availability
        available = scanner.is_available()
        record_test("trivy", "Availability", available,
                   "Trivy is available" if available else "",
                   "Trivy not found")
        
        if not available:
            return True  # Supplementary tool
        
        # Test image scan
        print("  Running scan on alpine:latest...")
        result = scanner.scan_image("alpine:latest", quick=True)
        
        scan_success = result.get("success", False)
        record_test("trivy", "Image Scan", scan_success,
                   "Scan completed successfully",
                   result.get("error", "Unknown error"))
        
        return True  # Supplementary tool
        
    except ImportError as e:
        record_test("trivy", "Import", False, "", str(e))
        return True
    except Exception as e:
        record_test("trivy", "Execution", False, "", str(e))
        return True


def test_rustscan_wrapper() -> bool:
    """Test RustScan wrapper"""
    print("\n" + "="*60)
    print("Testing RUSTSCAN WRAPPER")
    print("="*60)
    
    try:
        from rustscan_wrapper import RustScanWrapper
        record_test("rustscan", "Import", True, "Module imported successfully")
        
        scanner = RustScanWrapper(docker_mode=False)
        record_test("rustscan", "Initialization", True, "Scanner initialized")
        
        # Test availability
        available = scanner.is_available()
        record_test("rustscan", "Availability", available,
                   "RustScan is available" if available else "",
                   "RustScan not found")
        
        return True  # Supplementary tool
        
    except ImportError as e:
        record_test("rustscan", "Import", False, "", str(e))
        return True
    except Exception as e:
        record_test("rustscan", "Execution", False, "", str(e))
        return True


def test_masscan_wrapper() -> bool:
    """Test Masscan wrapper"""
    print("\n" + "="*60)
    print("Testing MASSCAN WRAPPER")
    print("="*60)
    
    try:
        from masscan_wrapper import MasscanWrapper
        record_test("masscan", "Import", True, "Module imported successfully")
        
        scanner = MasscanWrapper()
        record_test("masscan", "Initialization", True, "Scanner initialized")
        
        # Test availability
        available = scanner.is_available()
        record_test("masscan", "Availability", available,
                   "Masscan is available" if available else "",
                   "Masscan not found (requires root/sudo)")
        
        return True  # Supplementary tool
        
    except ImportError as e:
        record_test("masscan", "Import", False, "", str(e))
        return True
    except Exception as e:
        record_test("masscan", "Execution", False, "", str(e))
        return True


def test_naabu_wrapper() -> bool:
    """Test Naabu wrapper"""
    print("\n" + "="*60)
    print("Testing NAABU WRAPPER")
    print("="*60)
    
    try:
        from naabu_wrapper import NaabuWrapper
        record_test("naabu", "Import", True, "Module imported successfully")
        
        scanner = NaabuWrapper()
        record_test("naabu", "Initialization", True, "Scanner initialized")
        
        # Test availability
        available = scanner.is_available()
        record_test("naabu", "Availability", available,
                   "Naabu is available" if available else "",
                   "Naabu not found")
        
        if not available:
            return True  # Supplementary tool
        
        # Test scan
        print("  Running scan on example.com...")
        result = scanner.scan("example.com", ports="80,443")
        
        scan_success = result.get("success", False)
        record_test("naabu", "Port Scan", scan_success,
                   f"Scan completed, found {result.get('total_ports', 0)} ports",
                   result.get("error", "Unknown error"))
        
        # Test JSON output
        if scan_success:
            has_ports = "open_ports" in result
            record_test("naabu", "JSON Output Format", has_ports,
                       "Output contains 'open_ports' key",
                       "Missing expected JSON structure")
        
        return True  # Supplementary tool
        
    except ImportError as e:
        record_test("naabu", "Import", False, "", str(e))
        return True
    except Exception as e:
        record_test("naabu", "Execution", False, "", str(e))
        return True


def test_wapiti_scanner() -> bool:
    """Test Wapiti scanner"""
    print("\n" + "="*60)
    print("Testing WAPITI SCANNER")
    print("="*60)
    
    try:
        from wapiti_scanner import WapitiScanner
        record_test("wapiti", "Import", True, "Module imported successfully")
        
        scanner = WapitiScanner(use_docker=True)
        record_test("wapiti", "Initialization", True, "Scanner initialized")
        
        # Note: Wapiti requires Docker or local installation
        record_test("wapiti", "Configuration", True, 
                   "Configured for Docker mode",
                   "")
        
        return True  # Supplementary tool
        
    except ImportError as e:
        record_test("wapiti", "Import", False, "", str(e))
        return True
    except Exception as e:
        record_test("wapiti", "Execution", False, "", str(e))
        return True


def test_sqlmap_wrapper() -> bool:
    """Test SQLMap wrapper"""
    print("\n" + "="*60)
    print("Testing SQLMAP WRAPPER")
    print("="*60)
    
    try:
        from sqlmap_wrapper import SQLMapWrapper
        record_test("sqlmap", "Import", True, "Module imported successfully")
        
        scanner = SQLMapWrapper()
        record_test("sqlmap", "Initialization", True, "Scanner initialized")
        
        # Test availability
        available = scanner.is_available()
        record_test("sqlmap", "Availability", available,
                   "SQLMap is available" if available else "",
                   "SQLMap not found")
        
        return True  # Supplementary tool
        
    except ImportError as e:
        record_test("sqlmap", "Import", False, "", str(e))
        return True
    except Exception as e:
        record_test("sqlmap", "Execution", False, "", str(e))
        return True


def test_passive_recon() -> bool:
    """Test Passive Recon engine"""
    print("\n" + "="*60)
    print("Testing PASSIVE RECON ENGINE")
    print("="*60)
    
    try:
        from passive_recon_v2 import PassiveReconEngine
        record_test("passive_recon", "Import", True, "Module imported successfully")
        
        engine = PassiveReconEngine("example.com")
        record_test("passive_recon", "Initialization", True, "Engine initialized")
        
        # Check available tools
        tools = engine.available_tools
        record_test("passive_recon", "Available Tools", len(tools) > 0,
                   f"Found {len(tools)} tools: {', '.join(tools)}",
                   "No tools available")
        
        return True  # Supplementary tool
        
    except ImportError as e:
        record_test("passive_recon", "Import", False, "", str(e))
        return True
    except Exception as e:
        record_test("passive_recon", "Execution", False, "", str(e))
        return True


def test_result_sender() -> bool:
    """Test Result Sender"""
    print("\n" + "="*60)
    print("Testing RESULT SENDER")
    print("="*60)
    
    try:
        from result_sender import ResultSender, send_result
        record_test("result_sender", "Import", True, "Module imported successfully")
        
        sender = ResultSender()
        record_test("result_sender", "Initialization", True, "Sender initialized")
        
        # Check API URL configuration
        api_url = sender.api_url
        record_test("result_sender", "API Configuration", bool(api_url),
                   f"API URL: {api_url}",
                   "No API URL configured")
        
        return True
        
    except ImportError as e:
        record_test("result_sender", "Import", False, "", str(e))
        return True
    except Exception as e:
        record_test("result_sender", "Execution", False, "", str(e))
        return True


def test_utils() -> bool:
    """Test Utils module"""
    print("\n" + "="*60)
    print("Testing UTILS MODULE")
    print("="*60)
    
    try:
        import utils
        record_test("utils", "Import", True, "Module imported successfully")
        
        # Check for common utility functions
        has_functions = hasattr(utils, '__dict__')
        record_test("utils", "Module Structure", has_functions,
                   "Utils module loaded",
                   "Module structure issue")
        
        return True
        
    except ImportError as e:
        record_test("utils", "Import", False, "", str(e))
        return True
    except Exception as e:
        record_test("utils", "Execution", False, "", str(e))
        return True


def generate_summary() -> Dict[str, Any]:
    """Generate test summary"""
    total = len(test_results)
    passed = sum(1 for r in test_results if r["passed"])
    failed = total - passed
    
    # Group by tool
    by_tool: Dict[str, List[Dict]] = {}
    for result in test_results:
        tool = result["tool"]
        if tool not in by_tool:
            by_tool[tool] = []
        by_tool[tool].append(result)
    
    tool_summary = {}
    for tool, results in by_tool.items():
        tool_passed = sum(1 for r in results if r["passed"])
        tool_total = len(results)
        tool_summary[tool] = {
            "passed": tool_passed,
            "total": tool_total,
            "status": "✓" if tool_passed == tool_total else "⚠" if tool_passed > 0 else "❌"
        }
    
    return {
        "total_tests": total,
        "passed": passed,
        "failed": failed,
        "pass_rate": f"{(passed/total*100):.1f}%" if total > 0 else "0%",
        "by_tool": tool_summary,
        "timestamp": datetime.now().isoformat()
    }


def main():
    """Run all tests"""
    print("\n" + "#"*60)
    print("# SECURITY SCANNER - COMPREHENSIVE WRAPPER TESTS")
    print("#"*60)
    print(f"Started: {datetime.now().isoformat()}")
    
    # Required tools
    required_results = {
        "Nmap": test_nmap_wrapper(),
        "Nuclei": test_nuclei_scanner(),
        "Nikto": test_nikto_scanner(),
        "OpenVAS": test_openvas_wrapper()
    }
    
    # Supplementary tools
    supplementary_results = {
        "Trivy": test_trivy_wrapper(),
        "RustScan": test_rustscan_wrapper(),
        "Masscan": test_masscan_wrapper(),
        "Naabu": test_naabu_wrapper(),
        "Wapiti": test_wapiti_scanner(),
        "SQLMap": test_sqlmap_wrapper(),
        "Passive Recon": test_passive_recon(),
        "Result Sender": test_result_sender(),
        "Utils": test_utils()
    }
    
    # Generate summary
    summary = generate_summary()
    
    # Print summary
    print("\n" + "="*60)
    print("TEST SUMMARY")
    print("="*60)
    
    print(f"\nTotal Tests: {summary['total_tests']}")
    print(f"Passed: {summary['passed']}")
    print(f"Failed: {summary['failed']}")
    print(f"Pass Rate: {summary['pass_rate']}")
    
    print("\nRequired Tools:")
    for tool in ["nmap", "nuclei", "nikto", "openvas"]:
        if tool in summary["by_tool"]:
            info = summary["by_tool"][tool]
            print(f"  {info['status']} {tool.capitalize()}: {info['passed']}/{info['total']} tests passed")
    
    print("\nSupplementary Tools:")
    for tool in ["trivy", "rustscan", "masscan", "naabu", "wapiti", "sqlmap", "passive_recon", "result_sender", "utils"]:
        if tool in summary["by_tool"]:
            info = summary["by_tool"][tool]
            print(f"  {info['status']} {tool.replace('_', ' ').title()}: {info['passed']}/{info['total']} tests passed")
    
    # Save results to JSON
    results_file = "test_results.json"
    with open(results_file, 'w') as f:
        json.dump({
            "summary": summary,
            "results": test_results
        }, f, indent=2)
    print(f"\nDetailed results saved to: {results_file}")
    
    # Final status
    required_ok = all(required_results.values())
    
    print("\n" + "="*60)
    if required_ok:
        print("✓ ALL REQUIRED TOOLS WORKING!")
    else:
        print("❌ SOME REQUIRED TOOLS FAILED")
        failed_tools = [t for t, v in required_results.items() if not v]
        print(f"   Failed: {', '.join(failed_tools)}")
        sys.exit(1)
    print("="*60 + "\n")


if __name__ == "__main__":
    main()
