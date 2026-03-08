#!/usr/bin/env python3
"""
Security Scanner Test Report Generator
Generates a comprehensive report of all wrapper tests
"""

import sys
import os
import json
from datetime import datetime

# Add current directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def generate_report():
    """Generate comprehensive test report"""
    
    report = {
        "title": "Security Scanner Wrapper Test Report",
        "timestamp": datetime.now().isoformat(),
        "system": {
            "platform": sys.platform,
            "python_version": sys.version
        },
        "modules": {},
        "summary": {
            "total_modules": 0,
            "import_success": 0,
            "import_failed": 0,
            "tools_available": 0,
            "tools_unavailable": 0
        }
    }
    
    # Test all modules
    modules_to_test = [
        ("nmap_wrapper", "NmapWrapper", "Network port scanning"),
        ("nuclei_scanner", "NucleiScanner", "Vulnerability scanning with templates"),
        ("nikto_scanner", "NiktoScanner", "Web server vulnerability scanning"),
        ("openvas_wrapper_simple", "OpenVASScanner", "Enterprise vulnerability scanning"),
        ("trivy_wrapper", "TrivyScanner", "Container/IaC security scanning"),
        ("rustscan_wrapper", "RustScanWrapper", "Fast port discovery"),
        ("masscan_wrapper", "MasscanWrapper", "Large-scale IP range scanning"),
        ("naabu_wrapper", "NaabuWrapper", "Web-focused port scanning"),
        ("wapiti_scanner", "WapitiScanner", "Web application vulnerability scanning"),
        ("sqlmap_wrapper", "SQLMapWrapper", "SQL injection detection"),
        ("passive_recon_v2", "PassiveReconEngine", "Passive reconnaissance"),
        ("result_sender", "ResultSender", "Result API integration"),
        ("utils", None, "Utility functions"),
        ("exploit_api", None, "Exploit database API"),
        ("unified_exploit_scraper", None, "Exploit scraping"),
        ("batch_upload", None, "Batch result upload"),
    ]
    
    print("\n" + "="*70)
    print("SECURITY SCANNER - COMPREHENSIVE TEST REPORT")
    print("="*70)
    print(f"Generated: {report['timestamp']}")
    print(f"Platform: {report['system']['platform']}")
    print(f"Python: {sys.version.split()[0]}")
    print("="*70)
    
    for module_name, class_name, description in modules_to_test:
        report["summary"]["total_modules"] += 1
        
        module_info = {
            "name": module_name,
            "class": class_name,
            "description": description,
            "import_success": False,
            "tool_available": None,
            "features": [],
            "error": None
        }
        
        try:
            # Import module
            module = __import__(module_name)
            module_info["import_success"] = True
            report["summary"]["import_success"] += 1
            
            # Get class if specified
            if class_name:
                cls = getattr(module, class_name)
                
                # Try to instantiate
                if class_name == "PassiveReconEngine":
                    instance = cls("example.com")
                else:
                    instance = cls()
                
                # Check availability
                if hasattr(instance, 'is_available'):
                    try:
                        available = instance.is_available()
                        module_info["tool_available"] = available
                        if available:
                            report["summary"]["tools_available"] += 1
                        else:
                            report["summary"]["tools_unavailable"] += 1
                    except Exception as e:
                        module_info["tool_available"] = False
                        module_info["error"] = str(e)
                        report["summary"]["tools_unavailable"] += 1
                
                # Get features/methods
                methods = [m for m in dir(instance) if not m.startswith('_') and callable(getattr(instance, m))]
                module_info["features"] = methods[:10]  # First 10 methods
            
            print(f"\n✓ {module_name}")
            if class_name:
                print(f"  Class: {class_name}")
            print(f"  Description: {description}")
            if module_info["tool_available"] is not None:
                status = "Available" if module_info["tool_available"] else "Not Available"
                print(f"  Tool Status: {status}")
            if module_info["features"]:
                print(f"  Methods: {', '.join(module_info['features'][:5])}...")
                
        except Exception as e:
            module_info["error"] = str(e)
            report["summary"]["import_failed"] += 1
            print(f"\n❌ {module_name}")
            print(f"  Error: {e}")
        
        report["modules"][module_name] = module_info
    
    # Summary
    print("\n" + "="*70)
    print("SUMMARY")
    print("="*70)
    print(f"Total Modules: {report['summary']['total_modules']}")
    print(f"Import Success: {report['summary']['import_success']}")
    print(f"Import Failed: {report['summary']['import_failed']}")
    print(f"Tools Available: {report['summary']['tools_available']}")
    print(f"Tools Unavailable: {report['summary']['tools_unavailable']}")
    
    # Recommendations
    print("\n" + "-"*70)
    print("RECOMMENDATIONS")
    print("-"*70)
    
    if report["summary"]["import_failed"] > 0:
        print("⚠ Some modules failed to import. Check dependencies.")
        failed = [m for m, info in report["modules"].items() if not info["import_success"]]
        print(f"  Failed: {', '.join(failed)}")
    
    if report["summary"]["tools_unavailable"] > 0:
        print("⚠ Some security tools are not available.")
        print("  Install tools locally or use Docker containers.")
        unavailable = [m for m, info in report["modules"].items() 
                      if info["tool_available"] is False]
        print(f"  Unavailable: {', '.join(unavailable)}")
    
    if report["summary"]["import_success"] == report["summary"]["total_modules"]:
        print("✓ All Python modules are working correctly!")
    
    # Save report
    report_file = "test_report.json"
    with open(report_file, 'w') as f:
        json.dump(report, f, indent=2)
    print(f"\nDetailed report saved to: {report_file}")
    
    print("\n" + "="*70)
    
    return report


if __name__ == "__main__":
    report = generate_report()
    
    # Exit code based on import success
    if report["summary"]["import_failed"] > 0:
        sys.exit(1)
    sys.exit(0)
