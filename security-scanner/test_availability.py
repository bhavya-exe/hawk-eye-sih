#!/usr/bin/env python3
"""
Tool Availability Test - Check which security tools are installed
No actual scanning - just checks if tools are available in PATH
"""

import sys
import os
import subprocess

# Add current directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def check_command(cmd: str, args: list = None) -> bool:
    """Check if a command is available"""
    try:
        full_cmd = [cmd] + (args or ["--version"])
        result = subprocess.run(
            full_cmd,
            capture_output=True,
            text=True,
            timeout=10
        )
        return result.returncode == 0 or cmd.lower() in result.stdout.lower() or cmd.lower() in result.stderr.lower()
    except Exception:
        return False


def test_tool_availability():
    """Test availability of all security tools"""
    print("\n" + "="*60)
    print("SECURITY SCANNER - TOOL AVAILABILITY CHECK")
    print("="*60)
    
    tools = {
        # Required tools
        "nmap": {"cmd": "nmap", "args": ["--version"], "required": True},
        "nuclei": {"cmd": "nuclei", "args": ["-version"], "required": True},
        "nikto": {"cmd": "nikto", "args": ["-Version"], "required": True},
        
        # Supplementary tools
        "rustscan": {"cmd": "rustscan", "args": ["--version"], "required": False},
        "masscan": {"cmd": "masscan", "args": ["--version"], "required": False},
        "naabu": {"cmd": "naabu", "args": ["-version"], "required": False},
        "sqlmap": {"cmd": "sqlmap", "args": ["--version"], "required": False},
        "trivy": {"cmd": "trivy", "args": ["--version"], "required": False},
        "wapiti": {"cmd": "wapiti", "args": ["--version"], "required": False},
        "subfinder": {"cmd": "subfinder", "args": ["-version"], "required": False},
        "httpx": {"cmd": "httpx", "args": ["-version"], "required": False},
        "amass": {"cmd": "amass", "args": ["version"], "required": False},
    }
    
    results = {}
    
    print("\nRequired Tools:")
    print("-" * 40)
    for name, config in tools.items():
        if config["required"]:
            available = check_command(config["cmd"], config["args"])
            results[name] = available
            status = "✓" if available else "❌"
            print(f"  {status} {name}")
    
    print("\nSupplementary Tools:")
    print("-" * 40)
    for name, config in tools.items():
        if not config["required"]:
            available = check_command(config["cmd"], config["args"])
            results[name] = available
            status = "✓" if available else "○"
            print(f"  {status} {name}")
    
    # Check wrapper classes
    print("\nWrapper Classes:")
    print("-" * 40)
    
    wrapper_tests = [
        ("NmapWrapper", "nmap_wrapper", "NmapWrapper"),
        ("NucleiScanner", "nuclei_scanner", "NucleiScanner"),
        ("NiktoScanner", "nikto_scanner", "NiktoScanner"),
        ("OpenVASScanner", "openvas_wrapper_simple", "OpenVASScanner"),
        ("TrivyScanner", "trivy_wrapper", "TrivyScanner"),
        ("RustScanWrapper", "rustscan_wrapper", "RustScanWrapper"),
        ("MasscanWrapper", "masscan_wrapper", "MasscanWrapper"),
        ("NaabuWrapper", "naabu_wrapper", "NaabuWrapper"),
        ("WapitiScanner", "wapiti_scanner", "WapitiScanner"),
        ("SQLMapWrapper", "sqlmap_wrapper", "SQLMapWrapper"),
        ("PassiveReconEngine", "passive_recon_v2", "PassiveReconEngine"),
    ]
    
    for name, module, class_name in wrapper_tests:
        try:
            mod = __import__(module)
            cls = getattr(mod, class_name)
            instance = cls() if class_name != "PassiveReconEngine" else cls("example.com")
            
            # Check is_available method if exists
            if hasattr(instance, 'is_available'):
                available = instance.is_available()
                status = "✓" if available else "○"
                print(f"  {status} {name}.is_available() = {available}")
            else:
                print(f"  ✓ {name} (no availability check)")
        except Exception as e:
            print(f"  ❌ {name}: {e}")
    
    # Summary
    required_ok = all(results.get(t, False) for t, c in tools.items() if c["required"])
    supplementary_count = sum(1 for t, c in tools.items() if not c["required"] and results.get(t, False))
    supplementary_total = sum(1 for t, c in tools.items() if not c["required"])
    
    print("\n" + "="*60)
    print("SUMMARY")
    print("="*60)
    print(f"Required tools: {'All available ✓' if required_ok else 'Some missing ❌'}")
    print(f"Supplementary tools: {supplementary_count}/{supplementary_total} available")
    
    if required_ok:
        print("\n✓ System ready for scanning!")
        return 0
    else:
        print("\n❌ Install missing required tools before scanning")
        return 1


if __name__ == "__main__":
    sys.exit(test_tool_availability())
