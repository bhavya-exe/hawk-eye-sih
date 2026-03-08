# Smart Tool Recommendations Guide

## What Tools Are Recommended Based on Your Input?

The system automatically analyzes your input and recommends the best tools. Here's what you'll get:

---

## 🌐 IP Address (e.g., `192.168.1.1`, `8.8.8.8`)

**Scan Strategy:** Network Host Assessment  
**Estimated Time:** 3-8 minutes

### Recommended Tools:
| Tool | Priority | Purpose | Time |
|------|----------|---------|------|
| **Nmap** | ✅ Required | Port & service detection with OS fingerprinting | 1-2 min |
| **RustScan** | ⭐ Recommended | Ultra-fast port discovery (65535 ports in 3 sec) | 3 sec |
| **Naabu** | ⭐ Recommended | Fast port scanner with JSON output | 30 sec |
| **Nuclei** | ⭐ Recommended | Scan web services for 5000+ CVEs | 2-3 min |
| **OpenVAS** | ⭐ Recommended (if internal) | Enterprise vulnerability scanner (50,000+ tests) | 5-10 min |

### Why These Tools?
- **Network-focused:** IP addresses are infrastructure targets, so network scanning tools are prioritized
- **RustScan + Nmap combo:** RustScan finds ports fast, Nmap provides detailed service info
- **Nuclei:** Scans any web services found on open ports
- **OpenVAS:** For internal IPs (192.168.x.x, 10.x.x.x), provides deep vulnerability assessment

### Tips:
- 💡 RustScan + Nmap combination provides fastest and most thorough port scanning
- 💡 Nmap will detect OS and service versions automatically
- 💡 Internal IP detected? OpenVAS provides comprehensive internal network scanning

---

## 🌍 Domain/URL (e.g., `example.com`, `https://example.com`)

**Scan Strategy:** Web Application Security Assessment  
**Estimated Time:** 5-10 minutes

### Recommended Tools:
| Tool | Priority | Purpose | Time |
|------|----------|---------|------|
| **Nmap** | ✅ Required | Discover open ports and services | 30 sec |
| **Nuclei** | ✅ Required | Scan for 5000+ CVEs and web vulnerabilities | 2-3 min |
| **Nikto** | ✅ Required | Check for web server misconfigurations | 1-2 min |
| **SQLMap** | ⭐ Recommended (if has params) | Test URL parameters for SQL injection | 1-2 min |

### Why These Tools?
- **Web-focused:** URLs are web applications, so web vulnerability scanners are prioritized
- **SQLMap:** Only recommended if URL has query parameters (e.g., `?id=1`)
- **Comprehensive coverage:** Nuclei (CVEs) + Nikto (misconfigs) + SQLMap (SQLi)

### Tips:
- 💡 Nuclei has 5000+ templates for comprehensive CVE detection
- 💡 API endpoints may have authentication - consider testing with tokens

---

## 📦 Container Image (e.g., `nginx:latest`, `redis:alpine`)

**Scan Strategy:** Container Security Assessment  
**Estimated Time:** 1-3 minutes

### Recommended Tools:
| Tool | Priority | Purpose | Time |
|------|----------|---------|------|
| **Trivy** | ✅ Required | Scan container for vulnerabilities, misconfigs, secrets | 30-60 sec |

### Why These Tools?
- **Container-specific:** Trivy is the best tool for Docker/container scanning
- **SBOM generation:** Trivy also generates Software Bill of Materials
- **Fast:** Container scans are quick compared to network scans

### Tips:
- 💡 Trivy also generates SBOM (Software Bill of Materials)
- 💡 Consider scanning base images separately

---

## 🔍 IP Range (e.g., `192.168.1.0/24`)

**Scan Strategy:** Network Range Assessment  
**Estimated Time:** 10-30 minutes

### Recommended Tools:
| Tool | Priority | Purpose | Time |
|------|----------|---------|------|
| **Masscan** | ✅ Required | Optimized for large IP ranges at high speed | 2-5 min |
| **Nmap** | ✅ Required | Detailed service detection on discovered hosts | 5-15 min |
| **Naabu** | ⭐ Optional | Clean JSON output for automation | 2-5 min |
| **OpenVAS** | ⭐ Recommended (if internal) | Enterprise vulnerability scanner | 15-30 min |

### Why These Tools?
- **Scale-optimized:** Masscan can scan entire networks quickly
- **Masscan → Nmap pipeline:** Masscan finds hosts, Nmap provides details
- **OpenVAS:** For internal ranges, provides comprehensive vulnerability assessment

### Tips:
- ⚠️ Large IP ranges may take significant time to scan
- 💡 Masscan is 100x faster than Nmap for large ranges

---

## 🏠 Internal Network (e.g., `192.168.1.1`, `10.0.0.1`, `localhost`)

**Scan Strategy:** Internal Network Assessment  
**Estimated Time:** 10-20 minutes

### Recommended Tools:
| Tool | Priority | Purpose | Time |
|------|----------|---------|------|
| **Nmap** | ✅ Required | Comprehensive internal network scanning with OS detection | 1-2 min |
| **OpenVAS** | ✅ Required | Enterprise vulnerability scanner (50,000+ tests) | 5-15 min |
| **RustScan** | ⭐ Recommended | Fast port discovery before detailed Nmap scan | 3 sec |
| **Nuclei** | ⭐ Recommended | Scan web services for 5000+ CVEs | 2-3 min |
| **Trivy** | ⭐ Recommended | Scan local containers and filesystems | 30 sec |

### Why These Tools?
- **Internal-focused:** OpenVAS is designed for internal network scanning
- **Comprehensive:** Covers network, web, and container vulnerabilities
- **Authenticated scanning:** Internal targets allow deeper analysis

### Tips:
- 💡 OpenVAS provides the most comprehensive internal network scanning
- 💡 Internal targets allow authenticated scanning for deeper analysis
- 💡 Consider running RustScan first for fast port discovery

---

## 🔗 API Endpoint (e.g., `https://api.example.com/v1/users`)

**Scan Strategy:** API Security Assessment  
**Estimated Time:** 5-10 minutes

### Recommended Tools:
| Tool | Priority | Purpose | Time |
|------|----------|---------|------|
| **Nmap** | ✅ Required | Discover open ports and services | 30 sec |
| **Nuclei** | ✅ Required | Scan for API vulnerabilities and CVEs | 2-3 min |
| **Nikto** | ✅ Required | Check for server misconfigurations | 1-2 min |
| **SQLMap** | ⭐ Recommended | Test API parameters for SQL injection | 1-2 min |

### Why These Tools?
- **API-focused:** Same as web scanning but with API-specific considerations
- **SQLMap:** Tests API parameters for injection vulnerabilities
- **Nuclei:** Has templates specifically for API vulnerabilities

### Tips:
- 💡 API endpoints may have authentication - consider testing with tokens
- 💡 Check for GraphQL endpoints with Nuclei

---

## 🌐 Subdomain (e.g., `api.example.com`, `staging.example.com`)

**Scan Strategy:** Domain Security Assessment  
**Estimated Time:** 8-15 minutes

### Recommended Tools:
| Tool | Priority | Purpose | Time |
|------|----------|---------|------|
| **Subfinder** | ⭐ Recommended | Discover subdomains passively (no target contact) | 30 sec |
| **Nmap** | ✅ Required | Comprehensive port scan with service detection | 30 sec |
| **Nuclei** | ✅ Required | Scan for known vulnerabilities and CVEs | 2-3 min |
| **Nikto** | ✅ Required | Web server security checks | 1-2 min |

### Why These Tools?
- **Recon + Active:** Subfinder discovers more attack surface, then active scanning
- **Comprehensive:** Covers both reconnaissance and vulnerability scanning

### Tips:
- 💡 Subfinder will discover additional attack surface
- 💡 Passive reconnaissance doesn't touch the target

---

## 📊 Tool Selection Matrix

| Input Type | Network Tools | Web Tools | System Tools | Recon Tools |
|------------|---------------|-----------|--------------|-------------|
| **IP Address** | Nmap ✅, RustScan ⭐, Naabu ⭐ | Nuclei ⭐ | OpenVAS ⭐ (internal) | - |
| **Domain/URL** | Nmap ✅ | Nuclei ✅, Nikto ✅, SQLMap ⭐ | - | - |
| **Container** | - | - | Trivy ✅ | - |
| **IP Range** | Masscan ✅, Nmap ✅, Naabu ⭐ | - | OpenVAS ⭐ (internal) | - |
| **Internal** | Nmap ✅, RustScan ⭐ | Nuclei ⭐, Nikto ⭐ | OpenVAS ✅, Trivy ⭐ | - |
| **Subdomain** | Nmap ✅ | Nuclei ✅, Nikto ✅ | - | Subfinder ⭐ |

**Legend:**
- ✅ Required - Always recommended
- ⭐ Recommended - Highly suggested
- ⚪ Optional - Use if needed

---

## 🎯 Quick Decision Guide

### "I want to scan..."

**A website** → Use: Nmap + Nuclei + Nikto + SQLMap (if has params)

**A server IP** → Use: Nmap + RustScan + Naabu + Nuclei

**An internal network** → Use: Nmap + OpenVAS + RustScan + Nuclei + Trivy

**A Docker image** → Use: Trivy

**A large IP range** → Use: Masscan + Nmap + OpenVAS (if internal)

**An API** → Use: Nmap + Nuclei + SQLMap

**A domain (recon)** → Use: Subfinder + Nmap + Nuclei + Nikto

---

## 🚀 How It Works

1. **You enter a target** (IP, URL, domain, container, etc.)
2. **System analyzes input type** using smart detection
3. **Recommends best tools** based on target characteristics
4. **Auto-selects tools** in the UI (you can modify)
5. **Runs scan** with optimal tool combination
6. **Shows results** categorized by tool type

---

## 💡 Pro Tips

### For Best Results:
1. **Use full URLs** for web targets: `https://example.com` instead of `example.com`
2. **Include ports** if known: `192.168.1.1:8080`
3. **Use CIDR notation** for ranges: `192.168.1.0/24`
4. **Specify image tags** for containers: `nginx:latest` not just `nginx`

### Tool Combinations:
- **Fast + Thorough:** RustScan → Nmap → Nuclei
- **Large Scale:** Masscan → Nmap → OpenVAS
- **Web App:** Nmap → Nuclei → Nikto → SQLMap
- **Internal Network:** Nmap → OpenVAS → Trivy
- **Recon:** Subfinder → Httpx → Nmap → Nuclei

### Time Optimization:
- **Quick scan (2-3 min):** Nmap + Nuclei
- **Standard scan (5-10 min):** Nmap + Nuclei + Nikto
- **Deep scan (15-30 min):** Nmap + Nuclei + Nikto + OpenVAS + SQLMap
- **Full scan (30+ min):** All tools enabled

---

## 🔧 Customization

You can always override the recommendations:
1. System suggests tools based on input
2. You can add/remove tools in the UI
3. Adjust scan intensity (light/normal/aggressive)
4. Configure tool-specific options

The smart recommendations are a starting point - you have full control!
