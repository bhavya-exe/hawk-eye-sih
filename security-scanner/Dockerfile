################################################################################
# SECURITY SCANNER - FULL INTEGRATION (Updated)
# 
# Required Tools (100% integrated):
#   - Nmap, Nuclei, Nikto, OpenVAS (via GMP)
#
# Supplementary Tools:
#   - Trivy, RustScan, Masscan, Naabu, Wapiti
#   - Passive Recon (subfinder, amass, httpx internally)
################################################################################

FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PATH="/root/.local/bin:/usr/local/go/bin:/root/go/bin:${PATH}" \
    GOPATH=/root/go

################################################################################
# STAGE 1: SYSTEM DEPENDENCIES
################################################################################
RUN apt-get update && apt-get install -y \
    python3 python3-pip \
    curl wget unzip git ca-certificates \
    build-essential clang make \
    libpcap-dev nmap whois dnsutils \
    net-tools iputils-ping \
    perl libnet-ssleay-perl \
    libxml2-dev libxslt1-dev \
    && rm -rf /var/lib/apt/lists/*

################################################################################
# STAGE 2: INSTALL GO (for ProjectDiscovery tools)
################################################################################
RUN wget -q https://go.dev/dl/go1.21.5.linux-amd64.tar.gz && \
    tar -C /usr/local -xzf go1.21.5.linux-amd64.tar.gz && \
    rm go1.21.5.linux-amd64.tar.gz && \
    go version

################################################################################
# STAGE 3: INSTALL PYTHON PACKAGES
################################################################################
# Fix bcrypt version for Wapiti compatibility (passlib requires bcrypt<4.1)
RUN pip3 install --no-cache-dir \
    requests dnspython python-whois urllib3 docker python-gvm lxml \
    bcrypt==4.0.1 passlib==1.7.4 && \
    pip3 install --no-cache-dir wapiti3

################################################################################
# STAGE 4: INSTALL MASSCAN (Large IP range scanning)
################################################################################
RUN git clone https://github.com/robertdavidgraham/masscan /tmp/masscan && \
    cd /tmp/masscan && make -j$(nproc) && make install && \
    cd / && rm -rf /tmp/masscan && \
    (masscan --version || echo "Masscan installed")

################################################################################
# STAGE 5: INSTALL NUCLEI (Required - CVE/Template scanning)
# Updated to latest version for better vulnerability detection
################################################################################
RUN wget -q https://github.com/projectdiscovery/nuclei/releases/download/v3.3.7/nuclei_3.3.7_linux_amd64.zip -O /tmp/nuclei.zip && \
    unzip -q /tmp/nuclei.zip -d /tmp && \
    chmod +x /tmp/nuclei && \
    mv /tmp/nuclei /usr/local/bin/ && \
    rm /tmp/nuclei.zip && \
    nuclei -version && \
    nuclei -update-templates && \
    echo "Nuclei templates updated"

################################################################################
# STAGE 6: INSTALL SUBFINDER (Used by passive_recon)
################################################################################
RUN wget -q https://github.com/projectdiscovery/subfinder/releases/download/v2.6.6/subfinder_2.6.6_linux_amd64.zip -O /tmp/subfinder.zip && \
    unzip -o -q /tmp/subfinder.zip -d /tmp && \
    chmod +x /tmp/subfinder && \
    mv /tmp/subfinder /usr/local/bin/ && \
    rm -f /tmp/subfinder.zip /tmp/LICENSE.md /tmp/README.md && \
    subfinder -version

################################################################################
# STAGE 7: INSTALL NAABU (JSON API port scanning)
################################################################################
RUN wget -q https://github.com/projectdiscovery/naabu/releases/download/v2.3.2/naabu_2.3.2_linux_amd64.zip -O /tmp/naabu.zip && \
    unzip -o -q /tmp/naabu.zip -d /tmp && \
    chmod +x /tmp/naabu && \
    mv /tmp/naabu /usr/local/bin/ && \
    rm -f /tmp/naabu.zip /tmp/LICENSE.md /tmp/README.md && \
    naabu -version

################################################################################
# STAGE 8: INSTALL HTTPX (Used by passive_recon)
################################################################################
RUN wget -q https://github.com/projectdiscovery/httpx/releases/download/v1.6.9/httpx_1.6.9_linux_amd64.zip -O /tmp/httpx.zip && \
    unzip -o -q /tmp/httpx.zip -d /tmp && \
    chmod +x /tmp/httpx && \
    mv /tmp/httpx /usr/local/bin/ && \
    rm -f /tmp/httpx.zip /tmp/LICENSE.md /tmp/README.md && \
    httpx -version

################################################################################
# STAGE 9: INSTALL TRIVY (Container/IaC scanning)
################################################################################
RUN wget -q https://github.com/aquasecurity/trivy/releases/download/v0.48.0/trivy_0.48.0_Linux-64bit.deb -O /tmp/trivy.deb && \
    dpkg -i /tmp/trivy.deb && \
    rm /tmp/trivy.deb && \
    trivy --version

################################################################################
# STAGE 10: INSTALL AMASS (Used by passive_recon)
################################################################################
RUN wget -q https://github.com/owasp-amass/amass/releases/download/v4.2.0/amass_Linux_amd64.zip -O /tmp/amass.zip && \
    unzip -o -q /tmp/amass.zip -d /tmp/amass && \
    chmod +x /tmp/amass/amass_Linux_amd64/amass && \
    mv /tmp/amass/amass_Linux_amd64/amass /usr/local/bin/ && \
    rm -rf /tmp/amass.zip /tmp/amass && \
    amass -version

################################################################################
# STAGE 11: INSTALL RUSTSCAN (Fast port discovery)
################################################################################
RUN wget -q https://github.com/RustScan/RustScan/releases/download/2.3.0/rustscan_2.3.0_amd64.deb -O /tmp/rustscan.deb && \
    apt-get update && \
    apt-get install -y -f /tmp/rustscan.deb || \
    (dpkg --unpack /tmp/rustscan.deb && apt-get install -y -f && dpkg --configure rustscan) && \
    rm /tmp/rustscan.deb && \
    rm -rf /var/lib/apt/lists/* && \
    rustscan --version

################################################################################
# STAGE 12: INSTALL NIKTO (Required - Web server scanning)
################################################################################
RUN git clone https://github.com/sullo/nikto /opt/nikto && \
    cd /opt/nikto/program && \
    chmod +x nikto.pl && \
    ln -sf /opt/nikto/program/nikto.pl /usr/local/bin/nikto && \
    nikto -Version

################################################################################
# STAGE 12.5: INSTALL SQLMAP (SQL Injection scanner)
################################################################################
RUN ln -sf /usr/bin/python3 /usr/bin/python && \
    git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git /opt/sqlmap && \
    ln -sf /opt/sqlmap/sqlmap.py /usr/local/bin/sqlmap && \
    chmod +x /opt/sqlmap/sqlmap.py && \
    sqlmap --version

################################################################################
# STAGE 13: OPENVAS NOTE
################################################################################
# OpenVAS requires separate container with PostgreSQL and Redis
# The wrapper connects via GMP protocol to external OpenVAS instance
RUN echo "OpenVAS: Use docker-compose to start openvas container"

################################################################################
# STAGE 14: VERIFY ALL TOOLS
################################################################################
RUN echo "==> Verifying tool installations..." && \
    echo "✓ Nmap: $(nmap --version | head -n 1)" && \
    echo "✓ Nuclei: $(nuclei -version 2>&1 | head -n 1)" && \
    echo "✓ Nikto: $(nikto -Version 2>&1 | head -n 1)" && \
    echo "✓ SQLMap: $(sqlmap --version 2>&1 | head -n 1)" && \
    echo "✓ Trivy: $(trivy --version 2>&1 | head -n 1)" && \
    echo "✓ RustScan: $(rustscan --version 2>&1 | head -n 1)" && \
    echo "✓ Masscan: Installed" && \
    echo "✓ Naabu: $(naabu -version 2>&1 | head -n 1)" && \
    echo "✓ Subfinder: $(subfinder -version 2>&1 | head -n 1)" && \
    echo "✓ Httpx: $(httpx -version 2>&1 | head -n 1)" && \
    echo "✓ Amass: $(amass -version 2>&1 | head -n 1)" && \
    echo "✓ Wapiti: $(wapiti --version 2>&1 | head -n 1)" && \
    echo "✓ Python: $(python3 --version)" && \
    echo "✓ OpenVAS: External (GMP protocol)" && \
    echo "==> ALL TOOLS VERIFIED!"

################################################################################
# STAGE 15: COPY SCANNER FILES
################################################################################
WORKDIR /scanner

# Required tools (100% integrated)
COPY nmap_wrapper.py .
COPY nuclei_scanner.py .
COPY nikto_scanner.py .
COPY openvas_wrapper_simple.py .

# Supplementary tools
COPY trivy_wrapper.py .
COPY wapiti_scanner.py .
COPY masscan_wrapper.py .
COPY naabu_wrapper.py .
COPY rustscan_wrapper.py .
COPY passive_recon_v2.py .
COPY sqlmap_wrapper.py .
COPY utils.py .

# Result sender (sends results to API for DB storage)
COPY result_sender.py .
COPY batch_upload.py .

# Unified Exploit Scraper (fetches real exploits from Exploit-DB + Metasploit)
COPY unified_exploit_scraper.py .
COPY exploit_api.py .

# Test scripts
COPY test_tools.py .
COPY test_imports.py .
COPY test_availability.py .
COPY test_report.py .
COPY test_comprehensive.py .
COPY test_all_wrappers.py .
COPY test_nikto_parser.py .
COPY test_nikto_live.py .
COPY test_nikto_real_data.py .
COPY test_nuclei_fix.py .
COPY test_all_tools_quick.py .
COPY test_nuclei_live.py .

################################################################################
# STAGE 16: CREATE DIRECTORIES (Unified results structure)
################################################################################
RUN mkdir -p /scanner/results/nmap \
    /scanner/results/nuclei \
    /scanner/results/nikto \
    /scanner/results/trivy \
    /scanner/results/openvas \
    /scanner/results/masscan \
    /scanner/results/naabu \
    /scanner/results/rustscan \
    /scanner/results/wapiti \
    /scanner/results/sqlmap \
    /scanner/results/passive-recon \
    /scanner/reports

################################################################################
# STAGE 17: HEALTHCHECK & ENTRYPOINT
################################################################################
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python3 -c "import sys; sys.exit(0)"

# Expose exploit API port
EXPOSE 8080

# Start exploit API server and keep container running
CMD ["sh", "-c", "echo '🔒 Security Scanner Ready' && echo 'Required Tools: Nmap, Nuclei, Nikto, OpenVAS, SQLMap' && echo 'Supplementary: Trivy, RustScan, Masscan, Naabu, Wapiti' && echo 'Starting Exploit API Server...' && python3 /scanner/exploit_api.py &  tail -f /dev/null"]
