#!/bin/bash
#
# Rebuild and Test Security Scanner Docker Image
# Run this after making changes to the scanner wrappers
#

set -e

echo "=============================================="
echo "SECURITY SCANNER - REBUILD AND TEST"
echo "=============================================="

# Build the Docker image
echo ""
echo "[1/4] Building Docker image..."
docker build -t security-scanner:latest .

# Run import tests
echo ""
echo "[2/4] Running import tests..."
docker run --rm security-scanner:latest python3 /scanner/test_imports.py

# Run availability tests
echo ""
echo "[3/4] Running tool availability tests..."
docker run --rm security-scanner:latest python3 /scanner/test_availability.py

# Run full test suite
echo ""
echo "[4/4] Running full test suite..."
docker run --rm security-scanner:latest python3 /scanner/test_tools.py

echo ""
echo "=============================================="
echo "BUILD AND TEST COMPLETE!"
echo "=============================================="
