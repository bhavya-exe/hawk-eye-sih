# Rebuild and Test Security Scanner Docker Image
# Run this after making changes to the scanner wrappers

Write-Host "=============================================="
Write-Host "SECURITY SCANNER - REBUILD AND TEST"
Write-Host "=============================================="

# Build the Docker image
Write-Host ""
Write-Host "[1/4] Building Docker image..."
docker build -t security-scanner:latest .

if ($LASTEXITCODE -ne 0) {
    Write-Host "ERROR: Docker build failed!"
    exit 1
}

# Run import tests
Write-Host ""
Write-Host "[2/4] Running import tests..."
docker run --rm security-scanner:latest python3 /scanner/test_imports.py

# Run availability tests
Write-Host ""
Write-Host "[3/4] Running tool availability tests..."
docker run --rm security-scanner:latest python3 /scanner/test_availability.py

# Run full test suite (optional - takes longer)
Write-Host ""
Write-Host "[4/4] Running full test suite..."
docker run --rm security-scanner:latest python3 /scanner/test_tools.py

Write-Host ""
Write-Host "=============================================="
Write-Host "BUILD AND TEST COMPLETE!"
Write-Host "=============================================="
