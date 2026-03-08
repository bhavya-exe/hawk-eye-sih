#!/usr/bin/env python3
"""
Batch Upload - Upload existing scan results from the results folder to the API

This script scans the results directory and uploads all existing scan results
to the vulnerability scanner API for storage in the database.

Usage:
    python batch_upload.py                    # Upload all results
    python batch_upload.py --tool nikto       # Upload only nikto results
    python batch_upload.py --scan-id scan-123 # Upload with specific scan ID
    python batch_upload.py --dry-run          # Show what would be uploaded
"""

import os
import sys
import json
import argparse
import logging
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional
import uuid

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from result_sender import ResultSender

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


# Tool directory mapping
TOOL_DIRS = {
    'nmap': 'nmap',
    'nikto': 'nikto',
    'nuclei': 'nuclei',
    'masscan': 'masscan',
    'naabu': 'naabu',
    'rustscan': 'rustscan',
    'trivy': 'trivy',
    'openvas': 'openvas',
    'passive-recon': 'passive-recon',
    'sqlmap': 'sqlmap',
}


def find_result_files(results_dir: Path, tool: Optional[str] = None) -> List[Dict]:
    """
    Find all result files in the results directory.
    
    Args:
        results_dir: Base results directory
        tool: Optional tool name to filter by
        
    Returns:
        List of dicts with file info
    """
    files = []
    
    # Determine which directories to scan
    if tool:
        dirs_to_scan = {tool: TOOL_DIRS.get(tool, tool)}
    else:
        dirs_to_scan = TOOL_DIRS
    
    for tool_name, dir_name in dirs_to_scan.items():
        tool_dir = results_dir / dir_name
        
        if not tool_dir.exists():
            continue
        
        # Find JSON and XML files
        for ext in ['*.json', '*.xml']:
            for filepath in tool_dir.glob(ext):
                # Skip _results.json files (these are processed versions)
                if '_results.json' in filepath.name:
                    continue
                
                files.append({
                    'tool': tool_name,
                    'filepath': filepath,
                    'filename': filepath.name,
                    'size': filepath.stat().st_size,
                    'modified': datetime.fromtimestamp(filepath.stat().st_mtime),
                })
    
    return files


def extract_target_from_result(filepath: Path, tool: str) -> str:
    """Extract target from result file content."""
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
        
        # Try to parse as JSON
        try:
            data = json.loads(content)
            
            # Common target fields
            for field in ['target', 'host', 'ip', 'domain', 'url']:
                if field in data:
                    return str(data[field])
            
            # Nikto format
            if isinstance(data, list) and len(data) > 0:
                if 'host' in data[0]:
                    return data[0]['host']
            
            # Nmap format
            if 'data' in data and 'hosts' in data.get('data', {}):
                hosts = list(data['data']['hosts'].keys())
                if hosts:
                    return hosts[0]
            
        except json.JSONDecodeError:
            pass
        
        # Try to extract from filename
        # Format: tool_target_timestamp.json
        parts = filepath.stem.split('_')
        if len(parts) >= 2:
            return parts[1]
        
    except Exception as e:
        logger.warning(f"Could not extract target from {filepath}: {e}")
    
    return 'unknown'


def load_result_content(filepath: Path) -> tuple:
    """
    Load result file content.
    
    Returns:
        Tuple of (content, format)
    """
    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
        content = f.read()
    
    ext = filepath.suffix.lower()
    
    if ext == '.json':
        try:
            # Check if it's NDJSON (newline-delimited JSON)
            if '\n{' in content:
                return content, 'ndjson'
            return json.loads(content), 'json'
        except json.JSONDecodeError:
            return content, 'text'
    elif ext == '.xml':
        return content, 'xml'
    else:
        return content, 'text'


def upload_results(
    results_dir: Path,
    api_url: str,
    tool: Optional[str] = None,
    scan_id: Optional[str] = None,
    dry_run: bool = False
) -> Dict:
    """
    Upload results to the API.
    
    Args:
        results_dir: Base results directory
        api_url: API base URL
        tool: Optional tool filter
        scan_id: Optional scan ID (generates one if not provided)
        dry_run: If True, don't actually upload
        
    Returns:
        Dict with upload statistics
    """
    sender = ResultSender(api_url=api_url)
    
    # Check API health
    if not dry_run and not sender.check_api_health():
        logger.error("API is not available. Results will be saved locally.")
    
    # Find result files
    files = find_result_files(results_dir, tool)
    
    if not files:
        logger.info("No result files found")
        return {'total': 0, 'uploaded': 0, 'failed': 0}
    
    logger.info(f"Found {len(files)} result files")
    
    # Generate scan ID if not provided
    if not scan_id:
        scan_id = f"batch-{datetime.now().strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:8]}"
    
    stats = {'total': len(files), 'uploaded': 0, 'failed': 0, 'skipped': 0}
    
    for file_info in files:
        filepath = file_info['filepath']
        tool_name = file_info['tool']
        
        logger.info(f"Processing: {filepath.name} ({tool_name})")
        
        if dry_run:
            target = extract_target_from_result(filepath, tool_name)
            logger.info(f"  [DRY RUN] Would upload: tool={tool_name}, target={target}")
            stats['skipped'] += 1
            continue
        
        try:
            # Load content
            content, output_format = load_result_content(filepath)
            
            # Extract target
            target = extract_target_from_result(filepath, tool_name)
            
            # Send to API
            result = sender.send_result(
                scan_id=scan_id,
                tool=tool_name,
                target=target,
                raw_output=content,
                output_format=output_format,
                success=True,
                start_time=file_info['modified'].isoformat(),
                end_time=file_info['modified'].isoformat(),
            )
            
            if result.get('success'):
                stats['uploaded'] += 1
                logger.info(f"  ✓ Uploaded successfully")
            else:
                stats['failed'] += 1
                logger.warning(f"  ✗ Upload failed: {result.get('error')}")
                
        except Exception as e:
            stats['failed'] += 1
            logger.error(f"  ✗ Error: {e}")
    
    return stats


def main():
    parser = argparse.ArgumentParser(
        description='Upload existing scan results to the vulnerability scanner API'
    )
    parser.add_argument(
        '--results-dir',
        type=str,
        default='./results',
        help='Results directory path (default: ./results)'
    )
    parser.add_argument(
        '--api-url',
        type=str,
        default=os.environ.get('SCANNER_API_URL', 'http://localhost:3000'),
        help='API base URL (default: http://localhost:3000)'
    )
    parser.add_argument(
        '--tool',
        type=str,
        choices=list(TOOL_DIRS.keys()),
        help='Upload only results from specific tool'
    )
    parser.add_argument(
        '--scan-id',
        type=str,
        help='Use specific scan ID (generates one if not provided)'
    )
    parser.add_argument(
        '--dry-run',
        action='store_true',
        help='Show what would be uploaded without actually uploading'
    )
    parser.add_argument(
        '--retry-pending',
        action='store_true',
        help='Retry uploading pending results from fallback directory'
    )
    
    args = parser.parse_args()
    
    results_dir = Path(args.results_dir)
    
    # Handle Docker environment
    if os.path.exists('/.dockerenv'):
        results_dir = Path('/scanner/results')
    
    if not results_dir.exists():
        logger.error(f"Results directory not found: {results_dir}")
        sys.exit(1)
    
    # Retry pending uploads
    if args.retry_pending:
        sender = ResultSender(api_url=args.api_url)
        result = sender.retry_pending()
        logger.info(f"Retry results: {result}")
        return
    
    # Upload results
    logger.info(f"Uploading results from: {results_dir}")
    logger.info(f"API URL: {args.api_url}")
    
    if args.dry_run:
        logger.info("DRY RUN MODE - No actual uploads will be performed")
    
    stats = upload_results(
        results_dir=results_dir,
        api_url=args.api_url,
        tool=args.tool,
        scan_id=args.scan_id,
        dry_run=args.dry_run
    )
    
    # Print summary
    print("\n" + "=" * 50)
    print("Upload Summary")
    print("=" * 50)
    print(f"Total files:  {stats['total']}")
    print(f"Uploaded:     {stats['uploaded']}")
    print(f"Failed:       {stats['failed']}")
    if args.dry_run:
        print(f"Skipped:      {stats['skipped']} (dry run)")
    print("=" * 50)


if __name__ == '__main__':
    main()
