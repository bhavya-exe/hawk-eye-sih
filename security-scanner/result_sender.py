#!/usr/bin/env python3
"""
Result Sender - Sends scan results to the vulnerability scanner API

This module provides a unified way for all Python scanners to send their
results to the Next.js API for storage and processing.

Usage:
    from result_sender import ResultSender
    
    sender = ResultSender(api_url="http://localhost:3000")
    sender.send_result(
        scan_id="scan-123",
        tool="nikto",
        target="example.com",
        raw_output=scan_results,
        success=True,
        duration=120.5
    )
"""

import os
import json
import logging
import requests
from datetime import datetime
from typing import Any, Dict, Optional, Union, Callable
from pathlib import Path

logger = logging.getLogger(__name__)

# AI Pipeline integration
AI_API_URL = os.environ.get('AI_API_URL', 'http://localhost:8081')
AI_AUTO_SUMMARY = os.environ.get('AI_AUTO_SUMMARY', 'true').lower() == 'true'


class ResultSender:
    """
    Sends scan results to the vulnerability scanner API.
    
    The API stores:
    - Raw output in MongoDB (audit trail)
    - Normalized vulnerabilities in PostgreSQL
    - Searchable index in Elasticsearch
    
    Also triggers AI auto-summary when scans complete.
    """
    
    def __init__(
        self,
        api_url: Optional[str] = None,
        timeout: int = 60,
        retry_count: int = 3,
        fallback_dir: Optional[str] = None,
        ai_api_url: Optional[str] = None,
        enable_ai_summary: bool = True,
        on_summary_ready: Optional[Callable] = None
    ):
        """
        Initialize the result sender.
        
        Args:
            api_url: Base URL of the vulnerability scanner API
            timeout: Request timeout in seconds
            retry_count: Number of retries on failure
            fallback_dir: Directory to save results if API is unavailable
            ai_api_url: URL for AI API (auto-summary)
            enable_ai_summary: Enable automatic AI summaries
            on_summary_ready: Callback when AI summary is ready
        """
        self.api_url = api_url or os.environ.get('SCANNER_API_URL', 'http://localhost:3000')
        self.endpoint = f"{self.api_url}/api/tool-results"
        self.timeout = timeout
        self.retry_count = retry_count
        
        # AI integration
        self.ai_api_url = ai_api_url or AI_API_URL
        self.enable_ai_summary = enable_ai_summary and AI_AUTO_SUMMARY
        self.on_summary_ready = on_summary_ready
        
        # Fallback directory for when API is unavailable
        if fallback_dir:
            self.fallback_dir = Path(fallback_dir)
        else:
            base = "/scanner/results" if os.path.exists('/.dockerenv') else "./results"
            self.fallback_dir = Path(base) / "pending"
        
        self.fallback_dir.mkdir(parents=True, exist_ok=True)
        
        logger.info(f"ResultSender initialized: {self.endpoint}")
        if self.enable_ai_summary:
            logger.info(f"AI auto-summary enabled: {self.ai_api_url}")
    
    def send_result(
        self,
        scan_id: str,
        tool: str,
        target: str,
        raw_output: Any,
        success: bool = True,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        duration: Optional[float] = None,
        exit_code: Optional[int] = None,
        command: Optional[str] = None,
        version: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
        error: Optional[str] = None,
        stderr: Optional[str] = None,
        output_format: str = 'json'
    ) -> Dict[str, Any]:
        """
        Send scan result to the API.
        
        Args:
            scan_id: Unique scan identifier
            tool: Tool name (nmap, nikto, nuclei, etc.)
            target: Scan target (IP, hostname, URL)
            raw_output: Raw tool output (dict, list, or string)
            success: Whether the scan succeeded
            start_time: ISO timestamp when scan started
            end_time: ISO timestamp when scan ended
            duration: Scan duration in seconds
            exit_code: Tool exit code
            command: Command that was executed
            version: Tool version
            options: Tool options/configuration used
            error: Error message if scan failed
            stderr: Standard error output
            output_format: Format of raw_output ('json', 'xml', 'text', 'ndjson')
            
        Returns:
            Dict with API response or fallback status
        """
        now = datetime.now().isoformat()
        
        payload = {
            'scanId': scan_id,
            'tool': tool,
            'target': target,
            'success': success,
            'startTime': start_time or now,
            'endTime': end_time or now,
            'duration': duration or 0,
            'exitCode': exit_code,
            'rawOutput': raw_output,
            'outputFormat': output_format,
            'command': command,
            'version': version,
            'options': options,
            'error': error,
            'stderr': stderr,
        }
        
        # Try to send to API
        for attempt in range(self.retry_count):
            try:
                response = requests.post(
                    self.endpoint,
                    json=payload,
                    timeout=self.timeout,
                    headers={'Content-Type': 'application/json'}
                )
                
                if response.status_code == 200:
                    result = response.json()
                    logger.info(f"[{tool}] Result sent successfully: {result.get('data', {}).get('vulnerabilitiesFound', 0)} vulns")
                    
                    # Trigger AI auto-summary
                    ai_summary = None
                    if self.enable_ai_summary:
                        ai_summary = self._trigger_ai_summary(payload)
                    
                    return {
                        'success': True,
                        'sent_to_api': True,
                        'response': result,
                        'ai_summary': ai_summary
                    }
                else:
                    logger.warning(f"[{tool}] API returned {response.status_code}: {response.text}")
                    
            except requests.exceptions.ConnectionError:
                logger.warning(f"[{tool}] API connection failed (attempt {attempt + 1}/{self.retry_count})")
            except requests.exceptions.Timeout:
                logger.warning(f"[{tool}] API timeout (attempt {attempt + 1}/{self.retry_count})")
            except Exception as e:
                logger.error(f"[{tool}] API error: {e}")
        
        # Fallback: Save to local file
        return self._save_fallback(scan_id, tool, payload)
    
    def _save_fallback(self, scan_id: str, tool: str, payload: Dict) -> Dict[str, Any]:
        """Save result to fallback directory when API is unavailable."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"{tool}_{scan_id}_{timestamp}.json"
        filepath = self.fallback_dir / filename
        
        try:
            with open(filepath, 'w') as f:
                json.dump(payload, f, indent=2, default=str)
            
            logger.info(f"[{tool}] Result saved to fallback: {filepath}")
            return {
                'success': True,
                'sent_to_api': False,
                'fallback_file': str(filepath)
            }
        except Exception as e:
            logger.error(f"[{tool}] Fallback save failed: {e}")
            return {
                'success': False,
                'error': str(e)
            }
    
    def send_from_file(
        self,
        scan_id: str,
        tool: str,
        target: str,
        filepath: Union[str, Path],
        **kwargs
    ) -> Dict[str, Any]:
        """
        Send result from a file.
        
        Args:
            scan_id: Unique scan identifier
            tool: Tool name
            target: Scan target
            filepath: Path to result file
            **kwargs: Additional arguments for send_result
            
        Returns:
            Dict with API response
        """
        filepath = Path(filepath)
        
        if not filepath.exists():
            return {'success': False, 'error': f'File not found: {filepath}'}
        
        # Determine format from extension
        ext = filepath.suffix.lower()
        output_format = {
            '.json': 'json',
            '.xml': 'xml',
            '.txt': 'text',
            '.ndjson': 'ndjson',
        }.get(ext, 'text')
        
        # Read file content
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
        
        # Parse JSON if applicable
        if output_format == 'json':
            try:
                content = json.loads(content)
            except json.JSONDecodeError:
                output_format = 'text'
        elif output_format == 'ndjson':
            # Keep as string, API will parse
            pass
        
        return self.send_result(
            scan_id=scan_id,
            tool=tool,
            target=target,
            raw_output=content,
            output_format=output_format,
            **kwargs
        )
    
    def retry_pending(self) -> Dict[str, Any]:
        """
        Retry sending pending results from fallback directory.
        
        Returns:
            Dict with retry statistics
        """
        pending_files = list(self.fallback_dir.glob("*.json"))
        
        if not pending_files:
            return {'pending': 0, 'sent': 0, 'failed': 0}
        
        sent = 0
        failed = 0
        
        for filepath in pending_files:
            try:
                with open(filepath, 'r') as f:
                    payload = json.load(f)
                
                response = requests.post(
                    self.endpoint,
                    json=payload,
                    timeout=self.timeout,
                    headers={'Content-Type': 'application/json'}
                )
                
                if response.status_code == 200:
                    filepath.unlink()  # Delete file after successful send
                    sent += 1
                    logger.info(f"Sent pending result: {filepath.name}")
                else:
                    failed += 1
                    
            except Exception as e:
                logger.error(f"Failed to retry {filepath.name}: {e}")
                failed += 1
        
        return {
            'pending': len(pending_files),
            'sent': sent,
            'failed': failed
        }
    
    def check_api_health(self) -> bool:
        """Check if the API is available."""
        try:
            response = requests.get(self.endpoint, timeout=5)
            return response.status_code == 200
        except:
            return False
    
    def _trigger_ai_summary(self, scan_result: Dict) -> Optional[Dict]:
        """
        Trigger AI auto-summary for completed scan.
        
        Args:
            scan_result: The scan result payload
            
        Returns:
            AI summary response or None if failed
        """
        try:
            response = requests.post(
                f"{self.ai_api_url}/api/ai/scan-complete",
                json={'scan_result': scan_result},
                timeout=30,
                headers={'Content-Type': 'application/json'}
            )
            
            if response.status_code == 200:
                summary = response.json()
                logger.info(f"[AI] Auto-summary generated for scan {scan_result.get('scanId', 'unknown')}")
                
                # Call callback if set
                if self.on_summary_ready:
                    try:
                        self.on_summary_ready(summary)
                    except Exception as e:
                        logger.warning(f"[AI] Summary callback failed: {e}")
                
                return summary
            else:
                logger.warning(f"[AI] Auto-summary failed: {response.status_code}")
                
        except requests.exceptions.ConnectionError:
            logger.debug("[AI] AI API not available for auto-summary")
        except Exception as e:
            logger.warning(f"[AI] Auto-summary error: {e}")
        
        return None
    
    def check_ai_health(self) -> bool:
        """Check if the AI API is available."""
        try:
            response = requests.get(f"{self.ai_api_url}/api/ai/health", timeout=5)
            return response.status_code == 200
        except:
            return False
    
    def get_ai_summary(self, target: Optional[str] = None, date_ref: str = 'today') -> Optional[Dict]:
        """
        Get AI summary for scans.
        
        Args:
            target: Specific target (optional)
            date_ref: Time reference ('today', 'yesterday', etc.)
            
        Returns:
            AI summary or None
        """
        try:
            params = {'date': date_ref}
            if target:
                params['target'] = target
            
            response = requests.get(
                f"{self.ai_api_url}/api/ai/summary",
                params=params,
                timeout=30
            )
            
            if response.status_code == 200:
                return response.json()
                
        except Exception as e:
            logger.warning(f"[AI] Get summary failed: {e}")
        
        return None
    
    def ask_ai(self, query: str) -> Optional[Dict]:
        """
        Ask AI a question about scan results.
        
        Args:
            query: Natural language query
            
        Returns:
            AI response or None
        """
        try:
            response = requests.post(
                f"{self.ai_api_url}/api/ai/query",
                json={'query': query, 'format': 'text'},
                timeout=60,
                headers={'Content-Type': 'application/json'}
            )
            
            if response.status_code == 200:
                return response.json()
                
        except Exception as e:
            logger.warning(f"[AI] Query failed: {e}")
        
        return None


# Global instance for convenience
_default_sender: Optional[ResultSender] = None


def get_sender() -> ResultSender:
    """Get or create the default ResultSender instance."""
    global _default_sender
    if _default_sender is None:
        _default_sender = ResultSender()
    return _default_sender


def send_result(
    scan_id: str,
    tool: str,
    target: str,
    raw_output: Any,
    **kwargs
) -> Dict[str, Any]:
    """
    Convenience function to send a result using the default sender.
    
    Args:
        scan_id: Unique scan identifier
        tool: Tool name
        target: Scan target
        raw_output: Raw tool output
        **kwargs: Additional arguments
        
    Returns:
        Dict with API response
    """
    return get_sender().send_result(
        scan_id=scan_id,
        tool=tool,
        target=target,
        raw_output=raw_output,
        **kwargs
    )


# Example usage
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    
    sender = ResultSender()
    
    # Check API health
    if sender.check_api_health():
        print("✓ API is available")
    else:
        print("✗ API is not available (results will be saved locally)")
    
    # Example: Send a test result
    test_result = {
        "host": "example.com",
        "vulnerabilities": [
            {
                "id": "test-001",
                "title": "Test Vulnerability",
                "severity": "medium",
                "description": "This is a test"
            }
        ]
    }
    
    response = sender.send_result(
        scan_id="test-scan-001",
        tool="test",
        target="example.com",
        raw_output=test_result,
        success=True,
        duration=1.5
    )
    
    print(f"Result: {json.dumps(response, indent=2)}")
