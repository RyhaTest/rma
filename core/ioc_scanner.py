"""
IOC Scanner Module
Scans files and hashes against threat intelligence sources
including VirusTotal, ThreatFox, and other IOC databases.
"""

import os
import requests
import hashlib
import time
import logging
from typing import Dict, Any, Optional, List
from pathlib import Path

logger = logging.getLogger(__name__)

class IOCScanner:
    def __init__(self, config):
        self.config = config
        self.vt_api_key = os.getenv("VIRUSTOTAL_API_KEY", "")
        self.vt_base_url = "https://www.virustotal.com/vtapi/v2"
        self.session = requests.Session()
        
        # Set up session headers
        self.session.headers.update({
            'User-Agent': 'Ryha-Malware-Analyzer/1.0'
        })
    
    def scan(self, target: str) -> Dict[str, Any]:
        """Scan file or hash against multiple IOC sources"""
        results = {}
        
        # Determine if target is file path or hash
        if os.path.exists(target):
            file_hash = self._calculate_file_hash(target)
            target_type = "file"
        else:
            file_hash = target
            target_type = "hash"
        
        results['target'] = target
        results['target_type'] = target_type
        results['hash'] = file_hash
        
        # VirusTotal scan
        if self.vt_api_key:
            results['virustotal'] = self._scan_virustotal(file_hash)
        else:
            results['virustotal'] = {'error': 'No API key provided'}
        
        # ThreatFox scan
        results['threatfox'] = self._scan_threatfox(file_hash)
        
        # AbuseIPDB scan (for IPs found in file)
        if target_type == "file":
            results['abuseipdb'] = self._scan_abuseipdb_from_file(target)
        
        # Local IOC database scan
        results['local_iocs'] = self._scan_local_iocs(file_hash)
        
        return results
    
    def _calculate_file_hash(self, file_path: str) -> str:
        """Calculate SHA256 hash of file"""
        try:
            with open(file_path, 'rb') as f:
                return hashlib.sha256(f.read()).hexdigest()
        except Exception as e:
            logger.error(f"Failed to calculate hash: {e}")
            return ""
    
    def _scan_virustotal(self, file_hash: str) -> Dict[str, Any]:
        """Scan hash with VirusTotal API"""
        if not self.vt_api_key:
            return {'error': 'No VirusTotal API key provided'}
        
        try:
            # Check if hash exists in VT
            url = f"{self.vt_base_url}/file/report"
            params = {
                'apikey': self.vt_api_key,
                'resource': file_hash
            }
            
            response = self.session.get(url, params=params)
            
            if response.status_code == 200:
                data = response.json()
                
                if data['response_code'] == 1:
                    # File found in VT
                    result = {
                        'found': True,
                        'scan_date': data.get('scan_date'),
                        'positives': data.get('positives', 0),
                        'total': data.get('total', 0),
                        'detection_ratio': f"{data.get('positives', 0)}/{data.get('total', 0)}",
                        'permalink': data.get('permalink'),
                        'scans': {}
                    }
                    
                    # Extract top detections
                    if 'scans' in data:
                        scans = data['scans']
                        for av_name, scan_result in list(scans.items())[:10]:  # Top 10
                            if scan_result.get('detected'):
                                result['scans'][av_name] = {
                                    'result': scan_result.get('result'),
                                    'version': scan_result.get('version'),
                                    'update': scan_result.get('update')
                                }
                    
                    return result
                else:
                    return {'found': False, 'message': 'File not found in VirusTotal database'}
            else:
                return {'error': f'API request failed: {response.status_code}'}
                
        except Exception as e:
            logger.error(f"VirusTotal scan failed: {e}")
            return {'error': str(e)}
    
    def _scan_threatfox(self, file_hash: str) -> Dict[str, Any]:
        """Scan hash with ThreatFox API"""
        try:
            url = "https://threatfox-api.abuse.ch/api/v1/"
            data = {
                "query": "search_hash",
                "hash": file_hash
            }
            
            response = self.session.post(url, json=data)
            
            if response.status_code == 200:
                result_data = response.json()
                
                if result_data.get('query_status') == 'ok':
                    return {
                        'found': True,
                        'data': result_data.get('data', [])
                    }
                else:
                    return {'found': False, 'message': 'Hash not found in ThreatFox'}
            else:
                return {'error': f'ThreatFox API request failed: {response.status_code}'}
                
        except Exception as e:
            logger.error(f"ThreatFox scan failed: {e}")
            return {'error': str(e)}
    
    def _scan_abuseipdb_from_file(self, file_path: str) -> Dict[str, Any]:
        """Extract IPs from file and scan with AbuseIPDB"""
        # This is a simplified implementation
        # In a full version, this would extract IPs from the file and scan them
        return {'message': 'AbuseIPDB scanning not implemented in MVP'}
    
    def _scan_local_iocs(self, file_hash: str) -> Dict[str, Any]:
        """Scan against local IOC database"""
        # This would check against local threat intelligence feeds
        # For MVP, return placeholder
        return {'message': 'Local IOC database not implemented in MVP'}
    
    def upload_to_virustotal(self, file_path: str) -> Dict[str, Any]:
        """Upload file to VirusTotal for analysis"""
        if not self.vt_api_key:
            return {'error': 'No VirusTotal API key provided'}
        
        if not os.path.exists(file_path):
            return {'error': 'File not found'}
        
        try:
            # Check file size (VT has 32MB limit for public API)
            file_size = os.path.getsize(file_path)
            if file_size > 32 * 1024 * 1024:
                return {'error': 'File too large for VirusTotal upload (>32MB)'}
            
            url = f"{self.vt_base_url}/file/scan"
            
            with open(file_path, 'rb') as f:
                files = {'file': (os.path.basename(file_path), f)}
                data = {'apikey': self.vt_api_key}
                
                response = self.session.post(url, files=files, data=data)
            
            if response.status_code == 200:
                result_data = response.json()
                return {
                    'success': True,
                    'scan_id': result_data.get('scan_id'),
                    'permalink': result_data.get('permalink'),
                    'resource': result_data.get('resource'),
                    'response_code': result_data.get('response_code')
                }
            else:
                return {'error': f'Upload failed: {response.status_code}'}
                
        except Exception as e:
            logger.error(f"VirusTotal upload failed: {e}")
            return {'error': str(e)}
    
    def get_virustotal_report(self, scan_id: str) -> Dict[str, Any]:
        """Get VirusTotal scan report by scan ID"""
        if not self.vt_api_key:
            return {'error': 'No VirusTotal API key provided'}
        
        try:
            url = f"{self.vt_base_url}/file/report"
            params = {
                'apikey': self.vt_api_key,
                'resource': scan_id
            }
            
            response = self.session.get(url, params=params)
            
            if response.status_code == 200:
                return response.json()
            else:
                return {'error': f'Failed to get report: {response.status_code}'}
                
        except Exception as e:
            logger.error(f"Failed to get VirusTotal report: {e}")
            return {'error': str(e)}
