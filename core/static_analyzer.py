"""
Static Analysis Module
Performs file analysis without execution including YARA scanning, 
string extraction, hash generation, and file type detection.
"""

import os
import hashlib
import magic
import yara
import re
import subprocess
from pathlib import Path
from typing import Dict, List, Any, Optional
import logging

logger = logging.getLogger(__name__)

class StaticAnalyzer:
    def __init__(self, config):
        self.config = config
        self.yara_rules = self._load_yara_rules()
        
    def _load_yara_rules(self) -> Optional[yara.Rules]:
        """Load YARA rules from data/yara_rules directory"""
        try:
            rules_dir = Path("data/yara_rules")
            if not rules_dir.exists():
                logger.warning("YARA rules directory not found")
                return None
            
            # Compile all .yar files in the directory
            rule_files = list(rules_dir.glob("*.yar"))
            if not rule_files:
                logger.warning("No YARA rule files found")
                return None
            
            # Create a combined rule string
            combined_rules = ""
            for rule_file in rule_files:
                with open(rule_file, 'r', encoding='utf-8') as f:
                    combined_rules += f.read() + "\n"
            
            return yara.compile(source=combined_rules)
        except Exception as e:
            logger.error(f"Failed to load YARA rules: {e}")
            return None
    
    def analyze(self, file_path: str) -> Dict[str, Any]:
        """Perform comprehensive static analysis"""
        results = {
            'file_info': self._get_file_info(file_path),
            'hashes': self._calculate_hashes(file_path),
            'file_type': self._detect_file_type(file_path),
            'strings': self._extract_strings(file_path),
            'yara_matches': self._scan_yara(file_path),
            'pe_analysis': self._analyze_pe_structure(file_path),
            'entropy': self._calculate_entropy(file_path),
            'risk_score': 0
        }
        
        # Calculate risk score based on findings
        results['risk_score'] = self._calculate_risk_score(results)
        results['risk_level'] = self._get_risk_level(results['risk_score'])
        
        return results
    
    def _get_file_info(self, file_path: str) -> Dict[str, Any]:
        """Get basic file information"""
        try:
            stat = os.stat(file_path)
            return {
                'filename': os.path.basename(file_path),
                'size': stat.st_size,
                'created': stat.st_ctime,
                'modified': stat.st_mtime,
                'permissions': oct(stat.st_mode)[-3:]
            }
        except Exception as e:
            logger.error(f"Failed to get file info: {e}")
            return {}
    
    def _calculate_hashes(self, file_path: str) -> Dict[str, str]:
        """Calculate MD5, SHA1, and SHA256 hashes"""
        hashes = {'md5': '', 'sha1': '', 'sha256': ''}
        
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
                hashes['md5'] = hashlib.md5(data).hexdigest()
                hashes['sha1'] = hashlib.sha1(data).hexdigest()
                hashes['sha256'] = hashlib.sha256(data).hexdigest()
        except Exception as e:
            logger.error(f"Failed to calculate hashes: {e}")
            
        return hashes
    
    def _detect_file_type(self, file_path: str) -> Dict[str, str]:
        """Detect file type using python-magic"""
        try:
            mime_type = magic.from_file(file_path, mime=True)
            file_description = magic.from_file(file_path)
            
            # Determine file category
            category = "Unknown"
            if "executable" in file_description.lower() or "pe32" in file_description.lower():
                category = "Executable"
            elif "elf" in file_description.lower():
                category = "ELF"
            elif "script" in file_description.lower() or mime_type.startswith("text/"):
                category = "Script"
            elif "archive" in file_description.lower():
                category = "Archive"
            elif "document" in file_description.lower():
                category = "Document"
                
            return {
                'mime_type': mime_type,
                'description': file_description,
                'category': category
            }
        except Exception as e:
            logger.error(f"Failed to detect file type: {e}")
            return {'mime_type': 'unknown', 'description': 'unknown', 'category': 'Unknown'}
    
    def _extract_strings(self, file_path: str, min_length: int = 4) -> Dict[str, List[str]]:
        """Extract printable strings from file"""
        strings_data = {
            'ascii_strings': [],
            'unicode_strings': [],
            'urls': [],
            'ips': [],
            'domains': [],
            'registry_keys': []
        }
        
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
            
            # Extract ASCII strings
            ascii_pattern = rb'[\x20-\x7E]{' + str(min_length).encode() + rb',}'
            ascii_strings = re.findall(ascii_pattern, data)
            strings_data['ascii_strings'] = [s.decode('ascii', errors='ignore') for s in ascii_strings[:100]]  # Limit to first 100
            
            # Extract Unicode strings (UTF-16LE)
            unicode_pattern = rb'(?:[\x20-\x7E]\x00){' + str(min_length).encode() + rb',}'
            unicode_strings = re.findall(unicode_pattern, data)
            strings_data['unicode_strings'] = [s.decode('utf-16le', errors='ignore') for s in unicode_strings[:50]]
            
            # Look for URLs, IPs, domains, registry keys in ASCII strings
            all_strings = strings_data['ascii_strings'] + [s.replace('\x00', '') for s in strings_data['unicode_strings']]
            
            for string in all_strings:
                # URLs
                if re.match(r'https?://', string, re.IGNORECASE):
                    strings_data['urls'].append(string)
                
                # IP addresses
                if re.match(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', string):
                    strings_data['ips'].append(string)
                
                # Domains (simple pattern)
                if re.match(r'\b[a-z0-9.-]+\.[a-z]{2,}\b', string, re.IGNORECASE):
                    strings_data['domains'].append(string)
                
                # Registry keys
                if 'HKEY_' in string.upper() or '\\Registry\\' in string:
                    strings_data['registry_keys'].append(string)
            
            # Remove duplicates and limit results
            for key in strings_data:
                strings_data[key] = list(set(strings_data[key]))[:20]
                
        except Exception as e:
            logger.error(f"Failed to extract strings: {e}")
            
        return strings_data
    
    def _scan_yara(self, file_path: str) -> List[Dict[str, Any]]:
        """Scan file with YARA rules"""
        if not self.yara_rules:
            return []
        
        try:
            matches = self.yara_rules.match(file_path)
            results = []
            
            for match in matches:
                result = {
                    'rule': match.rule,
                    'namespace': match.namespace or 'default',
                    'tags': list(match.tags) if match.tags else [],
                    'meta': dict(match.meta) if match.meta else {},
                    'strings': []
                }
                
                # Extract string matches
                for string in match.strings:
                    result['strings'].append({
                        'identifier': string.identifier,
                        'instances': len(string.instances),
                        'offset': string.instances[0].offset if string.instances else 0
                    })
                
                results.append(result)
                
            return results
        except Exception as e:
            logger.error(f"YARA scan failed: {e}")
            return []
    
    def _analyze_pe_structure(self, file_path: str) -> Dict[str, Any]:
        """Basic PE structure analysis"""
        pe_info = {
            'is_pe': False,
            'sections': [],
            'imports': [],
            'exports': [],
            'suspicious_sections': []
        }
        
        try:
            # Check if file is PE by looking for MZ header
            with open(file_path, 'rb') as f:
                header = f.read(2)
                if header == b'MZ':
                    pe_info['is_pe'] = True
                    
                    # Try to use pefile if available, otherwise basic analysis
                    try:
                        import pefile
                        pe = pefile.PE(file_path)
                        
                        # Analyze sections
                        for section in pe.sections:
                            section_info = {
                                'name': section.Name.decode('utf-8', errors='ignore').strip('\x00'),
                                'virtual_address': hex(section.VirtualAddress),
                                'size': section.SizeOfRawData,
                                'entropy': section.get_entropy()
                            }
                            pe_info['sections'].append(section_info)
                            
                            # Flag suspicious sections
                            if section.get_entropy() > 7.0:
                                pe_info['suspicious_sections'].append(section_info['name'])
                        
                        # Analyze imports
                        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                            for entry in pe.DIRECTORY_ENTRY_IMPORT[:10]:  # Limit to first 10
                                dll_name = entry.dll.decode('utf-8', errors='ignore')
                                imports = [imp.name.decode('utf-8', errors='ignore') 
                                         for imp in entry.imports[:5] if imp.name]  # First 5 imports per DLL
                                pe_info['imports'].append({
                                    'dll': dll_name,
                                    'functions': imports
                                })
                        
                    except ImportError:
                        # pefile not available, do basic checks
                        logger.warning("pefile library not available for detailed PE analysis")
                        
        except Exception as e:
            logger.error(f"PE analysis failed: {e}")
            
        return pe_info
    
    def _calculate_entropy(self, file_path: str) -> float:
        """Calculate file entropy"""
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
            
            if len(data) == 0:
                return 0.0
            
            # Calculate byte frequency
            byte_counts = [0] * 256
            for byte in data:
                byte_counts[byte] += 1
            
            # Calculate entropy
            entropy = 0.0
            data_len = len(data)
            
            for count in byte_counts:
                if count == 0:
                    continue
                frequency = float(count) / data_len
                entropy -= frequency * __import__('math').log2(frequency)
            
            return round(entropy, 3)
            
        except Exception as e:
            logger.error(f"Entropy calculation failed: {e}")
            return 0.0
    
    def _calculate_risk_score(self, results: Dict[str, Any]) -> int:
        """Calculate risk score based on analysis results"""
        score = 0
        
        # YARA rule matches (high impact)
        if results['yara_matches']:
            score += len(results['yara_matches']) * 30
        
        # High entropy (possible packing)
        if results['entropy'] > 7.0:
            score += 20
        
        # Suspicious PE sections
        if results['pe_analysis'].get('suspicious_sections'):
            score += len(results['pe_analysis']['suspicious_sections']) * 15
        
        # Network indicators in strings
        network_indicators = (len(results['strings'].get('urls', [])) + 
                            len(results['strings'].get('ips', [])) + 
                            len(results['strings'].get('domains', [])))
        if network_indicators > 5:
            score += 25
        
        # Registry key modifications
        if len(results['strings'].get('registry_keys', [])) > 3:
            score += 15
        
        # File size (very small or very large files can be suspicious)
        file_size = results['file_info'].get('size', 0)
        if file_size < 1024 or file_size > 50 * 1024 * 1024:  # < 1KB or > 50MB
            score += 10
        
        return min(score, 100)  # Cap at 100
    
    def _get_risk_level(self, score: int) -> str:
        """Convert risk score to risk level"""
        if score >= 75:
            return "CRITICAL"
        elif score >= 50:
            return "HIGH"
        elif score >= 25:
            return "MODERATE"
        else:
            return "LOW"
