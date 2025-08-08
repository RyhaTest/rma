"""
Unpacker Module
Detects and attempts to unpack packed executables using various techniques
including UPX, binwalk, and entropy analysis.
"""

import os
import subprocess
import tempfile
import shutil
import logging
from typing import Dict, Any, List, Optional
from pathlib import Path

logger = logging.getLogger(__name__)

class Unpacker:
    def __init__(self, config):
        self.config = config
        self.supported_unpackers = {
            'upx': self._check_upx_available(),
            'binwalk': self._check_binwalk_available()
        }
    
    def _check_upx_available(self) -> bool:
        """Check if UPX is available on the system"""
        try:
            subprocess.run(['upx', '--version'], 
                         capture_output=True, check=True)
            return True
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False
    
    def _check_binwalk_available(self) -> bool:
        """Check if binwalk is available on the system"""
        try:
            subprocess.run(['binwalk', '--help'], 
                         capture_output=True, check=True)
            return True
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False
    
    def analyze(self, file_path: str) -> Dict[str, Any]:
        """Analyze file for packing and attempt unpacking"""
        results = {
            'file_path': file_path,
            'packing_detected': False,
            'packer_type': None,
            'entropy': 0.0,
            'unpacking_attempts': [],
            'unpacked_files': [],
            'analysis_complete': False
        }
        
        # Calculate entropy
        results['entropy'] = self._calculate_entropy(file_path)
        
        # Detect packing
        packer_detection = self._detect_packer(file_path)
        results.update(packer_detection)
        
        # Attempt unpacking if packing is detected
        if results['packing_detected']:
            unpacking_results = self._attempt_unpacking(file_path, results['packer_type'])
            results['unpacking_attempts'] = unpacking_results['attempts']
            results['unpacked_files'] = unpacking_results['unpacked_files']
        
        results['analysis_complete'] = True
        return results
    
    def _calculate_entropy(self, file_path: str) -> float:
        """Calculate file entropy to detect packing"""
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
    
    def _detect_packer(self, file_path: str) -> Dict[str, Any]:
        """Detect if file is packed and identify packer"""
        detection_result = {
            'packing_detected': False,
            'packer_type': None,
            'confidence': 0.0,
            'indicators': []
        }
        
        try:
            with open(file_path, 'rb') as f:
                data = f.read(4096)  # Read first 4KB
            
            # Check for UPX signature
            if b'UPX!' in data or b'UPX0' in data or b'UPX1' in data:
                detection_result['packing_detected'] = True
                detection_result['packer_type'] = 'UPX'
                detection_result['confidence'] = 0.95
                detection_result['indicators'].append('UPX signature found')
            
            # Check for other common packer signatures
            packer_signatures = {
                b'FSG!': 'FSG',
                b'PECompact': 'PECompact', 
                b'MPRESS': 'MPRESS',
                b'Themida': 'Themida',
                b'VMProtect': 'VMProtect',
                b'.ASPack': 'ASPack',
                b'.Upack': 'Upack'
            }
            
            for signature, packer_name in packer_signatures.items():
                if signature in data:
                    detection_result['packing_detected'] = True
                    detection_result['packer_type'] = packer_name
                    detection_result['confidence'] = 0.8
                    detection_result['indicators'].append(f'{packer_name} signature found')
                    break
            
            # Entropy-based detection (high entropy suggests packing)
            entropy = self._calculate_entropy(file_path)
            if entropy > 7.0:
                detection_result['indicators'].append(f'High entropy: {entropy}')
                if not detection_result['packing_detected']:
                    detection_result['packing_detected'] = True
                    detection_result['packer_type'] = 'Unknown'
                    detection_result['confidence'] = 0.6
            
            # Check for suspicious PE characteristics
            pe_analysis = self._analyze_pe_for_packing(file_path)
            detection_result['indicators'].extend(pe_analysis['indicators'])
            
            if pe_analysis['suspicious'] and not detection_result['packing_detected']:
                detection_result['packing_detected'] = True
                detection_result['packer_type'] = 'Unknown'
                detection_result['confidence'] = 0.5
            
        except Exception as e:
            logger.error(f"Packer detection failed: {e}")
            detection_result['indicators'].append(f'Detection error: {str(e)}')
        
        return detection_result
    
    def _analyze_pe_for_packing(self, file_path: str) -> Dict[str, Any]:
        """Analyze PE characteristics that may indicate packing"""
        analysis = {
            'suspicious': False,
            'indicators': []
        }
        
        try:
            # Check if it's a PE file
            with open(file_path, 'rb') as f:
                if f.read(2) != b'MZ':
                    return analysis
                
                # Try to use pefile if available
                try:
                    import pefile
                    pe = pefile.PE(file_path)
                    
                    # Check for suspicious section characteristics
                    executable_sections = 0
                    high_entropy_sections = 0
                    
                    for section in pe.sections:
                        section_name = section.Name.decode('utf-8', errors='ignore').strip('\x00')
                        
                        # Check for unusual section names
                        if section_name in ['.UPX0', '.UPX1', '.UPX2', '.ASPack', '.Themida']:
                            analysis['suspicious'] = True
                            analysis['indicators'].append(f'Suspicious section: {section_name}')
                        
                        # Check section characteristics
                        if section.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                            executable_sections += 1
                        
                        entropy = section.get_entropy()
                        if entropy > 7.0:
                            high_entropy_sections += 1
                    
                    # Multiple executable sections or high entropy sections
                    if executable_sections > 2:
                        analysis['indicators'].append(f'Multiple executable sections: {executable_sections}')
                    
                    if high_entropy_sections > 1:
                        analysis['indicators'].append(f'Multiple high entropy sections: {high_entropy_sections}')
                        analysis['suspicious'] = True
                    
                    # Check import table
                    if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                        import_count = len(pe.DIRECTORY_ENTRY_IMPORT)
                        if import_count < 5:
                            analysis['indicators'].append(f'Few imports: {import_count}')
                            analysis['suspicious'] = True
                    else:
                        analysis['indicators'].append('No import table')
                        analysis['suspicious'] = True
                    
                except ImportError:
                    # pefile not available
                    pass
                    
        except Exception as e:
            logger.error(f"PE packing analysis failed: {e}")
            
        return analysis
    
    def _attempt_unpacking(self, file_path: str, packer_type: str) -> Dict[str, Any]:
        """Attempt to unpack the file based on detected packer"""
        results = {
            'attempts': [],
            'unpacked_files': []
        }
        
        # Create temporary directory for unpacking
        with tempfile.TemporaryDirectory() as temp_dir:
            
            # UPX unpacking
            if packer_type == 'UPX' and self.supported_unpackers['upx']:
                upx_result = self._unpack_upx(file_path, temp_dir)
                results['attempts'].append(upx_result)
                
                if upx_result['success']:
                    results['unpacked_files'].extend(upx_result['files'])
            
            # Binwalk extraction
            if self.supported_unpackers['binwalk']:
                binwalk_result = self._extract_binwalk(file_path, temp_dir)
                results['attempts'].append(binwalk_result)
                
                if binwalk_result['success']:
                    results['unpacked_files'].extend(binwalk_result['files'])
            
            # Generic unpacking attempts
            if not results['unpacked_files']:
                generic_result = self._generic_unpack_attempts(file_path, temp_dir)
                results['attempts'].extend(generic_result['attempts'])
                results['unpacked_files'].extend(generic_result['files'])
            
            # Copy unpacked files to permanent location
            if results['unpacked_files']:
                results['unpacked_files'] = self._save_unpacked_files(
                    results['unpacked_files'], file_path
                )
        
        return results
    
    def _unpack_upx(self, file_path: str, output_dir: str) -> Dict[str, Any]:
        """Attempt UPX unpacking"""
        result = {
            'method': 'UPX',
            'success': False,
            'files': [],
            'error': None
        }
        
        try:
            output_file = os.path.join(output_dir, f"unpacked_{os.path.basename(file_path)}")
            
            # Copy file to temp location
            shutil.copy2(file_path, output_file)
            
            # Attempt UPX decompression
            cmd = ['upx', '-d', output_file]
            process = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            
            if process.returncode == 0:
                result['success'] = True
                result['files'].append(output_file)
                logger.info(f"Successfully unpacked with UPX: {file_path}")
            else:
                result['error'] = process.stderr
                logger.warning(f"UPX unpacking failed: {process.stderr}")
                
        except subprocess.TimeoutExpired:
            result['error'] = "UPX unpacking timed out"
        except Exception as e:
            result['error'] = str(e)
            logger.error(f"UPX unpacking error: {e}")
        
        return result
    
    def _extract_binwalk(self, file_path: str, output_dir: str) -> Dict[str, Any]:
        """Extract embedded files using binwalk"""
        result = {
            'method': 'binwalk',
            'success': False,
            'files': [],
            'error': None
        }
        
        try:
            # Run binwalk extraction
            cmd = ['binwalk', '-e', '--directory', output_dir, file_path]
            process = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            
            # Check if extraction was successful
            extracted_dir = os.path.join(output_dir, f"_{os.path.basename(file_path)}.extracted")
            
            if os.path.exists(extracted_dir):
                # Find extracted files
                for root, dirs, files in os.walk(extracted_dir):
                    for file in files:
                        file_path = os.path.join(root, file)
                        if os.path.getsize(file_path) > 0:  # Only non-empty files
                            result['files'].append(file_path)
                
                if result['files']:
                    result['success'] = True
                    logger.info(f"Binwalk extracted {len(result['files'])} files")
            
            if process.stderr:
                result['error'] = process.stderr
                
        except subprocess.TimeoutExpired:
            result['error'] = "Binwalk extraction timed out"
        except Exception as e:
            result['error'] = str(e)
            logger.error(f"Binwalk extraction error: {e}")
        
        return result
    
    def _generic_unpack_attempts(self, file_path: str, output_dir: str) -> Dict[str, Any]:
        """Generic unpacking attempts"""
        results = {
            'attempts': [],
            'files': []
        }
        
        # This would include other unpacking methods
        # For MVP, we'll just add a placeholder
        attempt = {
            'method': 'generic',
            'success': False,
            'files': [],
            'error': 'Generic unpacking methods not implemented in MVP'
        }
        
        results['attempts'].append(attempt)
        return results
    
    def _save_unpacked_files(self, unpacked_files: List[str], original_file: str) -> List[str]:
        """Save unpacked files to permanent location"""
        saved_files = []
        
        try:
            # Create unpacked directory
            base_name = os.path.splitext(os.path.basename(original_file))[0]
            unpacked_dir = f"unpacked_{base_name}"
            os.makedirs(unpacked_dir, exist_ok=True)
            
            for i, temp_file in enumerate(unpacked_files):
                if os.path.exists(temp_file):
                    filename = f"unpacked_{i}_{os.path.basename(temp_file)}"
                    dest_path = os.path.join(unpacked_dir, filename)
                    
                    shutil.copy2(temp_file, dest_path)
                    saved_files.append(dest_path)
                    
        except Exception as e:
            logger.error(f"Failed to save unpacked files: {e}")
        
        return saved_files
