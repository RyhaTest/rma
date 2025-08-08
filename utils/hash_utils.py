"""
Hash Utilities
Provides functions for calculating various hash types and file fingerprinting.
"""

import hashlib
import os
from typing import Dict, Optional

def calculate_file_hashes(file_path: str) -> Dict[str, str]:
    """Calculate MD5, SHA1, SHA256, and SHA512 hashes of a file"""
    hashes = {
        'md5': '',
        'sha1': '',
        'sha256': '',
        'sha512': ''
    }
    
    if not os.path.exists(file_path):
        return hashes
    
    try:
        with open(file_path, 'rb') as f:
            data = f.read()
            
        hashes['md5'] = hashlib.md5(data).hexdigest()
        hashes['sha1'] = hashlib.sha1(data).hexdigest()
        hashes['sha256'] = hashlib.sha256(data).hexdigest()
        hashes['sha512'] = hashlib.sha512(data).hexdigest()
        
    except Exception as e:
        print(f"Error calculating hashes: {e}")
    
    return hashes

def calculate_hash(data: bytes, hash_type: str = 'sha256') -> str:
    """Calculate hash of binary data"""
    hash_functions = {
        'md5': hashlib.md5,
        'sha1': hashlib.sha1,
        'sha256': hashlib.sha256,
        'sha512': hashlib.sha512
    }
    
    if hash_type.lower() not in hash_functions:
        raise ValueError(f"Unsupported hash type: {hash_type}")
    
    hash_func = hash_functions[hash_type.lower()]
    return hash_func(data).hexdigest()

def calculate_file_hash(file_path: str, hash_type: str = 'sha256') -> Optional[str]:
    """Calculate specific hash type of a file"""
    if not os.path.exists(file_path):
        return None
    
    try:
        with open(file_path, 'rb') as f:
            data = f.read()
        return calculate_hash(data, hash_type)
    except Exception:
        return None

def verify_file_integrity(file_path: str, expected_hash: str, hash_type: str = 'sha256') -> bool:
    """Verify file integrity against expected hash"""
    actual_hash = calculate_file_hash(file_path, hash_type)
    return actual_hash is not None and actual_hash.lower() == expected_hash.lower()

def calculate_fuzzy_hash(file_path: str) -> Optional[str]:
    """Calculate fuzzy hash (ssdeep) if available"""
    try:
        import ssdeep
        with open(file_path, 'rb') as f:
            return ssdeep.hash(f.read())
    except ImportError:
        # ssdeep not available
        return None
    except Exception:
        return None
