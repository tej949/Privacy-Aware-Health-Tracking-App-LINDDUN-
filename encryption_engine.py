"""
AES-256 Encryption Engine for Healthcare Data
Real-time encryption/decryption with visualization support
"""

import os
import base64
import hashlib
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import PBKDF2
import json
from datetime import datetime
from typing import Dict, Tuple


class AES256Engine:
    """AES-256 encryption engine for data protection"""
    
    def __init__(self, password: str = None):
        """
        Initialize AES-256 engine
        Args:
            password: Master password for key derivation
        """
        if password is None:
            password = "healthcare_master_key_2024"
        
        self.password = password
        self.key_size = 32  # 256 bits / 8 = 32 bytes
        self.iv_size = 16   # 128 bits / 8 = 16 bytes (AES block size)
        
    def _derive_key(self, salt: bytes) -> bytes:
        """Derive AES-256 key from password using PBKDF2"""
        key = PBKDF2(self.password, salt, self.key_size, count=100000)
        return key
    
    def encrypt(self, plaintext: str) -> Tuple[str, str, str, str]:
        """
        Encrypt plaintext using AES-256-CBC
        
        Returns:
            Tuple of (ciphertext_base64, iv_base64, salt_base64, full_encrypted_package)
        """
        # Generate random salt and IV
        salt = get_random_bytes(16)
        iv = get_random_bytes(self.iv_size)
        
        # Derive key from password
        key = self._derive_key(salt)
        
        # Create cipher
        cipher = AES.new(key, AES.MODE_CBC, iv)
        
        # Pad plaintext to AES block size (16 bytes)
        plaintext_bytes = plaintext.encode('utf-8')
        padding_length = self.iv_size - (len(plaintext_bytes) % self.iv_size)
        plaintext_padded = plaintext_bytes + bytes([padding_length] * padding_length)
        
        # Encrypt
        ciphertext = cipher.encrypt(plaintext_padded)
        
        # Encode to base64 for transmission
        ciphertext_b64 = base64.b64encode(ciphertext).decode('utf-8')
        iv_b64 = base64.b64encode(iv).decode('utf-8')
        salt_b64 = base64.b64encode(salt).decode('utf-8')
        
        # Create full encrypted package (for storage)
        package = {
            'ciphertext': ciphertext_b64,
            'iv': iv_b64,
            'salt': salt_b64,
            'algorithm': 'AES-256-CBC',
            'timestamp': datetime.utcnow().isoformat()
        }
        full_package = base64.b64encode(json.dumps(package).encode()).decode('utf-8')
        
        return ciphertext_b64, iv_b64, salt_b64, full_package
    
    def decrypt(self, ciphertext_b64: str, iv_b64: str, salt_b64: str) -> str:
        """
        Decrypt ciphertext using AES-256-CBC
        
        Args:
            ciphertext_b64: Base64-encoded ciphertext
            iv_b64: Base64-encoded IV
            salt_b64: Base64-encoded salt
            
        Returns:
            Decrypted plaintext
        """
        try:
            # Decode from base64
            ciphertext = base64.b64decode(ciphertext_b64)
            iv = base64.b64decode(iv_b64)
            salt = base64.b64decode(salt_b64)
            
            # Derive key
            key = self._derive_key(salt)
            
            # Create cipher
            cipher = AES.new(key, AES.MODE_CBC, iv)
            
            # Decrypt
            plaintext_padded = cipher.decrypt(ciphertext)
            
            # Remove padding
            padding_length = plaintext_padded[-1]
            plaintext = plaintext_padded[:-padding_length].decode('utf-8')
            
            return plaintext
        except Exception as e:
            return f"Decryption error: {str(e)}"
    
    def decrypt_package(self, full_package_b64: str) -> str:
        """
        Decrypt a full encrypted package
        
        Args:
            full_package_b64: Base64-encoded full package
            
        Returns:
            Decrypted plaintext
        """
        try:
            package_json = base64.b64decode(full_package_b64).decode('utf-8')
            package = json.loads(package_json)
            
            return self.decrypt(
                package['ciphertext'],
                package['iv'],
                package['salt']
            )
        except Exception as e:
            return f"Package decryption error: {str(e)}"
    
    def get_key_info(self) -> Dict:
        """Get information about the encryption key"""
        salt = get_random_bytes(16)
        key = self._derive_key(salt)
        
        return {
            'key_size_bits': self.key_size * 8,
            'key_size_bytes': self.key_size,
            'iv_size_bits': self.iv_size * 8,
            'iv_size_bytes': self.iv_size,
            'algorithm': 'AES-256-CBC',
            'key_derivation': 'PBKDF2 (100,000 iterations)',
            'key_hex': key.hex()[:32] + '...',  # Show first 16 bytes
            'kdf_iterations': 100000
        }


def encrypt_health_data(health_data: Dict) -> Dict:
    """
    Encrypt sensitive health data
    
    Args:
        health_data: Dictionary containing health information
        
    Returns:
        Dictionary with encrypted data and metadata
    """
    engine = AES256Engine()
    
    encrypted_data = {}
    
    # Encrypt sensitive fields
    sensitive_fields = ['heart_rate', 'steps', 'calories', 'sleep_hours', 'email', 'name']
    
    for field, value in health_data.items():
        if field in sensitive_fields and value is not None:
            ciphertext_b64, iv_b64, salt_b64, full_package = engine.encrypt(str(value))
            encrypted_data[field] = {
                'encrypted': True,
                'ciphertext': ciphertext_b64,
                'iv': iv_b64,
                'salt': salt_b64,
                'full_package': full_package,
                'original_type': type(value).__name__
            }
        else:
            encrypted_data[field] = {
                'encrypted': False,
                'value': value
            }
    
    return encrypted_data


def decrypt_health_data(encrypted_data: Dict) -> Dict:
    """
    Decrypt sensitive health data
    
    Args:
        encrypted_data: Dictionary with encrypted information
        
    Returns:
        Dictionary with decrypted data
    """
    engine = AES256Engine()
    
    decrypted_data = {}
    
    for field, data in encrypted_data.items():
        if data.get('encrypted', False):
            plaintext = engine.decrypt(
                data['ciphertext'],
                data['iv'],
                data['salt']
            )
            decrypted_data[field] = plaintext
        else:
            decrypted_data[field] = data.get('value')
    
    return decrypted_data


# Global encryption engine
_engine = None

def get_encryption_engine() -> AES256Engine:
    """Get or create global encryption engine"""
    global _engine
    if _engine is None:
        _engine = AES256Engine()
    return _engine
