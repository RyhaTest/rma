"""
Configuration Loader
Manages application configuration from YAML files and environment variables.
"""

import os
import yaml
import logging
from typing import Dict, Any, Optional
from pathlib import Path

logger = logging.getLogger(__name__)

class ConfigLoader:
    def __init__(self, config_file: str = "config.yaml"):
        self.config_file = config_file
        self.config = self._load_config()
    
    def _load_config(self) -> Dict[str, Any]:
        """Load configuration from YAML file and environment variables"""
        config = self._load_default_config()
        
        # Load from YAML file if it exists
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, 'r', encoding='utf-8') as f:
                    yaml_config = yaml.safe_load(f)
                    if yaml_config:
                        config.update(yaml_config)
                logger.info(f"Configuration loaded from {self.config_file}")
            except Exception as e:
                logger.warning(f"Failed to load config file {self.config_file}: {e}")
        
        # Override with environment variables
        config = self._apply_env_overrides(config)
        
        return config
    
    def _load_default_config(self) -> Dict[str, Any]:
        """Load default configuration"""
        return {
            'general': {
                'log_level': 'INFO',
                'max_file_size_mb': 100,
                'timeout_seconds': 300,
                'temp_dir': '/tmp/rma'
            },
            'static_analysis': {
                'max_strings': 1000,
                'min_string_length': 4,
                'yara_timeout': 60,
                'extract_embedded': True
            },
            'ioc_scanning': {
                'virustotal': {
                    'enabled': True,
                    'api_key': '',
                    'timeout': 30,
                    'rate_limit_delay': 15
                },
                'threatfox': {
                    'enabled': True,
                    'timeout': 30
                },
                'local_feeds': {
                    'enabled': False,
                    'feeds_dir': 'data/ioc_feeds'
                }
            },
            'unpacker': {
                'upx': {
                    'enabled': True,
                    'timeout': 120
                },
                'binwalk': {
                    'enabled': True,
                    'timeout': 180
                },
                'max_unpacked_files': 20
            },
            'reporting': {
                'output_dir': 'reports',
                'include_raw_data': False,
                'auto_open_html': False
            },
            'logging': {
                'log_file': 'logs/rma.log',
                'max_log_size_mb': 10,
                'backup_count': 5
            }
        }
    
    def _apply_env_overrides(self, config: Dict[str, Any]) -> Dict[str, Any]:
        """Apply environment variable overrides"""
        # Map of environment variables to config paths
        env_mappings = {
            'VIRUSTOTAL_API_KEY': ['ioc_scanning', 'virustotal', 'api_key'],
            'RMA_LOG_LEVEL': ['general', 'log_level'],
            'RMA_TIMEOUT': ['general', 'timeout_seconds'],
            'RMA_OUTPUT_DIR': ['reporting', 'output_dir'],
            'RMA_TEMP_DIR': ['general', 'temp_dir']
        }
        
        for env_var, config_path in env_mappings.items():
            value = os.getenv(env_var)
            if value:
                self._set_nested_config(config, config_path, value)
        
        return config
    
    def _set_nested_config(self, config: Dict[str, Any], path: list, value: str):
        """Set nested configuration value"""
        current = config
        for key in path[:-1]:
            if key not in current:
                current[key] = {}
            current = current[key]
        
        # Type conversion
        if path[-1] in ['timeout_seconds', 'timeout', 'rate_limit_delay', 'max_file_size_mb', 'backup_count']:
            try:
                value = int(value)
            except ValueError:
                pass
        elif path[-1] in ['enabled', 'extract_embedded', 'include_raw_data', 'auto_open_html']:
            value = value.lower() in ['true', '1', 'yes', 'on']
        
        current[path[-1]] = value
    
    def get(self, section: str, key: str = None, default: Any = None) -> Any:
        """Get configuration value"""
        if key is None:
            return self.config.get(section, default)
        
        section_config = self.config.get(section, {})
        return section_config.get(key, default)
    
    def get_nested(self, path: list, default: Any = None) -> Any:
        """Get nested configuration value"""
        current = self.config
        for key in path:
            if isinstance(current, dict) and key in current:
                current = current[key]
            else:
                return default
        return current
    
    def set(self, section: str, key: str, value: Any):
        """Set configuration value"""
        if section not in self.config:
            self.config[section] = {}
        self.config[section][key] = value
    
    def save_config(self, output_file: Optional[str] = None):
        """Save current configuration to file"""
        output_file = output_file or self.config_file
        
        try:
            with open(output_file, 'w', encoding='utf-8') as f:
                yaml.dump(self.config, f, default_flow_style=False, indent=2)
            logger.info(f"Configuration saved to {output_file}")
        except Exception as e:
            logger.error(f"Failed to save configuration: {e}")
            raise
    
    def validate_config(self) -> list:
        """Validate configuration and return list of issues"""
        issues = []
        
        # Check required directories
        temp_dir = self.get('general', 'temp_dir')
        if temp_dir and not os.path.exists(temp_dir):
            try:
                os.makedirs(temp_dir, exist_ok=True)
            except Exception:
                issues.append(f"Cannot create temp directory: {temp_dir}")
        
        output_dir = self.get('reporting', 'output_dir')
        if output_dir and not os.path.exists(output_dir):
            try:
                os.makedirs(output_dir, exist_ok=True)
            except Exception:
                issues.append(f"Cannot create output directory: {output_dir}")
        
        # Check API keys
        vt_enabled = self.get_nested(['ioc_scanning', 'virustotal', 'enabled'], False)
        vt_api_key = self.get_nested(['ioc_scanning', 'virustotal', 'api_key'], '')
        
        if vt_enabled and not vt_api_key:
            issues.append("VirusTotal is enabled but no API key provided")
        
        return issues
