"""
Auto Chain Module
Orchestrates the full malware analysis pipeline by running multiple
analysis modules in sequence and combining results.
"""

import logging
from typing import Dict, Any
from .static_analyzer import StaticAnalyzer
from .ioc_scanner import IOCScanner
from .unpacker import Unpacker

logger = logging.getLogger(__name__)

class AutoChain:
    def __init__(self, config):
        self.config = config
        self.static_analyzer = StaticAnalyzer(config)
        self.ioc_scanner = IOCScanner(config)
        self.unpacker = Unpacker(config)
    
    def run_full_analysis(self, file_path: str) -> Dict[str, Any]:
        """Run complete analysis chain"""
        logger.info(f"Starting full analysis chain for: {file_path}")
        
        results = {
            'chain_status': 'running',
            'modules_completed': [],
            'modules_failed': [],
            'static': None,
            'unpacker': None,
            'ioc': None
        }
        
        # Phase 1: Static Analysis
        try:
            logger.info("Running static analysis...")
            results['static'] = self.static_analyzer.analyze(file_path)
            results['modules_completed'].append('static')
            logger.info("Static analysis completed")
        except Exception as e:
            logger.error(f"Static analysis failed: {e}")
            results['modules_failed'].append(('static', str(e)))
        
        # Phase 2: Unpacker Analysis
        try:
            logger.info("Running unpacker analysis...")
            results['unpacker'] = self.unpacker.analyze(file_path)
            results['modules_completed'].append('unpacker')
            logger.info("Unpacker analysis completed")
        except Exception as e:
            logger.error(f"Unpacker analysis failed: {e}")
            results['modules_failed'].append(('unpacker', str(e)))
        
        # Phase 3: IOC Scanning
        try:
            logger.info("Running IOC scanning...")
            results['ioc'] = self.ioc_scanner.scan(file_path)
            results['modules_completed'].append('ioc')
            logger.info("IOC scanning completed")
        except Exception as e:
            logger.error(f"IOC scanning failed: {e}")
            results['modules_failed'].append(('ioc', str(e)))
        
        # Phase 4: Future modules (placeholders)
        # Dynamic analysis would go here
        # Memory analysis would go here
        # Network analysis would go here
        
        results['chain_status'] = 'completed'
        
        # Log completion summary
        logger.info(f"Analysis chain completed. Modules: {len(results['modules_completed'])} completed, {len(results['modules_failed'])} failed")
        
        return results
    
    def run_targeted_analysis(self, file_path: str, modules: list) -> Dict[str, Any]:
        """Run specific analysis modules"""
        logger.info(f"Running targeted analysis for: {file_path}, modules: {modules}")
        
        results = {
            'chain_status': 'running',
            'modules_completed': [],
            'modules_failed': [],
            'requested_modules': modules
        }
        
        for module in modules:
            try:
                if module == 'static':
                    logger.info("Running static analysis...")
                    results['static'] = self.static_analyzer.analyze(file_path)
                    results['modules_completed'].append('static')
                
                elif module == 'ioc':
                    logger.info("Running IOC scanning...")
                    results['ioc'] = self.ioc_scanner.scan(file_path)
                    results['modules_completed'].append('ioc')
                
                elif module == 'unpacker':
                    logger.info("Running unpacker analysis...")
                    results['unpacker'] = self.unpacker.analyze(file_path)
                    results['modules_completed'].append('unpacker')
                
                else:
                    logger.warning(f"Unknown module requested: {module}")
                    results['modules_failed'].append((module, "Unknown module"))
                
            except Exception as e:
                logger.error(f"{module} analysis failed: {e}")
                results['modules_failed'].append((module, str(e)))
        
        results['chain_status'] = 'completed'
        return results
