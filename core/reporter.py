"""
Report Generation Module
Creates comprehensive reports in multiple formats (JSON, Markdown, HTML)
with risk assessment and detailed analysis summaries.
"""

import json
import os
from datetime import datetime
from typing import Dict, Any, List
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.syntax import Syntax
import logging

logger = logging.getLogger(__name__)

class Reporter:
    def __init__(self, config):
        self.config = config
        self.console = Console()
    
    def generate_report(self, analysis_results: Dict[str, Any], file_path: str) -> Dict[str, Any]:
        """Generate comprehensive report from analysis results"""
        report = {
            'metadata': {
                'tool': 'Ryha Malware Analyzer (RMA)',
                'version': '1.0.0',
                'timestamp': datetime.now().isoformat(),
                'target_file': os.path.basename(file_path),
                'full_path': os.path.abspath(file_path)
            },
            'summary': self._generate_summary(analysis_results),
            'analysis_results': analysis_results,
            'risk_assessment': self._generate_risk_assessment(analysis_results),
            'recommendations': self._generate_recommendations(analysis_results)
        }
        
        return report
    
    def _generate_summary(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Generate analysis summary"""
        summary = {
            'modules_run': [],
            'total_detections': 0,
            'highest_risk_level': 'LOW',
            'key_findings': []
        }
        
        # Track which modules were run
        for module_name, module_results in results.items():
            if module_results:
                summary['modules_run'].append(module_name)
        
        # Count detections and find highest risk
        risk_levels = ['LOW', 'MODERATE', 'HIGH', 'CRITICAL']
        current_max_risk = 0
        
        if 'static' in results:
            static_results = results['static']
            if static_results.get('yara_matches'):
                summary['total_detections'] += len(static_results['yara_matches'])
                summary['key_findings'].append(f"YARA matches: {len(static_results['yara_matches'])}")
            
            risk_level = static_results.get('risk_level', 'LOW')
            risk_index = risk_levels.index(risk_level) if risk_level in risk_levels else 0
            if risk_index > current_max_risk:
                current_max_risk = risk_index
                summary['highest_risk_level'] = risk_level
        
        if 'ioc' in results:
            ioc_results = results['ioc']
            vt_results = ioc_results.get('virustotal', {})
            if vt_results.get('found') and vt_results.get('positives', 0) > 0:
                summary['total_detections'] += vt_results['positives']
                summary['key_findings'].append(f"VirusTotal detections: {vt_results['positives']}/{vt_results.get('total', 0)}")
                
                # High VT detection ratio indicates high risk
                detection_ratio = vt_results['positives'] / max(vt_results.get('total', 1), 1)
                if detection_ratio > 0.7:
                    if risk_levels.index('CRITICAL') > current_max_risk:
                        summary['highest_risk_level'] = 'CRITICAL'
                elif detection_ratio > 0.4:
                    if risk_levels.index('HIGH') > current_max_risk:
                        summary['highest_risk_level'] = 'HIGH'
        
        if 'unpacker' in results:
            unpacker_results = results['unpacker']
            if unpacker_results.get('packing_detected'):
                summary['key_findings'].append(f"Packing detected: {unpacker_results.get('packer_type', 'Unknown')}")
        
        return summary
    
    def _generate_risk_assessment(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Generate detailed risk assessment"""
        assessment = {
            'overall_risk': 'LOW',
            'risk_factors': [],
            'score': 0,
            'confidence': 0.5
        }
        
        total_score = 0
        confidence_factors = []
        
        # Static analysis risk factors
        if 'static' in results:
            static_results = results['static']
            
            if static_results.get('yara_matches'):
                risk_factor = {
                    'category': 'Signature Detection',
                    'severity': 'HIGH',
                    'description': f"File matches {len(static_results['yara_matches'])} YARA rules",
                    'score': len(static_results['yara_matches']) * 20
                }
                assessment['risk_factors'].append(risk_factor)
                total_score += risk_factor['score']
                confidence_factors.append(0.9)
            
            entropy = static_results.get('entropy', 0)
            if entropy > 7.0:
                risk_factor = {
                    'category': 'Packing/Encryption',
                    'severity': 'MODERATE',
                    'description': f"High entropy ({entropy}) suggests packing or encryption",
                    'score': 15
                }
                assessment['risk_factors'].append(risk_factor)
                total_score += risk_factor['score']
                confidence_factors.append(0.7)
            
            # Network indicators
            strings = static_results.get('strings', {})
            network_count = (len(strings.get('urls', [])) + 
                           len(strings.get('ips', [])) + 
                           len(strings.get('domains', [])))
            if network_count > 5:
                risk_factor = {
                    'category': 'Network Activity',
                    'severity': 'MODERATE',
                    'description': f"Contains {network_count} network-related strings",
                    'score': 10
                }
                assessment['risk_factors'].append(risk_factor)
                total_score += risk_factor['score']
                confidence_factors.append(0.6)
        
        # IOC scan risk factors
        if 'ioc' in results:
            ioc_results = results['ioc']
            vt_results = ioc_results.get('virustotal', {})
            
            if vt_results.get('found') and vt_results.get('positives', 0) > 0:
                positives = vt_results['positives']
                total = vt_results.get('total', 1)
                detection_ratio = positives / total
                
                if detection_ratio > 0.7:
                    severity = 'CRITICAL'
                    score = 50
                elif detection_ratio > 0.4:
                    severity = 'HIGH'
                    score = 35
                else:
                    severity = 'MODERATE'
                    score = 20
                
                risk_factor = {
                    'category': 'Threat Intelligence',
                    'severity': severity,
                    'description': f"VirusTotal detection: {positives}/{total} engines",
                    'score': score
                }
                assessment['risk_factors'].append(risk_factor)
                total_score += risk_factor['score']
                confidence_factors.append(0.95)
        
        # Calculate overall assessment
        assessment['score'] = min(total_score, 100)
        
        if assessment['score'] >= 75:
            assessment['overall_risk'] = 'CRITICAL'
        elif assessment['score'] >= 50:
            assessment['overall_risk'] = 'HIGH'
        elif assessment['score'] >= 25:
            assessment['overall_risk'] = 'MODERATE'
        else:
            assessment['overall_risk'] = 'LOW'
        
        # Calculate confidence
        if confidence_factors:
            assessment['confidence'] = sum(confidence_factors) / len(confidence_factors)
        
        return assessment
    
    def _generate_recommendations(self, results: Dict[str, Any]) -> List[str]:
        """Generate security recommendations based on analysis"""
        recommendations = []
        
        # Default recommendations
        recommendations.append("Verify file source and legitimacy before execution")
        recommendations.append("Run file in isolated environment if analysis is required")
        
        # Risk-specific recommendations
        if 'static' in results:
            static_results = results['static']
            
            if static_results.get('yara_matches'):
                recommendations.append("File matches malware signatures - DO NOT EXECUTE")
                recommendations.append("Submit to security team for detailed analysis")
            
            if static_results.get('entropy', 0) > 7.0:
                recommendations.append("High entropy detected - file may be packed or encrypted")
                recommendations.append("Consider unpacking analysis if file is legitimate")
            
            strings = static_results.get('strings', {})
            if strings.get('urls') or strings.get('ips'):
                recommendations.append("File contains network indicators - monitor network activity")
        
        if 'ioc' in results:
            ioc_results = results['ioc']
            vt_results = ioc_results.get('virustotal', {})
            
            if vt_results.get('found') and vt_results.get('positives', 0) > 0:
                recommendations.append("File flagged by multiple antivirus engines")
                recommendations.append("Quarantine file immediately")
                recommendations.append("Scan system for potential infection")
        
        if 'unpacker' in results:
            unpacker_results = results['unpacker']
            if unpacker_results.get('packing_detected'):
                recommendations.append("Packed executable detected - exercise extreme caution")
                recommendations.append("Consider dynamic analysis in secure environment")
        
        return recommendations
    
    def save_json_report(self, report_data: Dict[str, Any], output_path: str):
        """Save report as JSON file"""
        try:
            with open(output_path, 'w', encoding='utf-8') as f:
                json.dump(report_data, f, indent=2, ensure_ascii=False, default=str)
            logger.info(f"JSON report saved to: {output_path}")
        except Exception as e:
            logger.error(f"Failed to save JSON report: {e}")
            raise
    
    def save_markdown_report(self, report_data: Dict[str, Any], output_path: str):
        """Save report as Markdown file"""
        try:
            markdown_content = self.format_markdown_report(report_data)
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(markdown_content)
            logger.info(f"Markdown report saved to: {output_path}")
        except Exception as e:
            logger.error(f"Failed to save Markdown report: {e}")
            raise
    
    def save_html_report(self, report_data: Dict[str, Any], output_path: str):
        """Save report as HTML file"""
        try:
            html_content = self._format_html_report(report_data)
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(html_content)
            logger.info(f"HTML report saved to: {output_path}")
        except Exception as e:
            logger.error(f"Failed to save HTML report: {e}")
            raise
    
    def format_markdown_report(self, report_data: Dict[str, Any]) -> str:
        """Format report as Markdown"""
        metadata = report_data['metadata']
        summary = report_data['summary']
        risk_assessment = report_data['risk_assessment']
        
        markdown = f"""# Ryha Malware Analyzer Report

## File Information
- **File**: {metadata['target_file']}
- **Path**: {metadata['full_path']}
- **Analysis Time**: {metadata['timestamp']}
- **RMA Version**: {metadata['version']}

## Summary
- **Risk Level**: {summary['highest_risk_level']}
- **Total Detections**: {summary['total_detections']}
- **Modules Run**: {', '.join(summary['modules_run'])}

### Key Findings
"""
        
        for finding in summary['key_findings']:
            markdown += f"- {finding}\n"
        
        markdown += f"""
## Risk Assessment
- **Overall Risk**: {risk_assessment['overall_risk']}
- **Risk Score**: {risk_assessment['score']}/100
- **Confidence**: {risk_assessment['confidence']:.2f}

### Risk Factors
"""
        
        for factor in risk_assessment['risk_factors']:
            markdown += f"- **{factor['category']}** ({factor['severity']}): {factor['description']}\n"
        
        markdown += "\n## Recommendations\n"
        for recommendation in report_data['recommendations']:
            markdown += f"- {recommendation}\n"
        
        # Detailed analysis results
        if 'static' in report_data['analysis_results']:
            static_results = report_data['analysis_results']['static']
            markdown += "\n## Static Analysis Results\n"
            
            if static_results.get('hashes'):
                hashes = static_results['hashes']
                markdown += f"""
### File Hashes
- **MD5**: `{hashes.get('md5', 'N/A')}`
- **SHA1**: `{hashes.get('sha1', 'N/A')}`
- **SHA256**: `{hashes.get('sha256', 'N/A')}`
"""
            
            if static_results.get('yara_matches'):
                markdown += "\n### YARA Rule Matches\n"
                for match in static_results['yara_matches']:
                    markdown += f"- **{match['rule']}** (namespace: {match['namespace']})\n"
        
        return markdown
    
    def _format_html_report(self, report_data: Dict[str, Any]) -> str:
        """Format report as HTML"""
        metadata = report_data['metadata']
        summary = report_data['summary']
        risk_assessment = report_data['risk_assessment']
        
        # Risk level color mapping
        risk_colors = {
            'LOW': '#28a745',
            'MODERATE': '#ffc107', 
            'HIGH': '#fd7e14',
            'CRITICAL': '#dc3545'
        }
        
        risk_color = risk_colors.get(risk_assessment['overall_risk'], '#6c757d')
        
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>RMA Analysis Report - {metadata['target_file']}</title>
    <style>
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 0; padding: 20px; background-color: #f8f9fa; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .header {{ text-align: center; margin-bottom: 30px; }}
        .risk-badge {{ display: inline-block; padding: 8px 16px; border-radius: 20px; color: white; font-weight: bold; background-color: {risk_color}; }}
        .section {{ margin-bottom: 30px; }}
        .section h2 {{ color: #343a40; border-bottom: 2px solid #007bff; padding-bottom: 10px; }}
        .info-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 20px; }}
        .info-card {{ background: #f8f9fa; padding: 15px; border-radius: 5px; border-left: 4px solid #007bff; }}
        .findings-list {{ list-style: none; padding: 0; }}
        .findings-list li {{ background: #e9ecef; margin: 10px 0; padding: 10px; border-radius: 5px; }}
        .risk-factor {{ background: #fff3cd; border-left: 4px solid #ffc107; padding: 10px; margin: 10px 0; border-radius: 5px; }}
        .risk-factor.high {{ background: #f8d7da; border-left-color: #dc3545; }}
        .risk-factor.critical {{ background: #f5c6cb; border-left-color: #721c24; }}
        .hash-box {{ font-family: monospace; background: #f8f9fa; padding: 10px; border: 1px solid #dee2e6; border-radius: 3px; word-break: break-all; }}
        .recommendations {{ background: #d1ecf1; border-left: 4px solid #17a2b8; padding: 15px; border-radius: 5px; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ Ryha Malware Analyzer Report</h1>
            <div class="risk-badge">{risk_assessment['overall_risk']} RISK</div>
        </div>
        
        <div class="section">
            <h2>📄 File Information</h2>
            <div class="info-grid">
                <div class="info-card">
                    <strong>Filename:</strong><br>
                    {metadata['target_file']}
                </div>
                <div class="info-card">
                    <strong>Analysis Time:</strong><br>
                    {metadata['timestamp']}
                </div>
            </div>
        </div>
        
        <div class="section">
            <h2>📊 Analysis Summary</h2>
            <div class="info-grid">
                <div class="info-card">
                    <strong>Risk Score:</strong> {risk_assessment['score']}/100<br>
                    <strong>Confidence:</strong> {risk_assessment['confidence']:.2f}
                </div>
                <div class="info-card">
                    <strong>Total Detections:</strong> {summary['total_detections']}<br>
                    <strong>Modules Run:</strong> {', '.join(summary['modules_run'])}
                </div>
            </div>
        </div>
"""
        
        # Key findings
        if summary['key_findings']:
            html += """
        <div class="section">
            <h2>🔍 Key Findings</h2>
            <ul class="findings-list">"""
            for finding in summary['key_findings']:
                html += f"<li>{finding}</li>"
            html += "</ul></div>"
        
        # Risk factors
        if risk_assessment['risk_factors']:
            html += """
        <div class="section">
            <h2>⚠️ Risk Factors</h2>"""
            for factor in risk_assessment['risk_factors']:
                severity_class = factor['severity'].lower()
                html += f"""
            <div class="risk-factor {severity_class}">
                <strong>{factor['category']} ({factor['severity']})</strong><br>
                {factor['description']} (Score: {factor['score']})
            </div>"""
            html += "</div>"
        
        # File hashes
        if 'static' in report_data['analysis_results']:
            static_results = report_data['analysis_results']['static']
            if static_results.get('hashes'):
                hashes = static_results['hashes']
                html += f"""
        <div class="section">
            <h2>🔐 File Hashes</h2>
            <div class="info-card">
                <strong>MD5:</strong><br><div class="hash-box">{hashes.get('md5', 'N/A')}</div>
                <strong>SHA1:</strong><br><div class="hash-box">{hashes.get('sha1', 'N/A')}</div>
                <strong>SHA256:</strong><br><div class="hash-box">{hashes.get('sha256', 'N/A')}</div>
            </div>
        </div>"""
        
        # Recommendations
        html += """
        <div class="section">
            <h2>💡 Recommendations</h2>
            <div class="recommendations">
                <ul>"""
        for recommendation in report_data['recommendations']:
            html += f"<li>{recommendation}</li>"
        
        html += """
                </ul>
            </div>
        </div>
        
        <div style="text-align: center; margin-top: 40px; color: #6c757d; font-size: 14px;">
            Generated by Ryha Malware Analyzer v1.0
        </div>
    </div>
</body>
</html>"""
        
        return html
    
    def display_terminal_report(self, report_data: Dict[str, Any]):
        """Display report in terminal with rich formatting"""
        metadata = report_data['metadata']
        summary = report_data['summary']
        risk_assessment = report_data['risk_assessment']
        
        # Header
        self.console.print("\n")
        self.console.print(Panel.fit("🛡️ Ryha Malware Analyzer Report", style="bold cyan"))
        
        # File info
        file_info = f"""[bold]File:[/bold] {metadata['target_file']}
[bold]Analysis Time:[/bold] {metadata['timestamp']}
[bold]RMA Version:[/bold] {metadata['version']}"""
        
        self.console.print(Panel(file_info, title="📄 File Information", expand=False))
        
        # Risk assessment
        risk_color = {
            'LOW': 'green',
            'MODERATE': 'yellow', 
            'HIGH': 'orange',
            'CRITICAL': 'red'
        }.get(risk_assessment['overall_risk'], 'white')
        
        risk_info = f"""[bold]Overall Risk:[/bold] [{risk_color}]{risk_assessment['overall_risk']}[/{risk_color}]
[bold]Risk Score:[/bold] {risk_assessment['score']}/100
[bold]Confidence:[/bold] {risk_assessment['confidence']:.2f}
[bold]Total Detections:[/bold] {summary['total_detections']}"""
        
        self.console.print(Panel(risk_info, title="📊 Risk Assessment", expand=False))
        
        # Key findings
        if summary['key_findings']:
            findings_text = "\n".join([f"• {finding}" for finding in summary['key_findings']])
            self.console.print(Panel(findings_text, title="🔍 Key Findings", expand=False))
        
        # Risk factors
        if risk_assessment['risk_factors']:
            risk_table = Table(show_header=True, header_style="bold magenta")
            risk_table.add_column("Category", style="dim")
            risk_table.add_column("Severity", justify="center")
            risk_table.add_column("Description", style="cyan")
            risk_table.add_column("Score", justify="right")
            
            for factor in risk_assessment['risk_factors']:
                severity_style = {
                    'LOW': 'green',
                    'MODERATE': 'yellow',
                    'HIGH': 'orange', 
                    'CRITICAL': 'red'
                }.get(factor['severity'], 'white')
                
                risk_table.add_row(
                    factor['category'],
                    f"[{severity_style}]{factor['severity']}[/{severity_style}]",
                    factor['description'],
                    str(factor['score'])
                )
            
            self.console.print(Panel(risk_table, title="⚠️ Risk Factors"))
        
        # Recommendations
        if report_data['recommendations']:
            rec_text = "\n".join([f"• {rec}" for rec in report_data['recommendations']])
            self.console.print(Panel(rec_text, title="💡 Recommendations", style="blue"))
        
        self.console.print("\n")
    
    def get_timestamp(self) -> str:
        """Get formatted timestamp for filenames"""
        return datetime.now().strftime("%Y%m%d_%H%M%S")
