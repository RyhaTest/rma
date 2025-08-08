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
from rich.tree import Tree
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.columns import Columns
from rich.align import Align
import logging
from .malware_classifier import MalwareClassifier

logger = logging.getLogger(__name__)

class Reporter:
    def __init__(self, config):
        self.config = config
        self.console = Console()
        self.classifier = MalwareClassifier(config)
    
    def generate_report(self, analysis_results: Dict[str, Any], file_path: str, output_format: str = "terminal") -> Dict[str, Any]:
        """Generate comprehensive report from analysis results with advanced malware classification"""
        # Perform advanced malware classification
        malware_classification = self.classifier.classify_malware(analysis_results)
        
        # Calculate enhanced risk assessment
        risk_assessment = self._generate_risk_assessment(analysis_results, malware_classification)
        
        report = {
            'metadata': {
                'tool': 'Ryha Malware Analyzer (RMA)',
                'version': '1.0.0',
                'timestamp': datetime.now().isoformat(),
                'target_file': os.path.basename(file_path),
                'full_path': os.path.abspath(file_path)
            },
            'summary': self._generate_summary(analysis_results, malware_classification),
            'malware_classification': malware_classification,
            'analysis_results': analysis_results,
            'risk_assessment': risk_assessment,
            'recommendations': self._generate_recommendations(analysis_results, risk_assessment, malware_classification)
        }
        
        # Output in requested format
        if output_format == "terminal":
            self._display_terminal_report(report)
        elif output_format == "json":
            self._save_json_report(report, file_path)
        elif output_format == "markdown":
            self._save_markdown_report(report, file_path)
        elif output_format == "html":
            self._save_html_report(report, file_path)
        
        return report
    
    def _generate_summary(self, results: Dict[str, Any], malware_classification: Dict[str, Any] = None) -> Dict[str, Any]:
        """Generate enhanced analysis summary with malware classification"""
        summary = {
            'modules_run': [],
            'total_detections': 0,
            'highest_risk_level': 'LOW',
            'key_findings': [],
            'malware_type': 'Unknown',
            'confidence': 0.0
        }
        
        # Add malware classification summary
        if malware_classification:
            summary['malware_type'] = malware_classification.get('primary_type', 'Unknown')
            summary['confidence'] = malware_classification.get('confidence', 0.0)
            summary['highest_risk_level'] = malware_classification.get('severity', 'LOW')
            
            # Add secondary types to key findings
            if malware_classification.get('secondary_types'):
                secondary_types = ', '.join(malware_classification['secondary_types'])
                summary['key_findings'].append(f"Secondary malware types: {secondary_types}")
        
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
    
    def _generate_risk_assessment(self, results: Dict[str, Any], malware_classification: Dict[str, Any] = None) -> Dict[str, Any]:
        """Generate detailed risk assessment with malware classification"""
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
    
    def _generate_recommendations(self, results: Dict[str, Any], risk_assessment: Dict[str, Any], 
                                malware_classification: Dict[str, Any] = None) -> List[str]:
        """Generate enhanced security recommendations based on malware classification"""
        recommendations = []
        
        # Base recommendations
        recommendations.extend([
            "Verify file source and legitimacy before execution",
            "Run file in isolated environment if analysis is required"
        ])
        
        # Classification-specific recommendations
        if malware_classification:
            malware_type = malware_classification.get('primary_type', '').lower()
            confidence = malware_classification.get('confidence', 0.0)
            
            if confidence > 0.7:
                if 'ransomware' in malware_type:
                    recommendations.extend([
                        "CRITICAL: Ransomware detected - DO NOT EXECUTE",
                        "Isolate system immediately if already executed",
                        "Check backup integrity and offline storage",
                        "Monitor network traffic for C&C communication"
                    ])
                elif 'banking' in malware_type or 'trojan' in malware_type:
                    recommendations.extend([
                        "Banking trojan detected - check financial accounts",
                        "Change all banking and financial passwords",
                        "Monitor credit reports and transactions",
                        "Enable 2FA on all financial accounts"
                    ])
                elif 'spyware' in malware_type or 'keylogger' in malware_type:
                    recommendations.extend([
                        "Spyware detected - assume all keystrokes compromised",
                        "Change all passwords from clean system",
                        "Check for unauthorized access to accounts",
                        "Review recent login activity"
                    ])
                elif 'rat' in malware_type or 'backdoor' in malware_type:
                    recommendations.extend([
                        "Remote access trojan detected - assume system compromised",
                        "Disconnect from network immediately",
                        "Perform full system forensics",
                        "Rebuild system from clean backups"
                    ])
                elif 'rootkit' in malware_type:
                    recommendations.extend([
                        "Rootkit detected - deep system compromise likely",
                        "Boot from external antivirus rescue disk",
                        "Perform low-level system scan",
                        "Consider complete system rebuild"
                    ])
            
            # Add behavioral indicators to recommendations
            behavioral_indicators = malware_classification.get('behavioral_indicators', [])
            if behavioral_indicators:
                recommendations.append("Behavioral analysis findings:")
                for indicator in behavioral_indicators[:3]:  # Top 3 indicators
                    recommendations.append(f"- {indicator.get('description', 'Unknown behavior')}")
        
        # Risk-based recommendations
        risk_level = risk_assessment.get('overall_risk', 'LOW')
        if risk_level in ['HIGH', 'CRITICAL']:
            recommendations.extend([
                "File matches malware signatures - DO NOT EXECUTE",
                "Submit to security team for detailed analysis",
                "Quarantine file immediately"
            ])
        elif risk_level == 'MODERATE':
            recommendations.extend([
                "Exercise caution - potential security risk detected",
                "Consider additional analysis before execution"
            ])
        
        return recommendations
    
    def _display_terminal_report(self, report: Dict[str, Any]):
        """Display comprehensive terminal report with malware classification"""
        metadata = report['metadata']
        summary = report['summary']
        classification = report['malware_classification']
        risk_assessment = report['risk_assessment']
        
        # Header
        self.console.print("\n")
        self.console.print(Panel.fit(
            f"[bold cyan]🛡️  RYHA MALWARE ANALYZER - ANALYSIS REPORT[/bold cyan]\n"
            f"[white]File: {metadata['target_file']}[/white]\n"
            f"[dim]Analyzed: {metadata['timestamp'][:19]}[/dim]",
            border_style="cyan"
        ))
        
        # Malware Classification Section
        if classification['primary_type'] != 'Unknown':
            severity_color = {
                'LOW': 'green', 'MEDIUM': 'yellow', 'HIGH': 'orange3', 'CRITICAL': 'red'
            }.get(classification.get('severity', 'LOW'), 'white')
            
            confidence_bar = "█" * int(classification['confidence'] * 10) + "░" * (10 - int(classification['confidence'] * 10))
            
            classification_panel = Panel(
                f"[bold {severity_color}]🦠 {classification['primary_type'].upper()}[/bold {severity_color}]\n"
                f"[white]Confidence: {classification['confidence']:.2%} [{confidence_bar}][/white]\n"
                f"[white]Severity: [bold {severity_color}]{classification['severity']}[/bold {severity_color}][/white]\n" +
                (f"[dim]Secondary Types: {', '.join(classification['secondary_types'])}[/dim]" 
                 if classification['secondary_types'] else ""),
                title="🎯 MALWARE CLASSIFICATION",
                border_style=severity_color
            )
            self.console.print(classification_panel)
        
        # Summary Table
        summary_table = Table(title="📊 ANALYSIS SUMMARY", border_style="blue")
        summary_table.add_column("Metric", style="cyan")
        summary_table.add_column("Value", style="white")
        
        summary_table.add_row("Modules Run", ", ".join(summary['modules_run']))
        summary_table.add_row("Total Detections", str(summary['total_detections']))
        summary_table.add_row("Risk Level", f"[bold red]{summary['highest_risk_level']}[/bold red]")
        
        if summary.get('malware_type'):
            summary_table.add_row("Malware Type", summary['malware_type'])
            summary_table.add_row("Detection Confidence", f"{summary['confidence']:.1%}")
        
        self.console.print(summary_table)
        
        # Behavioral Indicators
        if classification.get('behavioral_indicators'):
            indicators_tree = Tree("🔍 BEHAVIORAL INDICATORS")
            for indicator in classification['behavioral_indicators']:
                severity_emoji = {'critical': '🔴', 'high': '🟠', 'medium': '🟡', 'low': '🟢'}.get(
                    indicator.get('severity', 'medium'), '🔵')
                indicators_tree.add(f"{severity_emoji} {indicator.get('description', 'Unknown')}")
            self.console.print(Panel(indicators_tree, border_style="yellow"))
        
        # Risk Assessment
        risk_color = {
            'LOW': 'green', 'MODERATE': 'yellow', 'HIGH': 'orange3', 'CRITICAL': 'red'
        }.get(risk_assessment['overall_risk'], 'white')
        
        risk_table = Table(title="⚠️  RISK ASSESSMENT", border_style=risk_color)
        risk_table.add_column("Risk Factor", style="cyan")
        risk_table.add_column("Severity", justify="center")
        risk_table.add_column("Description", style="white")
        risk_table.add_column("Score", justify="right")
        
        for factor in risk_assessment['risk_factors']:
            severity_style = {
                'LOW': '[green]LOW[/green]',
                'MODERATE': '[yellow]MODERATE[/yellow]',
                'HIGH': '[orange3]HIGH[/orange3]',
                'CRITICAL': '[red]CRITICAL[/red]'
            }.get(factor['severity'], factor['severity'])
            
            risk_table.add_row(
                factor['category'],
                severity_style,
                factor['description'],
                str(factor['score'])
            )
        
        risk_table.add_row("", "", "", "", end_section=True)
        risk_table.add_row(
            "[bold]TOTAL RISK SCORE[/bold]",
            f"[bold {risk_color}]{risk_assessment['overall_risk']}[/bold {risk_color}]",
            f"Overall threat level: {risk_assessment['overall_risk']}",
            f"[bold]{risk_assessment['score']}/100[/bold]"
        )
        
        self.console.print(risk_table)
        
        # Recommendations
        if report.get('recommendations'):
            recommendations_text = "\n".join([f"• {rec}" for rec in report['recommendations']])
            self.console.print(Panel(
                recommendations_text,
                title="💡 SECURITY RECOMMENDATIONS",
                border_style="green"
            ))
        
        self.console.print(f"\n[dim]Report generated by RMA v{metadata['version']}[/dim]")
    
    def _save_json_report(self, report: Dict[str, Any], file_path: str):
        """Save report as JSON file"""
        import json
        
        os.makedirs("reports/json", exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"reports/json/{Path(file_path).stem}_{timestamp}.json"
        
        with open(filename, 'w') as f:
            json.dump(report, f, indent=2, default=str)
        
        self.console.print(f"[green]✅ JSON report saved to: {filename}[/green]")
    
    def _save_markdown_report(self, report: Dict[str, Any], file_path: str):
        """Save report as Markdown file"""
        os.makedirs("reports/markdown", exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"reports/markdown/{Path(file_path).stem}_{timestamp}.md"
        
        md_content = self._generate_markdown_content(report)
        
        with open(filename, 'w') as f:
            f.write(md_content)
        
        self.console.print(f"[green]✅ Markdown report saved to: {filename}[/green]")
    
    def _save_html_report(self, report: Dict[str, Any], file_path: str):
        """Save report as HTML file"""
        os.makedirs("reports/html", exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"reports/html/{Path(file_path).stem}_{timestamp}.html"
        
        html_content = self._generate_html_content(report)
        
        with open(filename, 'w') as f:
            f.write(html_content)
        
        self.console.print(f"[green]✅ HTML report saved to: {filename}[/green]")
    
    def _generate_markdown_content(self, report: Dict[str, Any]) -> str:
        """Generate markdown content for report"""
        metadata = report['metadata']
        summary = report['summary']
        classification = report.get('malware_classification', {})
        risk_assessment = report['risk_assessment']
        recommendations = report.get('recommendations', [])
        
        md_lines = [
            "# 🛡️ Ryha Malware Analyzer Report",
            "",
            "## 📁 File Information",
            f"- **File**: {metadata['target_file']}",
            f"- **Path**: {metadata['full_path']}",
            f"- **Analysis Time**: {metadata['timestamp']}",
            f"- **RMA Version**: {metadata['version']}",
            ""
        ]
        
        # Malware Classification
        if classification.get('primary_type') != 'Unknown':
            md_lines.extend([
                "## 🦠 Malware Classification",
                f"- **Primary Type**: {classification['primary_type']}",
                f"- **Confidence**: {classification['confidence']:.2%}",
                f"- **Severity**: {classification['severity']}",
            ])
            
            if classification.get('secondary_types'):
                md_lines.append(f"- **Secondary Types**: {', '.join(classification['secondary_types'])}")
            
            md_lines.append("")
            
            # Behavioral Indicators
            if classification.get('behavioral_indicators'):
                md_lines.extend([
                    "### 🔍 Behavioral Indicators",
                    ""
                ])
                for indicator in classification['behavioral_indicators']:
                    md_lines.append(f"- **{indicator.get('rule', 'Unknown')}**: {indicator.get('description', 'No description')}")
                md_lines.append("")
        
        # Summary
        md_lines.extend([
            "## 📊 Summary",
            f"- **Risk Level**: {summary['highest_risk_level']}",
            f"- **Total Detections**: {summary['total_detections']}",
            f"- **Modules Run**: {', '.join(summary['modules_run'])}",
            ""
        ])
        
        if summary.get('key_findings'):
            md_lines.extend([
                "### Key Findings",
            ])
            for finding in summary['key_findings']:
                md_lines.append(f"- {finding}")
            md_lines.append("")
        
        # Risk Assessment
        md_lines.extend([
            "## ⚠️ Risk Assessment",
            f"- **Overall Risk**: {risk_assessment['overall_risk']}",
            f"- **Risk Score**: {risk_assessment['score']}/100",
            f"- **Confidence**: {risk_assessment['confidence']:.2f}",
            ""
        ])
        
        if risk_assessment.get('risk_factors'):
            md_lines.extend([
                "### Risk Factors",
            ])
            for factor in risk_assessment['risk_factors']:
                md_lines.append(f"- **{factor['category']}** ({factor['severity']}): {factor['description']}")
            md_lines.append("")
        
        # Recommendations
        if recommendations:
            md_lines.extend([
                "## 💡 Recommendations",
            ])
            for rec in recommendations:
                md_lines.append(f"- {rec}")
            md_lines.append("")
        
        return "\n".join(md_lines)
    
    def _generate_html_content(self, report: Dict[str, Any]) -> str:
        """Generate HTML content for report"""
        metadata = report['metadata']
        classification = report.get('malware_classification', {})
        risk_assessment = report['risk_assessment']
        
        # Determine colors based on risk level
        risk_color = {
            'LOW': '#28a745', 'MODERATE': '#ffc107', 'HIGH': '#fd7e14', 'CRITICAL': '#dc3545'
        }.get(risk_assessment['overall_risk'], '#6c757d')
        
        html_content = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>RMA Analysis Report - {metadata['target_file']}</title>
    <style>
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 0; padding: 20px; background-color: #f8f9fa; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 10px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }}
        .header {{ text-align: center; margin-bottom: 30px; padding: 20px; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; border-radius: 10px; }}
        .classification {{ background: {risk_color}; color: white; padding: 20px; border-radius: 8px; margin: 20px 0; }}
        .risk-badge {{ display: inline-block; padding: 5px 15px; border-radius: 20px; color: white; font-weight: bold; background: {risk_color}; }}
        .confidence-bar {{ width: 100%; height: 20px; background: #e9ecef; border-radius: 10px; overflow: hidden; }}
        .confidence-fill {{ height: 100%; background: #28a745; transition: width 0.3s ease; }}
        .metrics {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 20px; margin: 20px 0; }}
        .metric {{ background: #f8f9fa; padding: 15px; border-radius: 8px; border-left: 4px solid #007bff; }}
        .recommendations {{ background: #d4edda; padding: 20px; border-radius: 8px; border-left: 4px solid #28a745; }}
        .behavioral-indicators {{ background: #fff3cd; padding: 20px; border-radius: 8px; border-left: 4px solid #ffc107; }}
        ul {{ list-style-type: none; padding: 0; }}
        li {{ padding: 8px 0; border-bottom: 1px solid #dee2e6; }}
        li:last-child {{ border-bottom: none; }}
        .severity-critical {{ color: #dc3545; font-weight: bold; }}
        .severity-high {{ color: #fd7e14; font-weight: bold; }}
        .severity-medium {{ color: #ffc107; font-weight: bold; }}
        .severity-low {{ color: #28a745; font-weight: bold; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ Ryha Malware Analyzer Report</h1>
            <p>File: <strong>{metadata['target_file']}</strong></p>
            <p>Analysis Date: {metadata['timestamp'][:19]}</p>
        </div>
"""
        
        # Add malware classification section
        if classification.get('primary_type') != 'Unknown':
            confidence_percent = int(classification['confidence'] * 100)
            html_content += f"""
        <div class="classification">
            <h2>🦠 Malware Classification</h2>
            <h3>{classification['primary_type']}</h3>
            <p><strong>Confidence:</strong> {classification['confidence']:.1%}</p>
            <div class="confidence-bar">
                <div class="confidence-fill" style="width: {confidence_percent}%"></div>
            </div>
            <p><strong>Severity:</strong> <span class="risk-badge">{classification['severity']}</span></p>
"""
            
            if classification.get('secondary_types'):
                html_content += f"<p><strong>Secondary Types:</strong> {', '.join(classification['secondary_types'])}</p>"
            
            html_content += "</div>"
        
        # Add risk assessment
        html_content += f"""
        <div class="metrics">
            <div class="metric">
                <h4>Overall Risk</h4>
                <span class="risk-badge">{risk_assessment['overall_risk']}</span>
            </div>
            <div class="metric">
                <h4>Risk Score</h4>
                <p>{risk_assessment['score']}/100</p>
            </div>
            <div class="metric">
                <h4>Total Detections</h4>
                <p>{report['summary']['total_detections']}</p>
            </div>
        </div>
"""
        
        # Add behavioral indicators
        if classification.get('behavioral_indicators'):
            html_content += """
        <div class="behavioral-indicators">
            <h3>🔍 Behavioral Indicators</h3>
            <ul>
"""
            for indicator in classification['behavioral_indicators']:
                severity_class = f"severity-{indicator.get('severity', 'medium')}"
                html_content += f'<li class="{severity_class}">• {indicator.get("description", "Unknown behavior")}</li>'
            
            html_content += "</ul></div>"
        
        # Add recommendations
        if report.get('recommendations'):
            html_content += """
        <div class="recommendations">
            <h3>💡 Security Recommendations</h3>
            <ul>
"""
            for rec in report['recommendations']:
                html_content += f"<li>• {rec}</li>"
            
            html_content += "</ul></div>"
        
        html_content += f"""
        <hr style="margin: 30px 0;">
        <p style="text-align: center; color: #6c757d;">
            Report generated by RMA v{metadata['version']} on {metadata['timestamp'][:19]}
        </p>
    </div>
</body>
</html>
"""
        
        return html_content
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
