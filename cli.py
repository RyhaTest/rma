#!/usr/bin/env python3
"""
Ryha Malware Analyzer (RMA) - Command Line Interface
Weaponized AI-powered malware detection, analysis, and auto-reporting framework
"""

import os
import sys
import typer
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.progress import track
from typing import Optional, List

from core.static_analyzer import StaticAnalyzer
from core.ioc_scanner import IOCScanner
from core.unpacker import Unpacker
from core.reporter import Reporter
from core.auto_chain import AutoChain
from utils.config_loader import ConfigLoader

app = typer.Typer(
    name="rma",
    help="Ryha Malware Analyzer - Advanced malware detection and analysis framework",
    epilog="For more information, visit: https://github.com/ryha/malware-analyzer"
)
console = Console()

# Initialize global components
config = ConfigLoader()

@app.command("scan")
def scan_file(
    file_path: str = typer.Argument(..., help="Path to the file to analyze"),
    static: bool = typer.Option(False, "--static", "-s", help="Perform static analysis only"),
    ioc: bool = typer.Option(False, "--ioc", "-i", help="Perform IOC scanning only"),
    unpack: bool = typer.Option(False, "--unpack", "-u", help="Attempt to unpack file"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Output file path"),
    format: str = typer.Option("terminal", "--format", "-f", help="Output format (terminal, json, markdown)")
):
    """Scan a single file with specified analysis modules"""
    
    if not os.path.exists(file_path):
        console.print(f"[red]Error: File '{file_path}' not found[/red]")
        raise typer.Exit(1)
    
    console.print(f"[cyan]Analyzing file: {file_path}[/cyan]")
    
    results = {}
    
    # Static analysis
    if static or (not ioc and not unpack):
        with console.status("[bold green]Running static analysis..."):
            analyzer = StaticAnalyzer(config)
            results['static'] = analyzer.analyze(file_path)
    
    # IOC scanning
    if ioc:
        with console.status("[bold blue]Scanning IOCs..."):
            scanner = IOCScanner(config)
            results['ioc'] = scanner.scan(file_path)
    
    # Unpacking
    if unpack:
        with console.status("[bold yellow]Attempting to unpack..."):
            unpacker = Unpacker(config)
            results['unpacker'] = unpacker.analyze(file_path)
    
    # Generate report
    reporter = Reporter(config)
    report_data = reporter.generate_report(results, file_path)
    
    if format == "json":
        if output:
            reporter.save_json_report(report_data, output)
            console.print(f"[green]JSON report saved to: {output}[/green]")
        else:
            console.print_json(data=report_data)
    elif format == "markdown":
        if output:
            reporter.save_markdown_report(report_data, output)
            console.print(f"[green]Markdown report saved to: {output}[/green]")
        else:
            console.print(reporter.format_markdown_report(report_data))
    else:
        # Terminal output
        reporter.display_terminal_report(report_data)

@app.command("analyze")
def full_analyze(
    file_path: str = typer.Argument(..., help="Path to the file to analyze"),
    full: bool = typer.Option(False, "--full", help="Run full analysis pipeline"),
    report: str = typer.Option("terminal", "--report", help="Report format (terminal, json, html, markdown)")
):
    """Run comprehensive malware analysis"""
    
    if not os.path.exists(file_path):
        console.print(f"[red]Error: File '{file_path}' not found[/red]")
        raise typer.Exit(1)
    
    console.print(f"[bold cyan]Starting comprehensive analysis of: {file_path}[/bold cyan]")
    
    # Initialize auto-chain for full pipeline
    auto_chain = AutoChain(config)
    
    with console.status("[bold green]Running full analysis pipeline..."):
        results = auto_chain.run_full_analysis(file_path)
    
    # Generate and display report
    reporter = Reporter(config)
    report_data = reporter.generate_report(results, file_path)
    
    # Save report based on format
    timestamp = reporter.get_timestamp()
    filename = Path(file_path).stem
    
    if report == "json":
        output_path = f"reports/json/{filename}_{timestamp}.json"
        os.makedirs("reports/json", exist_ok=True)
        reporter.save_json_report(report_data, output_path)
        console.print(f"[green]JSON report saved to: {output_path}[/green]")
    elif report == "markdown":
        output_path = f"reports/markdown/{filename}_{timestamp}.md"
        os.makedirs("reports/markdown", exist_ok=True)
        reporter.save_markdown_report(report_data, output_path)
        console.print(f"[green]Markdown report saved to: {output_path}[/green]")
    elif report == "html":
        output_path = f"reports/html/{filename}_{timestamp}.html"
        os.makedirs("reports/html", exist_ok=True)
        reporter.save_html_report(report_data, output_path)
        console.print(f"[green]HTML report saved to: {output_path}[/green]")
    else:
        reporter.display_terminal_report(report_data)

@app.command("ioc")
def ioc_operations(
    target: str = typer.Argument(..., help="File path or hash to scan"),
    scan: bool = typer.Option(False, "--scan", help="Scan IOCs"),
    upload: Optional[str] = typer.Option(None, "--upload", help="Upload to service (vt, hybrid)")
):
    """IOC scanning and threat intelligence operations"""
    
    scanner = IOCScanner(config)
    
    if upload == "vt":
        console.print("[cyan]Uploading to VirusTotal...[/cyan]")
        if os.path.exists(target):
            result = scanner.upload_to_virustotal(target)
            console.print(f"[green]Upload successful. Scan ID: {result.get('scan_id')}[/green]")
        else:
            console.print("[red]File not found for upload[/red]")
    else:
        # Default scan operation
        with console.status("[bold blue]Scanning IOCs..."):
            results = scanner.scan(target)
        
        # Display results
        if results:
            console.print("[bold green]IOC Scan Results:[/bold green]")
            table = Table(show_header=True, header_style="bold magenta")
            table.add_column("Source", style="dim")
            table.add_column("Result", min_width=20)
            table.add_column("Details", style="cyan")
            
            for source, data in results.items():
                if isinstance(data, dict):
                    status = data.get('status', 'unknown')
                    details = str(data.get('details', ''))
                else:
                    status = str(data)
                    details = ''
                
                table.add_row(source, status, details)
            
            console.print(table)

@app.command("memory")
def memory_analyze(
    dump_path: str = typer.Argument(..., help="Path to memory dump file"),
    analyze: bool = typer.Option(True, "--analyze", help="Analyze memory dump")
):
    """Memory analysis operations (placeholder for future implementation)"""
    console.print("[yellow]Memory analysis module is planned for future release[/yellow]")
    console.print(f"[dim]Would analyze: {dump_path}[/dim]")

@app.command("net")
def network_analyze(
    pcap_path: str = typer.Argument(..., help="Path to PCAP file"),
    zeek: bool = typer.Option(False, "--zeek", help="Use Zeek for analysis")
):
    """Network traffic analysis (placeholder for future implementation)"""
    console.print("[yellow]Network analysis module is planned for future release[/yellow]")
    console.print(f"[dim]Would analyze: {pcap_path}[/dim]")

@app.command("version")
def show_version():
    """Show RMA version information"""
    console.print("[bold cyan]Ryha Malware Analyzer (RMA) v1.0[/bold cyan]")
    console.print("Weaponized AI-powered malware detection and analysis framework")
    console.print("\nModules available:")
    console.print("✅ Static Analysis")
    console.print("✅ IOC Scanning") 
    console.print("✅ Basic Unpacking")
    console.print("✅ Report Generation")
    console.print("🚧 Dynamic Analysis (coming soon)")
    console.print("🚧 Memory Analysis (coming soon)")
    console.print("🚧 Network Analysis (coming soon)")

if __name__ == "__main__":
    # Ensure required directories exist
    os.makedirs("logs", exist_ok=True)
    os.makedirs("reports", exist_ok=True)
    os.makedirs("reports/json", exist_ok=True)
    os.makedirs("reports/markdown", exist_ok=True)
    os.makedirs("reports/html", exist_ok=True)
    
    app()
