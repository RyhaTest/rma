# 🛡️ Ryha Malware Analyzer (RMA)

**Weaponized AI-powered malware detection, analysis, and auto-reporting framework**

A comprehensive command-line malware analysis engine that combines multiple analysis modules into a unified platform. RMA provides static analysis, IOC scanning, unpacking capabilities, and automated report generation for malware detection and analysis.

## ✨ Features

### ✅ Currently Available
- **🔍 Static Analysis** - YARA rule scanning, string extraction, hash generation, file type detection
- **🔐 IOC Scanning** - VirusTotal integration, ThreatFox support, threat intelligence gathering  
- **📦 Basic Unpacking** - UPX detection/unpacking, binwalk integration, entropy analysis
- **📊 Report Generation** - JSON, HTML, Markdown, and rich terminal outputs
- **⚙️ Auto Chain** - Full automated analysis pipeline

### 🚧 Coming Soon  
- **🧪 Dynamic Analysis** - Cuckoo/CAPE sandbox integration
- **🧠 Memory Analysis** - Volatility3 integration
- **🌐 Network Analysis** - Zeek/tshark integration

## 🚀 Quick Start

### Basic Usage
```bash
# Show help and available commands
python cli.py --help

# Static analysis of a file
python cli.py scan sample.exe --static

# Full comprehensive analysis
python cli.py analyze sample.exe --full --report json

# IOC scanning only
python cli.py scan hash.txt --ioc

# Show version information
python cli.py version
```

### Advanced Usage
```bash
# Generate HTML report
python cli.py analyze malware.exe --full --report html

# Upload to VirusTotal
python cli.py ioc sample.exe --upload vt

# Unpack executable
python cli.py scan packed.exe --unpack

# Multiple analysis types
python cli.py scan sample.exe --static --ioc --unpack
```

## 📋 Requirements

- Python 3.11+
- Required packages (auto-installed):
  - typer
  - rich  
  - pyyaml
  - python-magic
  - yara-python
  - requests
  - pefile

## ⚙️ Configuration

Configuration is managed through `config.yaml` and environment variables:

```yaml
# Set VirusTotal API key
export VIRUSTOTAL_API_KEY="your_api_key_here"

# Other environment variables
export RMA_LOG_LEVEL=INFO
export RMA_OUTPUT_DIR=reports
```

## 📊 Report Formats

RMA generates comprehensive reports in multiple formats:

- **Terminal** - Rich formatted console output with tables and colors
- **JSON** - Structured data for integration with other tools
- **Markdown** - Human-readable documentation format
- **HTML** - Web-ready reports with styling and interactive elements

## 🔍 Analysis Modules

### Static Analyzer
- File type detection using python-magic
- Hash calculation (MD5, SHA1, SHA256) 
- String extraction (ASCII, Unicode, URLs, IPs, domains)
- YARA rule matching with custom rule sets
- PE structure analysis with pefile
- Entropy calculation for packing detection
- Risk assessment scoring

### IOC Scanner  
- VirusTotal API integration for hash/file reputation
- ThreatFox malware family detection
- Threat intelligence aggregation
- Rate-limited API requests with proper error handling

### Unpacker
- UPX packer detection and unpacking
- Binwalk integration for embedded file extraction  
- Entropy-based packing detection
- Multiple unpacking strategies
- Suspicious PE section analysis

### Report Engine
- Risk level classification (LOW/MODERATE/HIGH/CRITICAL)
- Detailed findings and recommendations  
- Confidence scoring for analysis results
- Timestamped reports with metadata
- Multiple output formats

## 🏗️ Architecture

```
┌─────────────────────────┐
│    CLI Interface        │
├─────────────────────────┤
│    Auto Chain           │
├─────────────────────────┤
│ Static │ IOC  │ Unpacker │
│ Analyzer│Scanner│        │
├─────────────────────────┤
│    Report Generator     │
└─────────────────────────┘
```

## 📁 Directory Structure

```
ryha-malware-analyzer/
├── cli.py                 # Main CLI interface
├── core/                  # Analysis modules
│   ├── static_analyzer.py
│   ├── ioc_scanner.py  
│   ├── unpacker.py
│   ├── reporter.py
│   └── auto_chain.py
├── utils/                 # Utility functions
│   ├── hash_utils.py
│   └── config_loader.py
├── data/                  # YARA rules and signatures
│   └── yara_rules/
├── reports/               # Generated reports
├── logs/                  # Application logs
└── config.yaml           # Configuration file
```

## 🔐 Security & Privacy

- All analysis performed locally by default
- Optional API integrations with proper rate limiting
- Configurable file size limits and timeouts  
- Secure handling of potentially malicious files
- No data sent to external services without explicit consent

## 📈 Example Output

```
╭────────────────────────────────╮
│ 🛡️ Ryha Malware Analyzer Report │
╰────────────────────────────────╯
╭─── 📊 Risk Assessment ───╮
│ Overall Risk: MODERATE   │
│ Risk Score: 40/100       │  
│ Confidence: 0.90         │
│ Total Detections: 2      │
╰──────────────────────────╯
```

## 🤝 Contributing

This is a security analysis framework designed for malware research and incident response. Please use responsibly and in accordance with applicable laws.

## 📄 License

Built with ❤️ for the security community.

---

**⚠️ Disclaimer**: This tool is intended for legitimate security research and malware analysis purposes only. Users are responsible for complying with applicable laws and regulations.