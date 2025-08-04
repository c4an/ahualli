# Ahualli - Security Research Intelligence Pipeline

[![Python](https://img.shields.io/badge/Python-3.11+-blue.svg)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Ahualli** is a comprehensive security intelligence pipeline that automatically collects, analyzes, and operationalizes cybersecurity research from conference presentations. The name "Ahualli" comes from Nahuatl, meaning "the one who has water" - symbolizing the flow and collection of security knowledge.

## 🎯 Project Overview

This pipeline transforms raw security conference presentations into actionable intelligence through four core components:

1. **🔍 PDF Collection** (`create_url_list.py`) - Harvests presentations from conferences
2. **📊 Intelligence Analysis** (`artifact_gen.py`) - Extracts techniques, tools, and references  
3. **🔗 Workflow Generation** (`ahualli_enhanced.py`) - Creates data-driven attack workflows
4. **🎯 Interactive Testing** (`ahualli_internal_orchestrator_interactive.py`) - Guided technique selection with intelligent recommendations

## 🏗️ Architecture

```
┌─ Conference PDFs ─┐    ┌─ Analysis Engine ─┐    ┌─ Intelligence Products ─┐
│ • DEF CON         │ -> │ • PDF Parsing      │ -> │ • Enhanced Workflows    │
│ • TROOPERS        │    │ • Tool Extraction  │    │ • Validated Techniques  │  
│ • BlackHat        │    │ • Repo Analysis    │    │ • Automated Testing     │
└───────────────────┘    └────────────────────┘    └─────────────────────────┘
```

## 🚀 Quick Start

### 1. Installation

```bash
git clone https://github.com/username/ahualli.git
cd ahualli

# Install Python dependencies
pip install -r requirements.txt

# Install security testing tools (Kali Linux recommended)
sudo apt update && sudo apt install -y python3-pip bloodhound neo4j
python3 -m pip install --upgrade impacket netexec certipy-ad bloodhound-python

# Optional: Set GitHub token for enhanced data collection
export GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```

### 2. Complete Workflow (Recommended)

```bash
# Step 1: Collect conference PDFs
python create_url_list.py
# Output: pdf_urls.csv (~300+ PDFs)

# Step 2: Analyze PDF content and extract intelligence
python artifact_gen.py
# Output: artifacts/ directory with analysis results

# Step 3: Generate enhanced attack workflows
python ahualli_enhanced.py
# Output: enhanced_offensive_workflow.json

# Step 4: Interactive penetration testing (recommended)
python ahualli_internal_orchestrator_interactive.py --interactive \
  --dc-ip 192.168.1.10 --domain LAB.LOCAL \
  --targets 192.168.1.0/24 \
  --out-dir runs/interactive_test

# Alternative: Legacy automated testing
python ahualli_internal_orchestrator_interactive.py \
  --graph-json enhanced_offensive_workflow.json \
  --dc-ip 192.168.1.10 --domain LAB.LOCAL \
  --targets 192.168.1.0/24 \
  --username "lab\\testuser" --password "P@ssw0rd!" \
  --out-dir runs/test_run_01 \
  --enable-adcs --enable-enhanced-bh --enable-coercion
```

### 3. Individual Components

```bash
# PDF collection only
python create_url_list.py

# Analysis only (requires pdf_urls.csv)
python artifact_gen.py --test-run 10

# Workflow generation only (requires artifacts/)
python ahualli_enhanced.py --render-png false

# Interactive testing (guided technique selection)
python ahualli_internal_orchestrator_interactive.py --interactive --help

# Legacy testing (automated execution)
python ahualli_internal_orchestrator_interactive.py --help
```

## 📁 Project Structure

```
├── README.md                              # This file
├── requirements.txt                       # Python dependencies
├── 
├── 🔍 PDF COLLECTION
├── create_url_list.py                    # Multi-conference PDF harvester
├── pdf_urls.csv                          # Generated PDF database
├── 
├── 📊 INTELLIGENCE ANALYSIS
├── artifact_gen.py                       # PDF analysis & extraction
├── artifacts/                            # Generated intelligence
│   ├── summary.jsonl                     # Per-PDF analysis
│   ├── topic_index.csv                   # Topic classification
│   ├── tools_and_techniques.csv          # Extracted tools
│   └── processing_stats.json             # Analysis statistics
├── 
├── 🔗 WORKFLOW GENERATION
├── ahualli_enhanced.py                   # Conference-validated workflows
├── enhanced_offensive_workflow.json      # Generated attack workflows
├── offensive_workflow_ids.json           # Standard format workflow
├── 
├── 🎯 INTERACTIVE TESTING (NEW)
├── ahualli_internal_orchestrator_interactive.py  # Interactive guided testing
├── interactive_menu.py                   # Menu system and technique selection
├── enhanced_credential_handlers.py       # Advanced credential acquisition
├── INTERACTIVE_MENU_GUIDE.md             # Complete interactive system guide
├── IMPLEMENTATION_SUMMARY.md             # Technical implementation details
├── 
├── 📚 LEGACY & COMPATIBILITY
├── ahualli_internal_orchestrator.py     # Original automated testing
├── ENHANCED_CREDENTIAL_GUIDE.md          # Enhanced credential techniques guide
├── PROJECT_STATUS.md                     # Project consolidation status
└── runs/                                 # Execution outputs
```

## 🎯 Interactive Menu System

**NEW in v2.0** - The enhanced orchestrator now features an intelligent interactive menu system that replaces complex command-line flags with contextual technique selection.

### 🌟 Key Features

- **📊 Phase-Aware Recommendations** - Only shows techniques relevant to your current testing phase
- **🧠 Conference Intelligence** - Recommendations based on analysis of 359 security presentations  
- **⚡ Real-Time State Management** - Automatic phase progression as you discover credentials and hosts
- **🛡️ Risk Assessment** - Clear visual indicators (🟢🟡🔴) for operational security
- **🔧 Tool Verification** - Automatic checking of required tool availability

### 🎭 Testing Phases

The interactive system organizes techniques into 6 contextual phases:

1. **🔍 No Credentials** - Initial access and credential acquisition
2. **🎯 Credential Discovery** - Expand credential collection
3. **🌐 Lateral Movement** - Find admin access and spread laterally
4. **⬆️ Privilege Escalation** - Gain higher privileges  
5. **🔒 Persistence** - Maintain access and establish backdoors
6. **🚀 Advanced Techniques** - Sophisticated conference-validated attacks

### 🚀 Quick Interactive Demo

```bash
# Launch interactive mode
python ahualli_internal_orchestrator_interactive.py --interactive \
  --dc-ip 192.168.1.10 --domain ACME.LOCAL --targets 192.168.1.0/24 \
  --out-dir runs/demo

# The system will display:
# 🎯 TOP RECOMMENDATIONS based on your current phase
# 📋 ALL AVAILABLE TECHNIQUES with risk indicators  
# 🔧 OTHER OPTIONS for state management and details
```

For complete interactive system documentation, see [INTERACTIVE_MENU_GUIDE.md](INTERACTIVE_MENU_GUIDE.md).

## 🧰 Component Details

### PDF Collection Engine (`create_url_list.py`)

**Supported Conferences:**
- ✅ **DEF CON** (2020-2024) - 326 presentations
- ✅ **TROOPERS** (2025) - 33 presentations  
- ⚠️ **BlackHat** - Infrastructure ready (awaiting accessible PDFs)

**Key Features:**
- Selenium-based JavaScript rendering
- Conference-specific metadata extraction
- Robust error handling and retry mechanisms
- Intelligent URL parsing and deduplication

### Intelligence Analysis (`artifact_gen.py`)

**PDF Processing:**
- Full-text extraction using PyMuPDF
- Tool and technique identification
- GitHub repository extraction
- Topic classification and confidence scoring

**Enhanced Features:**
- Parallel processing with caching
- Conference presentation validation
- Error recovery and retry logic
- Structured output formats

**Generated Artifacts:**
- `summary.jsonl` - Complete per-PDF analysis
- `topic_index.csv` - Binary topic classification matrix
- `tools_and_techniques.csv` - Tool frequency and validation data
- `processing_stats.json` - Analysis metrics and statistics

### Enhanced Workflow Generator (`ahualli_enhanced.py`)

**Conference Intelligence Integration:**
- Real tool usage data from 359 presentations
- GitHub repository links from security research
- Updated MITRE ATT&CK technique mappings
- Conference validation scores for techniques

**Attack Chain Categories:**
1. Social Engineering
2. External Penetration Testing  
3. Application & API Testing
4. Internal Network Testing
5. Cloud & Container Security
6. Red Team Operations

**Enhanced Features:**
- Tool ranking by conference mentions
- Confidence scoring based on presentation frequency
- Real GitHub repositories from research
- Updated for 2021-2025 security landscape

### Interactive Testing Orchestrator (`ahualli_internal_orchestrator_interactive.py`)

**🎯 Interactive Mode Features:**
- **Contextual technique selection** based on current testing phase
- **Intelligent recommendations** from 359 conference presentations
- **Real-time state management** with automatic phase progression
- **Risk assessment** with clear visual indicators (🟢🟡🔴)
- **Tool verification** and prerequisite checking

**🧠 Testing Phases:**
1. **No Credentials** - Initial access and credential acquisition
2. **Credential Discovery** - Expand credential collection
3. **Lateral Movement** - Find admin access and spread
4. **Privilege Escalation** - Gain higher privileges
5. **Advanced Techniques** - Sophisticated conference-validated attacks

**🌟 Integrated Techniques (14 total):**
- Enhanced Network Discovery (IPv6, mDNS, LLMNR)
- LDAP Credential Discovery and password mining
- Advanced Responder attacks with hash cracking
- Configuration credential harvesting
- AS-REP Roasting and Kerberoasting
- NetExec admin sweeps and lateral movement
- Secretsdump credential extraction
- ADCS certificate abuse (ESC1-ESC8)
- Enhanced BloodHound collection
- DCSync and domain compromise
- NTLM coercion attacks
- Internal phishing infrastructure setup

**Usage:**
```bash
# Interactive Mode (Recommended)
python ahualli_internal_orchestrator_interactive.py --interactive \
  --dc-ip 192.168.56.10 --domain ACME.LOCAL \
  --targets 192.168.56.0/24 \
  --out-dir runs/interactive

# Legacy Automated Mode
python ahualli_internal_orchestrator_interactive.py \
  --graph-json enhanced_offensive_workflow.json \
  --dc-ip 192.168.56.10 --domain ACME.LOCAL \
  --targets 192.168.56.0/24 \
  --username 'acme\\pentester' --password 'Complex!Pass123' \
  --out-dir runs/comprehensive \
  --enable-adcs --enable-enhanced-bh --enable-coercion
```

## 📊 Intelligence Insights

Based on analysis of **359 conference presentations**:

### Top Conference-Validated Tools
1. **BloodHound** - 24 mentions (Internal Network)
2. **Responder** - 17 mentions (NTLM attacks)
3. **ROADtools** - 15 mentions (Azure/M365)
4. **AADInternals** - 13 mentions (Azure/M365)
5. **Metasploit** - 10 mentions (Multiple categories)

### Research Activity by Category
- **Cloud/Container**: 160 presentations (🔥 Highest priority)
- **Red Team Operations**: 140 presentations
- **Application Security**: 74 presentations
- **Internal Network**: 38 presentations

### Conference Coverage
- **DEF CON 2021-2024**: 326 presentations
- **TROOPERS 2025**: 33 presentations
- **Total GitHub repos identified**: 435 unique repositories

## 🔧 Advanced Configuration

### Custom Conference Sources

Add new conferences by extending `create_url_list.py`:

```python
def crawl_custom_conference():
    """Add your conference crawling logic here"""
    urls = []
    # Your implementation
    return urls
```

### Analysis Customization

Modify topic classification in `artifact_gen.py`:

```python
PRIORITY_TOPICS = [
    "your_custom_topic", "another_topic",
    # Add your specialized topics
]
```

### Interactive vs Legacy Mode

**🎯 Interactive Mode (Recommended):**
```bash
# Guided technique selection with contextual recommendations
python ahualli_internal_orchestrator_interactive.py --interactive \
  --dc-ip 192.168.1.10 --domain ACME.LOCAL --targets 192.168.1.0/24 \
  --out-dir runs/interactive

# Benefits:
# ✅ Contextual technique recommendations
# ✅ Real-time state updates and phase progression  
# ✅ Risk assessment and duration estimates
# ✅ Tool availability checking
# ✅ No need to remember complex flags
```

**⚙️ Legacy Mode (Automation):**
```bash
# Traditional automated execution with flags
python ahualli_internal_orchestrator_interactive.py \
  --graph-json enhanced_offensive_workflow.json \
  --enable-adcs           # Certificate abuse attacks
  --enable-enhanced-bh    # Advanced BloodHound collection
  --enable-coercion       # NTLM coercion techniques
  --enable-net-discovery  # Enhanced network discovery
  --enable-ldap-creds     # LDAP credential discovery
  --enable-responder-advanced  # Advanced Responder attacks
  --enable-config-harvest # Configuration credential harvesting
  --enable-phishing-setup # Internal phishing infrastructure
```

## 🛡️ Security & Ethics

**⚠️ IMPORTANT DISCLAIMERS:**

- **🔒 Authorized Use Only** - All testing requires explicit authorization
- **🎓 Educational Purpose** - Designed for security research and defense
- **📚 Legal Compliance** - Users must comply with applicable laws
- **🔍 Responsible Disclosure** - Report vulnerabilities responsibly

**Ethical Guidelines:**
- Only test systems you own or have explicit permission to test
- Use findings to improve defensive capabilities
- Respect conference presentation copyrights
- Follow responsible disclosure practices

## 🐛 Troubleshooting

### Common Issues

**PDF Collection:**
```bash
# SSL/TLS errors
pip install --upgrade certifi requests urllib3

# Selenium issues
sudo apt install chromium-browser chromium-chromedriver
```

**Analysis Performance:**
```bash
# Large collections
python artifact_gen.py --workers 8 --timeout 60
```

**Interactive System:**
```bash
# Test the interactive menu
python interactive_menu.py

# Check technique details and recommendations
python ahualli_internal_orchestrator_interactive.py --interactive --help
```

**Orchestrator Dependencies:**
```bash
# Security tools
pip install impacket netexec certipy-ad bloodhound-python

# System tools (Kali Linux)
sudo apt install -y responder enum4linux ldap-utils nmap avahi-utils

# PowerShell modules (if using Azure features)
pwsh -Command "Install-Module AADInternals -Force"
```

### Debug Mode

```bash
# Enable verbose logging
python [script].py --verbose

# Test with limited data
python artifact_gen.py --test-run 5
```

## 🤝 Contributing

Contributions welcome! Priority areas:

**🎯 Interactive System Enhancements:**
- [ ] Web-based interface for remote technique selection
- [ ] Custom technique integration framework
- [ ] Saved session management and resumption
- [ ] Team collaboration features
- [ ] Advanced reporting and analytics

**📊 Intelligence & Analysis:**
- [ ] Additional conference sources (BSides, SANS, etc.)
- [ ] Enhanced NLP analysis with transformer models
- [ ] Real-time threat intelligence feeds integration
- [ ] Automated technique success rate updates

**🚀 Platform & Integration:**
- [ ] Cloud-native deployment options
- [ ] Integration with SIEM/SOAR platforms
- [ ] Docker containerization
- [ ] CI/CD pipeline integration

### Development Setup

```bash
# Development dependencies
pip install -r requirements.txt

# Code formatting
black *.py
flake8 *.py

# Testing
python -m pytest tests/ # (when available)
```

## 📜 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- **Conference Organizations** - DEF CON, TROOPERS, BlackHat for sharing research
- **Security Community** - Researchers and practitioners contributing knowledge
- **Open Source Tools** - Impacket, BloodHound, Selenium, PyMuPDF, and many others
- **Bishop Fox** - For Sliver C2 framework and security research leadership

## 📞 Support

- **Issues**: [GitHub Issues](https://github.com/username/ahualli/issues)
- **Discussions**: [GitHub Discussions](https://github.com/username/ahualli/discussions)
- **Security**: Report security issues privately to security@example.com

---

**⚡ "Knowledge flows like water - collect it, channel it, use it wisely."**

*Enhanced with intelligence from 359 security conference presentations*