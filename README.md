# 🌆 Cyberpunk TI Analyzer

A web-based Threat Intelligence (TI) analyzer with a stunning Cyberpunk interface.
Analyzes indicators of compromise (IOCs) across multiple 
security databases in real-time.

## ✨ Features

- **Multi-source analysis**: VirusTotal, AbuseIPDB, Kaspersky OpenTIP
- **Supports**: SHA-256, SHA-1, MD5 hashes, IPv4 addresses, domains
- **Detailed reports**: File signatures, metadata, threat classifications, 
  WHOIS info, dynamic analysis results
- **Modern stack**: Flask backend + vanilla JS frontend
- **Self-hosted**: Runs locally, your data stays private

## 🎨 Themes

- **Cyberpunk**: Neon lights, scanlines, glitch effects, futuristic terminal

## 🛡️ TI Sources

| Source | Data Types | API Key Required |
|--------|-----------|------------------|
| VirusTotal | Hash, Domain, IP | ✅ Yes (free tier) |
| AbuseIPDB | IP | ✅ Yes (free tier) |
| Kaspersky OpenTIP | Hash, Domain, IP | ✅ Yes (free tier) |

## 🚀 Quick Start

```bash
git clone https://github.com/YOUR_USERNAME/cyberpunk-ti-analyzer.git
cd cyberpunk-ti-analyzer
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py