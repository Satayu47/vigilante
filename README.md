# Vigilante 🔍

A Python-based Threat Intelligence & Log Analysis tool for cybersecurity enthusiasts.

![Vigilante Logo](https://img.shields.io/badge/Vigilante-Cybersecurity%20Tool-red?style=flat-square&logo=shield)
![Python](https://img.shields.io/badge/Python-3.7+-blue?style=flat-square&logo=python)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)

## 🚀 Features

- **Log Analysis:** Parses web server logs (Common Log Format) to detect common web attacks like SQL Injection, XSS, Path Traversal, and known scanner user-agents.
- **IP Reputation Check:** Queries the AbuseIPDB API to get the reputation score of a single IP address.
- **Bulk IP Check:** Extracts all unique IP addresses from a log file and performs a reputation check on each one.
- **Detailed Reporting:** Generates comprehensive reports in both console and file formats.
- **Modular Design:** Easy to extend with additional detection rules and threat intelligence sources.

## 🛠️ Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/Satayu47/vigilante.git
   cd vigilante
   ```

2. **Install the required dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **(Optional) Get an API Key:**
   For full functionality, sign up for a free API key at [AbuseIPDB](https://www.abuseipdb.com/). Then, replace `YOUR_ABUSEIPDB_API_KEY_HERE` in `core/threat_intel.py` with your key.

## 📋 Usage

### Analyze a Log File
```bash
# Basic log analysis
python vigilante.py analyze -f data/sample_access.log

# Analyze with output report
python vigilante.py analyze -f data/sample_access.log -o report.txt
```

### Check IP Reputation
```bash
# Check a single IP address
python vigilante.py checkip 192.168.1.100
```

### Bulk IP Analysis
```bash
# Check all unique IPs from a log file
python vigilante.py bulkcheck -f data/sample_access.log
```

## 🏗️ Project Structure

```
vigilante/
├── README.md               # Project documentation
├── requirements.txt        # Python dependencies
├── vigilante.py            # Main script
├── core/
│   ├── __init__.py
│   ├── log_analyzer.py     # Handles log parsing and detection
│   └── threat_intel.py     # Handles API lookups
├── data/
│   └── sample_access.log   # Sample log file for testing
└── tests/
    ├── __init__.py
    ├── test_log_analyzer.py
    └── test_threat_intel.py
```

## 🔍 Detection Capabilities

### Attack Pattern Detection
- **SQL Injection:** Detects common SQL injection patterns including quotes, comments, and union attacks
- **Cross-Site Scripting (XSS):** Identifies script tags and encoded XSS attempts
- **Path Traversal:** Catches directory traversal attempts (../, ..\)
- **Scanner Detection:** Identifies requests from known security scanning tools

### Threat Intelligence
- **IP Reputation Scoring:** Uses AbuseIPDB to assess IP trustworthiness
- **Geolocation Data:** Provides country and ISP information
- **Historical Analysis:** Shows abuse reports and confidence scores
- **Risk Assessment:** Color-coded threat levels (High/Medium/Low)

## 📊 Sample Output

### Log Analysis Results
```
[+] Analysis of: data/sample_access.log
[+] Unique IPs found: 12
[+] Total alerts generated: 8

ALERT - SQL_INJECTION from IP 192.168.1.100
  Evidence: Matched pattern for sql_injection in URL: /admin.php?user=1' OR '1'='1

ALERT - PATH_TRAVERSAL from IP 10.0.0.5
  Evidence: Matched pattern for path_traversal in URL: /../../../etc/passwd
```

### IP Reputation Check
```
[+] Threat Intelligence for 185.220.101.50:
  - Abuse Confidence Score: 75%
  - Country: US
  - ISP: Example ISP
  - Total Reports: 42
  - Last Reported: 2023-10-09T15:30:00Z
  [!] HIGH RISK IP DETECTED!
```

## 🧪 Testing

Run the included tests to verify functionality:

```bash
# Run all tests
python -m pytest tests/

# Run specific test modules
python -m pytest tests/test_log_analyzer.py
python -m pytest tests/test_threat_intel.py
```

## 🔧 Configuration

### API Configuration
Edit `core/threat_intel.py` and replace the API key:
```python
API_KEY = "your_actual_abuseipdb_api_key_here"
```

### Adding Custom Detection Rules
Extend the patterns dictionary in `core/log_analyzer.py`:
```python
self.patterns = {
    'sql_injection': re.compile(r'(\%27)|(\')|(\-\-)|(\%23)|(#)', re.IGNORECASE),
    'xss': re.compile(r'((\%3C)|<)((\%2F)|\/)*[a-z0-9\%]+((\%3E)|>)', re.IGNORECASE),
    'path_traversal': re.compile(r'((\.\.\/)|(\.\.\\))+', re.IGNORECASE),
    'scanner': re.compile(r'(nmap|nikto|sqlmap|wpscan|burp)', re.IGNORECASE),
    'your_custom_rule': re.compile(r'your_pattern_here', re.IGNORECASE)
}
```

## 🚀 Future Enhancements

- [ ] **Enhanced Log Format Support:** Support for Nginx, IIS, and custom log formats
- [ ] **Machine Learning Detection:** Implement ML-based anomaly detection
- [ ] **Real-time Monitoring:** Live log analysis and alerting
- [ ] **Web Dashboard:** Flask-based web interface for results visualization
- [ ] **Database Integration:** Store and analyze historical data
- [ ] **API Expansion:** Integration with VirusTotal, Shodan, and other threat feeds
- [ ] **Dockerization:** Container support for easy deployment
- [ ] **Configuration Files:** YAML/JSON-based rule configuration

## 📚 Educational Value

This project demonstrates several key cybersecurity concepts:

- **Log Analysis:** Understanding web server logs and attack patterns
- **Threat Intelligence:** Leveraging external data sources for security decisions
- **Pattern Recognition:** Using regex for attack signature detection
- **API Integration:** Working with REST APIs for threat data
- **Security Automation:** Building tools to automate security analysis tasks

## 🤝 Contributing

Contributions are welcome! Here are some ways you can help:

1. **Add New Detection Rules:** Expand the attack pattern library
2. **Improve Log Parsing:** Support additional log formats
3. **Enhanced Reporting:** Better output formatting and visualization
4. **Performance Optimization:** Speed improvements for large log files
5. **Documentation:** Improve code comments and user guides

### Development Setup
```bash
# Clone and setup development environment
git clone https://github.com/Satayu47/vigilante.git
cd vigilante
pip install -r requirements.txt
pip install pytest  # For running tests

# Run tests before submitting PRs
python -m pytest tests/
```

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## ⚠️ Disclaimer

This tool is for educational and authorized testing purposes only. Always ensure you have proper authorization before analyzing logs or testing systems that you don't own.

## 📞 Support

- **Issues:** Report bugs and feature requests on [GitHub Issues](https://github.com/Satayu47/vigilante/issues)
- **Documentation:** Check the [Wiki](https://github.com/Satayu47/vigilante/wiki) for detailed guides
- **Community:** Join discussions in the [Discussions](https://github.com/Satayu47/vigilante/discussions) section

---

**Built with ❤️ for the cybersecurity community**

*Remember: Always use this tool responsibly and ethically.*