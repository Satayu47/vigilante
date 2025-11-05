import requests
import json
from core.log_analyzer import LogAnalyzer

# Using AbuseIPDB's API (You need a free API key)
# Sign up at https://www.abuseipdb.com/ to get one.
API_KEY = "20342900d4dd7f870c23645a68b5fda51e53dcb069e68a5905da6bb3fedcf284c342fb1a918bc164"
API_URL = "https://api.abuseipdb.com/api/v2/check"

def check_ip_reputation(ip_address):
    """Check the reputation of a single IP address using AbuseIPDB."""
    if not API_KEY or API_KEY == "YOUR_ABUSEIPDB_API_KEY_HERE":
        print("[-] Please set your AbuseIPDB API key in core/threat_intel.py")
        return

    headers = {
        'Accept': 'application/json',
        'Key': API_KEY
    }
    params = {
        'ipAddress': ip_address,
        'maxAgeInDays': 90
    }

    try:
        response = requests.get(API_URL, headers=headers, params=params)
        response.raise_for_status()  # Raises an HTTPError for bad responses
        data = response.json()['data']

        print(f"\n[+] Threat Intelligence for {ip_address}:")
        print(f"  - Abuse Confidence Score: {data.get('abuseConfidenceScore')}%")
        print(f"  - Country: {data.get('countryCode')}")
        print(f"  - ISP: {data.get('isp')}")
        print(f"  - Total Reports: {data.get('totalReports')}")
        print(f"  - Last Reported: {data.get('lastReportedAt')}")

        # Simple verdict
        if data.get('abuseConfidenceScore', 0) > 50:
            print(f"  \033[91m[!] HIGH RISK IP DETECTED!\033[0m")
        elif data.get('abuseConfidenceScore', 0) > 25:
            print(f"  \033[93m[~] Medium Risk IP.\033[0m")
        else:
            print(f"  \033[92m[+] IP appears clean.\033[0m")

    except requests.exceptions.RequestException as e:
        print(f"[-] Error querying API: {e}")

def bulk_check_ips(log_file_path):
    """Extract all unique IPs from a log file and check their reputation."""
    analyzer = LogAnalyzer()
    unique_ips = set()

    try:
        with open(log_file_path, 'r') as f:
            for line in f:
                log_entry = analyzer.parse_log_line(line.strip())
                if log_entry:
                    unique_ips.add(log_entry['ip'])
    except FileNotFoundError:
        print(f"[-] Log file not found: {log_file_path}")
        return

    print(f"[+] Found {len(unique_ips)} unique IPs in the log.")
    for ip in unique_ips:
        check_ip_reputation(ip)