import re
from urllib.parse import unquote

class LogAnalyzer:
    def __init__(self):
        # Common attack patterns (can be expanded)
        self.patterns = {
            'sql_injection': re.compile(r'(\%27)|(\')|(\-\-)|(\%23)|(#)', re.IGNORECASE),
            'xss': re.compile(r'((\%3C)|<)((\%2F)|\/)*[a-z0-9\%]+((\%3E)|>)', re.IGNORECASE),
            'path_traversal': re.compile(r'((\.\.\/)|(\.\.\\))+', re.IGNORECASE),
            'scanner': re.compile(r'(nmap|nikto|sqlmap|wpscan|burp)', re.IGNORECASE)
        }

    def parse_log_line(self, line):
        """A basic parser for Common Log Format. Can be replaced for other formats."""
        # Example: 127.0.0.1 - - [10/Oct/2023:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 2326
        pattern = r'(\S+) \S+ \S+ \[(.*?)\] "(\S+) (\S+) (\S+)" (\d+) (\d+)'
        match = re.match(pattern, line)
        if match:
            return {
                'ip': match.group(1),
                'timestamp': match.group(2),
                'method': match.group(3),
                'url': unquote(match.group(4)),  # Decode URL-encoded characters
                'protocol': match.group(5),
                'status': match.group(6),
                'size': match.group(7)
            }
        return None

    def analyze_line(self, log_entry):
        """Analyze a single log entry for suspicious activity."""
        alerts = []
        for attack_type, pattern in self.patterns.items():
            if pattern.search(log_entry['url']) or (log_entry.get('user_agent') and pattern.search(log_entry.get('user_agent', ''))):
                alerts.append({
                    'type': attack_type.upper(),
                    'ip': log_entry['ip'],
                    'evidence': f"Matched pattern for {attack_type} in URL: {log_entry['url']}"
                })
        return alerts

def analyze_log_file(file_path, output_file=None):
    """Orchestrates the analysis of an entire log file."""
    analyzer = LogAnalyzer()
    all_alerts = []
    unique_ips = set()

    try:
        with open(file_path, 'r') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                log_entry = analyzer.parse_log_line(line)
                if log_entry:
                    unique_ips.add(log_entry['ip'])
                    alerts = analyzer.analyze_line(log_entry)
                    all_alerts.extend(alerts)

        # Print results to console
        print(f"\n[+] Analysis of: {file_path}")
        print(f"[+] Unique IPs found: {len(unique_ips)}")
        print(f"[+] Total alerts generated: {len(all_alerts)}")

        for alert in all_alerts:
            print(f"ALERT - {alert['type']} from IP {alert['ip']}")
            print(f"  Evidence: {alert['evidence']}\n")

        # Write to file if requested
        if output_file:
            with open(output_file, 'w') as out:
                out.write(f"Vigilante Analysis Report for {file_path}\n")
                out.write(f"Unique IPs: {len(unique_ips)}\n")
                out.write(f"Total Alerts: {len(all_alerts)}\n\n")
                for alert in all_alerts:
                    out.write(f"ALERT - {alert['type']} from IP {alert['ip']}\n")
                    out.write(f"  Evidence: {alert['evidence']}\n\n")
            print(f"[+] Report written to: {output_file}")

    except FileNotFoundError:
        print(f"[-] Error: File {file_path} not found.")
    except Exception as e:
        print(f"[-] An error occurred: {e}")