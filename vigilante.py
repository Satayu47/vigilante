#!/usr/bin/env python3
"""
Vigilante - Basic Threat Intelligence & Log Analysis Tool
Main entry point.
"""

import argparse
from core.log_analyzer import analyze_log_file
from core.threat_intel import check_ip_reputation, bulk_check_ips

def main():
    parser = argparse.ArgumentParser(description="Vigilante - Cybersecurity Analysis Tool")
    subparsers = parser.add_subparsers(dest='command', help='Available commands')

    # Subparser for log analysis
    log_parser = subparsers.add_parser('analyze', help='Analyze a web server log file')
    log_parser.add_argument('-f', '--file', required=True, help='Path to the log file')
    log_parser.add_argument('-o', '--output', help='Output file for results (optional)')

    # Subparser for IP reputation check
    ip_parser = subparsers.add_parser('checkip', help='Check the reputation of an IP address')
    ip_parser.add_argument('ip', help='IP address to check')

    # Subparser for bulk IP check from a log
    bulk_parser = subparsers.add_parser('bulkcheck', help='Check all unique IPs from a log file')
    bulk_parser.add_argument('-f', '--file', required=True, help='Path to the log file')

    args = parser.parse_args()

    if args.command == 'analyze':
        analyze_log_file(args.file, args.output)
    elif args.command == 'checkip':
        check_ip_reputation(args.ip)
    elif args.command == 'bulkcheck':
        bulk_check_ips(args.file)
    else:
        parser.print_help()

if __name__ == '__main__':
    main()