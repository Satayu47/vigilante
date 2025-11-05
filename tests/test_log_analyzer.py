import unittest
import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.log_analyzer import LogAnalyzer, analyze_log_file

class TestLogAnalyzer(unittest.TestCase):
    
    def setUp(self):
        """Set up test fixtures before each test method."""
        self.analyzer = LogAnalyzer()
        
    def test_parse_log_line_valid(self):
        """Test parsing of a valid log line."""
        log_line = '127.0.0.1 - - [10/Oct/2023:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 2326'
        result = self.analyzer.parse_log_line(log_line)
        
        self.assertIsNotNone(result)
        self.assertEqual(result['ip'], '127.0.0.1')
        self.assertEqual(result['method'], 'GET')
        self.assertEqual(result['url'], '/index.html')
        self.assertEqual(result['status'], '200')
        
    def test_parse_log_line_invalid(self):
        """Test parsing of an invalid log line."""
        log_line = 'invalid log line format'
        result = self.analyzer.parse_log_line(log_line)
        
        self.assertIsNone(result)
        
    def test_sql_injection_detection(self):
        """Test detection of SQL injection attempts."""
        log_entry = {
            'ip': '192.168.1.100',
            'url': "/admin.php?user=1' OR '1'='1",
            'method': 'GET'
        }
        
        alerts = self.analyzer.analyze_line(log_entry)
        
        self.assertTrue(len(alerts) > 0)
        self.assertEqual(alerts[0]['type'], 'SQL_INJECTION')
        self.assertEqual(alerts[0]['ip'], '192.168.1.100')
        
    def test_path_traversal_detection(self):
        """Test detection of path traversal attempts."""
        log_entry = {
            'ip': '10.0.0.5',
            'url': '/../../../etc/passwd',
            'method': 'GET'
        }
        
        alerts = self.analyzer.analyze_line(log_entry)
        
        self.assertTrue(len(alerts) > 0)
        self.assertEqual(alerts[0]['type'], 'PATH_TRAVERSAL')
        
    def test_xss_detection(self):
        """Test detection of XSS attempts."""
        log_entry = {
            'ip': '198.51.100.25',
            'url': "/search.php?q=<script>alert('XSS')</script>",
            'method': 'GET'
        }
        
        alerts = self.analyzer.analyze_line(log_entry)
        
        self.assertTrue(len(alerts) > 0)
        self.assertEqual(alerts[0]['type'], 'XSS')
        
    def test_clean_request(self):
        """Test that clean requests don't trigger alerts."""
        log_entry = {
            'ip': '127.0.0.1',
            'url': '/index.html',
            'method': 'GET'
        }
        
        alerts = self.analyzer.analyze_line(log_entry)
        
        self.assertEqual(len(alerts), 0)

if __name__ == '__main__':
    unittest.main()