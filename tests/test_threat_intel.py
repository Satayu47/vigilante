import unittest
import sys
import os
from unittest.mock import patch, Mock
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.threat_intel import check_ip_reputation, bulk_check_ips

class TestThreatIntel(unittest.TestCase):
    
    @patch('core.threat_intel.API_KEY', 'test_api_key')
    @patch('core.threat_intel.requests.get')
    def test_check_ip_reputation_success(self, mock_get):
        """Test successful IP reputation check."""
        # Mock API response
        mock_response = Mock()
        mock_response.json.return_value = {
            'data': {
                'abuseConfidenceScore': 75,
                'countryCode': 'US',
                'isp': 'Test ISP',
                'totalReports': 10,
                'lastReportedAt': '2023-10-01T12:00:00Z'
            }
        }
        mock_response.raise_for_status.return_value = None
        mock_get.return_value = mock_response
        
        # Capture print output (in a real implementation, you might want to return data instead)
        with patch('builtins.print') as mock_print:
            check_ip_reputation('192.168.1.1')
            
        # Verify the API was called
        mock_get.assert_called_once()
        
    @patch('core.threat_intel.API_KEY', 'YOUR_ABUSEIPDB_API_KEY_HERE')
    def test_check_ip_reputation_no_api_key(self):
        """Test IP reputation check without API key."""
        with patch('builtins.print') as mock_print:
            check_ip_reputation('192.168.1.1')
            
        # Should print error message about missing API key
        mock_print.assert_called_with("[-] Please set your AbuseIPDB API key in core/threat_intel.py")
        
    @patch('core.threat_intel.API_KEY', 'test_api_key')
    @patch('core.threat_intel.requests.get')
    def test_check_ip_reputation_api_error(self, mock_get):
        """Test IP reputation check with API error."""
        # Mock API error
        mock_get.side_effect = Exception("API Error")
        
        with patch('builtins.print') as mock_print:
            check_ip_reputation('192.168.1.1')
            
        # Should print error message
        self.assertTrue(any('Error querying API' in str(call) for call in mock_print.call_args_list))
        
    @patch('builtins.open', side_effect=FileNotFoundError())
    def test_bulk_check_ips_file_not_found(self, mock_open):
        """Test bulk IP check with non-existent file."""
        with patch('builtins.print') as mock_print:
            bulk_check_ips('nonexistent.log')
            
        # Should print file not found error
        mock_print.assert_called_with("[-] Log file not found: nonexistent.log")

if __name__ == '__main__':
    unittest.main()