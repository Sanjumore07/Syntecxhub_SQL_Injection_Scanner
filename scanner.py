import requests
import logging
from concurrent.futures import ThreadPoolExecutor
import time
import sys
from urllib.parse import quote

logging.basicConfig(filename="report.txt",
                    level=logging.INFO,
                    format="%(asctime)s - %(message)s")

payloads = []
with open("payloads.txt", "r") as file:
    payloads = file.read().splitlines()

if len(sys.argv) != 2:
    print("Usage: python scanner.py <target_url>")
    print("Example: python scanner.py http://localhost/dvwa/vulnerable.php?id=1")
    sys.exit(1)

TARGET_URL = sys.argv[1]

def test_payload(payload):
    try:
        # URL encode the payload to handle special characters
        encoded_payload = quote(payload, safe='')
        # Replace the last parameter value with the payload
        if '=' in TARGET_URL:
            base_url = TARGET_URL.rsplit('=', 1)[0] + '='
            url = base_url + encoded_payload
        else:
            # If no parameter found, append as query string
            separator = '&' if '?' in TARGET_URL else '?'
            url = TARGET_URL + separator + 'param=' + encoded_payload
        
        response = requests.get(url, timeout=5)

        errors = [
            "you have an error in your sql syntax",
            "warning: mysql",
            "unclosed quotation mark",
            "quoted string not properly terminated",
            "sql syntax error",
            "mysql_fetch_array()",
            "mysql_num_rows()",
            "pg_query()",
            "npgsql",
            "microsoft sql server",
            "ora-",
            "sqlite",
            "syntax error",
            "unexpected end of sql command",
            "invalid sql statement"
        ]

        for error in errors:
            if error.lower() in response.text.lower():
                print(f"[VULNERABLE] Payload: {payload}")
                logging.info(f"Vulnerable with payload: {payload}")
                return

        print(f"[SAFE] Payload: {payload}")

    except requests.exceptions.Timeout:
        print(f"[TIMEOUT] Payload: {payload} - Target did not respond within 5 seconds")
    except requests.exceptions.ConnectionError:
        print(f"[CONNECTION ERROR] Could not connect to target URL. Please verify the target is running and accessible.")
        logging.error(f"Connection error: {TARGET_URL}")
    except Exception as e:
        print(f"[ERROR] Payload '{payload}': {e}")

    # Rate limiting: sleep for 0.5 seconds between requests
    time.sleep(0.5)

def main():
    print("Starting SQL Injection Scan...")
    print("Note: Only test on authorized targets like DVWA or local apps.")
    with ThreadPoolExecutor(max_workers=3) as executor:  # Reduced workers for better rate limiting
        executor.map(test_payload, payloads)
    print("Scan completed. Check report.txt for results.")

if __name__ == "__main__":
    main()