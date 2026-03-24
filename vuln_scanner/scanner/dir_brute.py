"""
scanner/dir_brute.py - Multi-threaded directory and file brute forcing
"""

import requests
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from scanner.utils.helpers import normalize_url


class DirBrute:
    def __init__(self, target, wordlist_path, threads, timeout, logger):
        self.target = normalize_url(target)
        self.wordlist_path = wordlist_path
        self.threads = threads
        self.timeout = timeout
        self.logger = logger
        self.found = []

        # Suppress SSL warnings for convenience on test targets
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def _load_wordlist(self):
        if not os.path.exists(self.wordlist_path):
            self.logger.error(f"Wordlist not found: {self.wordlist_path}")
            return []
        with open(self.wordlist_path, "r", errors="ignore") as f:
            return [line.strip() for line in f if line.strip() and not line.startswith("#")]

    def _probe(self, path):
        url = f"{self.target.rstrip('/')}/{path.lstrip('/')}"
        try:
            resp = requests.get(
                url,
                timeout=self.timeout,
                allow_redirects=False,
                verify=False,
                headers={"User-Agent": "VulnScanner/1.0"}
            )
            code = resp.status_code
            # Interesting status codes
            if code in [200, 201, 204, 301, 302, 307, 401, 403]:
                result = {
                    "url": url,
                    "status_code": code,
                    "content_length": len(resp.content),
                    "label": self._label(code)
                }
                self.logger.info(f"  [{code}] {url} ({result['label']})")
                return result
        except requests.exceptions.ConnectionError:
            pass
        except requests.exceptions.Timeout:
            pass
        except Exception as e:
            if self.logger.level <= 10:  # DEBUG
                self.logger.debug(f"  Error probing {url}: {e}")
        return None

    def _label(self, code):
        labels = {
            200: "OK", 201: "Created", 204: "No Content",
            301: "Redirect", 302: "Redirect", 307: "Redirect",
            401: "Unauthorized", 403: "Forbidden"
        }
        return labels.get(code, str(code))

    def run(self):
        words = self._load_wordlist()
        if not words:
            return []

        self.logger.info(f"Brute forcing {self.target} with {len(words)} paths ({self.threads} threads)")
        found = []

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self._probe, w): w for w in words}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    found.append(result)

        self.logger.info(f"  Found {len(found)} paths.")
        return sorted(found, key=lambda x: x["status_code"])
