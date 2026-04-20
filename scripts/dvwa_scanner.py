import requests
import re
import sqlite3
import time
import os
import sys
from datetime import datetime
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import config

DVWA_VULN_PATHS = [
    '/vulnerabilities/sqli/', '/vulnerabilities/sqli_blind/', '/vulnerabilities/exec/',
    '/vulnerabilities/fi/', '/vulnerabilities/upload/', '/vulnerabilities/xss_r/',
    '/vulnerabilities/xss_s/', '/vulnerabilities/xss_d/', '/vulnerabilities/csrf/',
    '/vulnerabilities/brute/', '/vulnerabilities/captcha/', '/vulnerabilities/javascript/',
    '/vulnerabilities/open_redirect/', '/vulnerabilities/weak_id/', '/vulnerabilities/authbypass/',
    '/vulnerabilities/csp/', '/phpinfo.php', '/setup.php',
]


class DVWAScanner:

    def __init__(self, dvwa_url=None):
        self.dvwa_url  = (dvwa_url or config.DVWA_URL).rstrip('/')
        self.session   = requests.Session()
        self.logged_in = False
        self.iocs      = {'ips': [], 'domains': [], 'urls': [], 'hashes': []}

    # ── IOC extractors ─────────────────────────────────────────────────────────
    def extract_ips(self, text):
        pat = r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
        private = ('127.', '0.', '192.168.', '10.', '172.16.', '172.17.', '172.18.',
                   '172.19.', '172.2', '172.3', '255.')
        return [ip for ip in re.findall(pat, text)
                if not any(ip.startswith(p) for p in private)]

    def extract_domains(self, text):
        pat = r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|biz|info|xyz|ru|tk|pw|cc|io|co)\b'
        dvwa_host = urlparse(self.dvwa_url).hostname or ''
        skip = {'localhost', 'jquery.com', 'cdnjs.cloudflare.com', 'cdn.jsdelivr.net',
                'fonts.googleapis.com', 'fonts.gstatic.com', dvwa_host}
        return [d.lower() for d in re.findall(pat, text)
                if d.lower() not in skip and len(d) > 4]

    def extract_urls(self, text):
        pat = r'https?://[^\s<>"{}|\\^`\[\]]+'
        dvwa_host = urlparse(self.dvwa_url).hostname or 'localhost'
        skip = ('http://localhost', 'https://localhost', 'http://127.', 'https://127.',
                f'http://{dvwa_host}', f'https://{dvwa_host}', self.dvwa_url)
        return [u for u in re.findall(pat, text) if not any(u.startswith(s) for s in skip)]

    def extract_hashes(self, text):
        hashes = []
        for pat in [r'\b[a-fA-F0-9]{32}\b', r'\b[a-fA-F0-9]{40}\b', r'\b[a-fA-F0-9]{64}\b']:
            hashes.extend(re.findall(pat, text))
        return hashes

    # ── DVWA connectivity ──────────────────────────────────────────────────────
    def _dvwa_running(self):
        try:
            r = requests.get(self.dvwa_url, timeout=5)
            return r.status_code == 200
        except Exception:
            return False

    def _login(self):
        try:
            r = self.session.get(f"{self.dvwa_url}/login.php", timeout=10)
            match = re.search(r"user_token.*?value=['\"]([a-f0-9]+)['\"]", r.text)
            token = match.group(1) if match else ''
            r2 = self.session.post(f"{self.dvwa_url}/login.php", timeout=10, allow_redirects=True, data={
                'username': config.DVWA_USERNAME, 'password': config.DVWA_PASSWORD,
                'Login': 'Login', 'user_token': token,
            })
            if 'logout' in r2.text.lower() or r2.url.endswith('index.php'):
                self.logged_in = True
                self._set_security_low()
                return True
        except Exception as e:
            print(f"[DVWA_LOGIN] {e}")
        return False

    def _set_security_low(self):
        try:
            r = self.session.get(f"{self.dvwa_url}/security.php", timeout=10)
            match = re.search(r"user_token.*?value=['\"]([a-f0-9]+)['\"]", r.text)
            token = match.group(1) if match else ''
            self.session.post(f"{self.dvwa_url}/security.php", timeout=10,
                              data={'security': 'low', 'seclev_submit': 'Submit', 'user_token': token})
        except Exception:
            pass

    def _scan_page(self, path):
        try:
            r = self.session.get(f"{self.dvwa_url}{path}", timeout=10)
            if r.status_code != 200:
                return
            if 'login.php' in r.url and path != '/login.php':
                return
            t = r.text
            self.iocs['ips']     += self.extract_ips(t)
            self.iocs['domains'] += self.extract_domains(t)
            self.iocs['urls']    += self.extract_urls(t)
            self.iocs['hashes']  += self.extract_hashes(t)
        except Exception as e:
            print(f"[SCAN] Error {path}: {e}")

    # ── Main scan — ONLY runs if DVWA is reachable ─────────────────────────────
    def perform_full_scan(self):
        """
        Returns (iocs, ran) where ran=True means DVWA was reachable and
        actually scanned. ran=False means DVWA was not running — no IOCs
        collected and the caller should NOT ingest anything.
        """
        if not self._dvwa_running():
            print(f"[SCAN] DVWA is not running at {self.dvwa_url} — skipping scan.")
            print("[SCAN] Start DVWA with: docker-compose up -d")
            return self.iocs, False   # <-- signal: nothing to ingest

        print(f"[SCAN] DVWA is running — starting authenticated scan")
        if self._login():
            for path in DVWA_VULN_PATHS:
                self._scan_page(path)
                time.sleep(0.5)
        else:
            print("[SCAN] Login failed — scanning public pages only")
            for path in ['/', '/login.php']:
                self._scan_page(path)

        # Deduplicate
        for k in self.iocs:
            self.iocs[k] = list(set(self.iocs[k]))

        total = sum(len(v) for v in self.iocs.values())
        print(f"[SCAN] Raw IOCs found — IPs:{len(self.iocs['ips'])} Domains:{len(self.iocs['domains'])} URLs:{len(self.iocs['urls'])} Hashes:{len(self.iocs['hashes'])} Total:{total}")
        return self.iocs, True

    def filter_existing(self):
        existing = self._get_existing_indicators()
        for k in self.iocs:
            self.iocs[k] = [v for v in self.iocs[k] if v not in existing]

    def _get_existing_indicators(self):
        try:
            conn = sqlite3.connect(config.DB_PATH, timeout=10)
            cursor = conn.cursor()
            cursor.execute("SELECT indicator FROM indicators")
            existing = {r[0] for r in cursor.fetchall()}
            conn.close()
            return existing
        except Exception:
            return set()

    def ingest_to_db(self):
        from scripts.api_ingest import ThreatIngestor
        ingestor = ThreatIngestor()
        if self.iocs['ips']:     ingestor.ingest_ip_addresses(self.iocs['ips'])
        if self.iocs['domains']: ingestor.ingest_domains(self.iocs['domains'])
        if self.iocs['hashes']:  ingestor.ingest_file_hashes(self.iocs['hashes'])
        if self.iocs['urls']:    ingestor.ingest_urls(self.iocs['urls'])
        ingestor.close()

    def log_scan(self, status='completed'):
        try:
            conn   = sqlite3.connect(config.DB_PATH, timeout=10)
            cursor = conn.cursor()
            total  = sum(len(v) for v in self.iocs.values())
            cursor.execute(
                'INSERT INTO scan_logs (target, ips_found, domains_found, urls_found, hashes_found, total_iocs, scan_status) '
                'VALUES (?, ?, ?, ?, ?, ?, ?)',
                (self.dvwa_url, len(self.iocs['ips']), len(self.iocs['domains']),
                 len(self.iocs['urls']), len(self.iocs['hashes']), total, status),
            )
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"[LOG] {e}")


def run_automated_scan():
    scanner = DVWAScanner()
    iocs, dvwa_was_running = scanner.perform_full_scan()

    if not dvwa_was_running:
        # DVWA offline — log the attempt and return empty result
        scanner.log_scan(status='skipped_dvwa_offline')
        return {'ips': [], 'domains': [], 'urls': [], 'hashes': []}

    scanner.filter_existing()
    scanner.log_scan(status='completed')
    scanner.ingest_to_db()

    from scripts.correlate_logs import LogCorrelator
    LogCorrelator.correlate_logs()

    new_total = sum(len(v) for v in scanner.iocs.values())
    print(f"[SCAN] Done — new IOCs ingested: {new_total} "
          f"(IPs:{len(scanner.iocs['ips'])} Domains:{len(scanner.iocs['domains'])} "
          f"URLs:{len(scanner.iocs['urls'])} Hashes:{len(scanner.iocs['hashes'])})")
    return scanner.iocs


if __name__ == '__main__':
    run_automated_scan()
