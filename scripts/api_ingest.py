import sqlite3
import requests
import re
import time
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import config

# ── MITRE mappings — benign categories now return N/A ─────────────────────────
MITRE_MAPPINGS = {
    'Malware C2':           ('T1071 - Application Layer Protocol', 'Command and Control'),
    'Phishing':             ('T1566 - Phishing', 'Initial Access'),
    'Malicious Activity':   ('T1059 - Command and Scripting Interpreter', 'Execution'),
    'Proxy/VPN':            ('T1090 - Proxy', 'Command and Control'),
    'Suspicious Activity':  ('T1046 - Network Service Discovery', 'Discovery'),
    'Malware Distribution': ('T1105 - Ingress Tool Transfer', 'Initial Access'),
    'Scanner':              ('T1595 - Active Scanning', 'Reconnaissance'),
    'Botnet':               ('T1583 - Acquire Infrastructure', 'Resource Development'),
    'Ransomware':           ('T1486 - Data Encrypted for Impact', 'Impact'),
    'Credential Theft':     ('T1110 - Brute Force', 'Credential Access'),
    # Benign — no MITRE technique
    'Safe':                 ('N/A', 'N/A'),
    'Clean':                ('N/A', 'N/A'),
    'Legitimate':           ('N/A', 'N/A'),
}

THREAT_CATEGORIES_BY_TYPE = {
    'IP':     {'High': ['Malware C2', 'Botnet', 'Malicious Activity'],  'Medium': ['Proxy/VPN', 'Scanner', 'Suspicious Activity'], 'Low': ['Safe', 'Legitimate']},
    'domain': {'High': ['Phishing', 'Malware Distribution', 'Malware C2'], 'Medium': ['Suspicious Activity', 'Scanner'],           'Low': ['Safe', 'Legitimate']},
    'hash':   {'High': ['Malware Distribution', 'Ransomware', 'Malicious Activity'], 'Medium': ['Suspicious Activity'],            'Low': ['Safe', 'Clean']},
    'url':    {'High': ['Phishing', 'Malware Distribution', 'Credential Theft'],     'Medium': ['Suspicious Activity', 'Scanner'], 'Low': ['Safe', 'Legitimate']},
}

IP_RE     = re.compile(r'^((25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(25[0-5]|2[0-4]\d|[01]?\d\d?)$')
DOMAIN_RE = re.compile(r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$')
MD5_RE    = re.compile(r'^[a-fA-F0-9]{32}$')
SHA1_RE   = re.compile(r'^[a-fA-F0-9]{40}$')
SHA256_RE = re.compile(r'^[a-fA-F0-9]{64}$')
URL_RE    = re.compile(r'^https?://.+')


def validate_ip(ip):     return bool(IP_RE.match(ip.strip()))
def validate_domain(d):  return bool(DOMAIN_RE.match(d.strip()))
def validate_url(u):     return bool(URL_RE.match(u.strip()))
def validate_hash(h):
    h = h.strip()
    return bool(MD5_RE.match(h) or SHA1_RE.match(h) or SHA256_RE.match(h))


class ThreatIntelAPI:

    def __init__(self):
        self.virustotal_key = config.VIRUSTOTAL_API_KEY
        self.abuseipdb_key  = config.ABUSEIPDB_API_KEY
        self.otx_key        = config.ALIENVAULT_OTX_KEY
        print(f"[API_INIT] VT={bool(self.virustotal_key)} AbuseIPDB={bool(self.abuseipdb_key)} OTX={bool(self.otx_key)}")

    # ── Normalized score formula ───────────────────────────────────────────────
    @staticmethod
    def _vt_score(stats: dict) -> int:
        malicious  = stats.get("malicious",  0)
        suspicious = stats.get("suspicious", 0)
        total      = sum(stats.values()) or 1
        raw = (malicious * 1.0 + suspicious * 0.5) / total * 100
        return min(100, int(raw))

    def fetch_virustotal_ip(self, ip):
        if not self.virustotal_key:
            return {"score": 0, "country": "Unknown"}
        try:
            r = requests.get(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                             headers={"x-apikey": self.virustotal_key}, timeout=10)
            if r.status_code == 200:
                attrs = r.json().get("data", {}).get("attributes", {})
                return {"score": self._vt_score(attrs.get("last_analysis_stats", {})),
                        "country": attrs.get("country", "Unknown")}
        except Exception as e:
            print(f"[VT_IP] {e}")
        return {"score": 0, "country": "Unknown"}

    def fetch_virustotal_domain(self, domain):
        if not self.virustotal_key:
            return {"score": 0}
        try:
            r = requests.get(f"https://www.virustotal.com/api/v3/domains/{domain}",
                             headers={"x-apikey": self.virustotal_key}, timeout=10)
            if r.status_code == 200:
                attrs = r.json().get("data", {}).get("attributes", {})
                return {"score": self._vt_score(attrs.get("last_analysis_stats", {}))}
        except Exception as e:
            print(f"[VT_DOMAIN] {e}")
        return {"score": 0}

    def fetch_virustotal_hash(self, file_hash):
        if not self.virustotal_key:
            return {"score": 0, "not_found": False}
        try:
            r = requests.get(f"https://www.virustotal.com/api/v3/files/{file_hash}",
                             headers={"x-apikey": self.virustotal_key}, timeout=10)
            if r.status_code == 200:
                attrs = r.json().get("data", {}).get("attributes", {})
                return {"score": self._vt_score(attrs.get("last_analysis_stats", {})), "not_found": False}
            if r.status_code == 404:
                return {"score": 0, "not_found": True}
        except Exception as e:
            print(f"[VT_HASH] {e}")
        return {"score": 0, "not_found": False}

    def fetch_virustotal_url(self, url_to_check):
        if not self.virustotal_key:
            return {"score": 0}
        import base64
        url_id = base64.urlsafe_b64encode(url_to_check.encode()).decode().strip("=")
        try:
            r = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}",
                             headers={"x-apikey": self.virustotal_key}, timeout=10)
            if r.status_code == 200:
                attrs = r.json().get("data", {}).get("attributes", {})
                return {"score": self._vt_score(attrs.get("last_analysis_stats", {}))}
        except Exception as e:
            print(f"[VT_URL] {e}")
        return {"score": 0}

    def fetch_abuseipdb(self, ip):
        if not self.abuseipdb_key:
            return {"score": 0, "country": "Unknown"}
        try:
            r = requests.get("https://api.abuseipdb.com/api/v2/check",
                             headers={"Key": self.abuseipdb_key, "Accept": "application/json"},
                             params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=10)
            if r.status_code == 200:
                d = r.json()["data"]
                return {"score": d["abuseConfidenceScore"], "country": d["countryCode"]}
        except Exception as e:
            print(f"[ABUSEIPDB] {e}")
        return {"score": 0, "country": "Unknown"}

    def fetch_otx_ip(self, ip):
        if not self.otx_key:
            return {"score": 0}
        try:
            r = requests.get(f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
                             headers={"X-OTX-API-KEY": self.otx_key}, timeout=10)
            if r.status_code == 200:
                pulse_count = r.json().get("pulse_info", {}).get("count", 0)
                return {"score": min(100, pulse_count * 20)}
        except Exception as e:
            print(f"[OTX] {e}")
        return {"score": 0}


def _get_threat_category(itype: str, risk_level: str, indicator: str) -> str:
    cats    = THREAT_CATEGORIES_BY_TYPE.get(itype, THREAT_CATEGORIES_BY_TYPE["IP"])
    options = cats.get(risk_level, cats.get("Low", ["Unknown"]))
    return options[hash(indicator) % len(options)]

def _get_mitre(threat_category: str):
    return MITRE_MAPPINGS.get(threat_category, ("T1071 - Application Layer Protocol", "Command and Control"))


class ThreatIngestor:

    def __init__(self):
        self.api  = ThreatIntelAPI()
        self.conn = sqlite3.connect(config.DB_PATH, check_same_thread=False, timeout=30)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.cursor = self.conn.cursor()

    def close(self):
        if self.conn:
            self.conn.close()

    def classify_risk(self, score: float) -> str:
        if score >= config.HIGH_RISK_THRESHOLD:
            return "High"
        if score >= config.MEDIUM_RISK_THRESHOLD:
            return "Medium"
        return "Low"

    def map_to_mitre(self, indicator, itype, threat_category, risk_level):
        technique, tactic = _get_mitre(threat_category)
        self.cursor.execute(
            "INSERT OR REPLACE INTO mitre_mapping "
            "(indicator, type, mitre_technique, mitre_tactic, risk_level, confidence) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (indicator, itype, technique, tactic, risk_level, 0.85),
        )

    def _upsert_indicator(self, indicator, itype, source, score):
        self.cursor.execute(
            "INSERT INTO indicators (indicator, type, source, reputation_score) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(indicator) DO UPDATE SET reputation_score=excluded.reputation_score, source=excluded.source",
            (indicator, itype, source, score),
        )
        self.cursor.execute("SELECT id FROM indicators WHERE indicator=?", (indicator,))
        row = self.cursor.fetchone()
        return row[0] if row else None

    def _upsert_enriched(self, ind_id, indicator, itype, country, score, threat_category):
        self.cursor.execute(
            "INSERT INTO enriched_indicators "
            "(indicator_id, indicator, type, country, reputation_score, threat_category, is_malicious) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(indicator) DO UPDATE SET country=excluded.country, reputation_score=excluded.reputation_score, "
            "threat_category=excluded.threat_category, is_malicious=excluded.is_malicious",
            (ind_id, indicator, itype, country, score, threat_category, 1 if self.classify_risk(score) == "High" else 0),
        )

    def _upsert_risk_score(self, ind_id, indicator, itype, score, risk, threat_category, country):
        self.cursor.execute(
            "INSERT INTO risk_scores "
            "(indicator_id, indicator, type, risk_score, risk_level, threat_category, country) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(indicator) DO UPDATE SET risk_score=excluded.risk_score, risk_level=excluded.risk_level, "
            "threat_category=excluded.threat_category, country=excluded.country",
            (ind_id, indicator, itype, score, risk, threat_category, country),
        )

    def ingest_ip_addresses(self, ip_list):
        results, invalid = [], []
        for ip in ip_list:
            ip = ip.strip()
            if not validate_ip(ip):
                invalid.append(ip); continue
            try:
                vt    = self.api.fetch_virustotal_ip(ip)
                abuse = self.api.fetch_abuseipdb(ip)
                otx   = self.api.fetch_otx_ip(ip)
                scores    = [s for s in [vt["score"], abuse["score"], otx["score"]] if s > 0]
                score     = int(sum(scores) / len(scores)) if scores else 0
                country   = abuse.get("country") or vt.get("country", "Unknown")
                risk      = self.classify_risk(score)
                category  = _get_threat_category("IP", risk, ip)
                ind_id    = self._upsert_indicator(ip, "IP", "Multi-Source", score)
                if not ind_id: continue
                self._upsert_enriched(ind_id, ip, "IP", country, score, category)
                self._upsert_risk_score(ind_id, ip, "IP", score, risk, category, country)
                self.map_to_mitre(ip, "IP", category, risk)
                results.append({"indicator": ip, "type": "IP", "risk_level": risk, "risk_score": score})
            except Exception as e:
                print(f"Error processing IP {ip}: {e}")
        self.conn.commit()
        if invalid: print(f"[VALIDATION] Skipped invalid IPs: {invalid}")
        return results

    def ingest_domains(self, domain_list):
        results, invalid = [], []
        for domain in domain_list:
            domain = domain.strip()
            if not validate_domain(domain):
                invalid.append(domain); continue
            try:
                vt       = self.api.fetch_virustotal_domain(domain)
                score    = vt["score"]
                risk     = self.classify_risk(score)
                category = _get_threat_category("domain", risk, domain)
                ind_id   = self._upsert_indicator(domain, "domain", "VirusTotal", score)
                if not ind_id: continue
                self._upsert_enriched(ind_id, domain, "domain", "Unknown", score, category)
                self._upsert_risk_score(ind_id, domain, "domain", score, risk, category, "Unknown")
                self.map_to_mitre(domain, "domain", category, risk)
                results.append({"indicator": domain, "type": "domain", "risk_level": risk, "risk_score": score})
            except Exception as e:
                print(f"Error processing domain {domain}: {e}")
        self.conn.commit()
        if invalid: print(f"[VALIDATION] Skipped invalid domains: {invalid}")
        return results

    def ingest_file_hashes(self, hash_list):
        results, invalid = [], []
        for fhash in hash_list:
            fhash = fhash.strip()
            if not validate_hash(fhash):
                invalid.append(fhash); continue
            try:
                vt       = self.api.fetch_virustotal_hash(fhash)
                score    = vt["score"]
                risk     = self.classify_risk(score)
                category = _get_threat_category("hash", risk, fhash)
                ind_id   = self._upsert_indicator(fhash, "hash", "VirusTotal", score)
                if not ind_id: continue
                self._upsert_enriched(ind_id, fhash, "hash", "Unknown", score, category)
                self._upsert_risk_score(ind_id, fhash, "hash", score, risk, category, "Unknown")
                self.map_to_mitre(fhash, "hash", category, risk)
                results.append({"indicator": fhash, "type": "hash", "risk_level": risk, "risk_score": score})
            except Exception as e:
                print(f"Error processing hash {fhash}: {e}")
        self.conn.commit()
        if invalid: print(f"[VALIDATION] Skipped invalid hashes: {invalid}")
        return results

    def ingest_urls(self, url_list):
        results, invalid = [], []
        for url in url_list:
            url = url.strip()
            if not validate_url(url):
                invalid.append(url); continue
            try:
                vt       = self.api.fetch_virustotal_url(url)
                score    = vt["score"]
                risk     = self.classify_risk(score)
                category = _get_threat_category("url", risk, url)
                ind_id   = self._upsert_indicator(url, "url", "VirusTotal", score)
                if not ind_id: continue
                self._upsert_enriched(ind_id, url, "url", "Unknown", score, category)
                self._upsert_risk_score(ind_id, url, "url", score, risk, category, "Unknown")
                self.map_to_mitre(url, "url", category, risk)
                results.append({"indicator": url, "type": "url", "risk_level": risk, "risk_score": score})
            except Exception as e:
                print(f"Error processing URL {url}: {e}")
        self.conn.commit()
        if invalid: print(f"[VALIDATION] Skipped invalid URLs: {invalid}")
        return results


def ingest_sample_data():
    print("=" * 50)
    print("THREAT INTELLIGENCE — INITIAL INGESTION")
    print("=" * 50)
    ingestor = ThreatIngestor()
    ip_results     = ingestor.ingest_ip_addresses(["185.234.219.12", "45.155.205.233", "203.0.113.45", "192.0.2.1", "8.8.8.8"])
    domain_results = ingestor.ingest_domains(["malicious-site.com", "phishing-domain.net", "safe-website.org"])
    ingestor.close()
    print(f"Ingested {len(ip_results)} IPs, {len(domain_results)} domains")

if __name__ == "__main__":
    ingest_sample_data()
