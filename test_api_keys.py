#!/usr/bin/env python3
"""Verify configured API keys are reachable."""
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))
import config
import requests

def test_virustotal():
    if not config.VIRUSTOTAL_API_KEY:
        print("VirusTotal: NOT CONFIGURED"); return False
    try:
        r = requests.get("https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8",
                         headers={"x-apikey": config.VIRUSTOTAL_API_KEY}, timeout=10)
        if r.status_code == 200:
            stats = r.json().get("data",{}).get("attributes",{}).get("last_analysis_stats",{})
            print(f"VirusTotal: OK  — 8.8.8.8 stats: {stats}"); return True
        print(f"VirusTotal: ERROR (HTTP {r.status_code})")
    except Exception as e:
        print(f"VirusTotal: ERROR — {e}")
    return False

def test_abuseipdb():
    if not config.ABUSEIPDB_API_KEY:
        print("AbuseIPDB: NOT CONFIGURED"); return False
    try:
        r = requests.get("https://api.abuseipdb.com/api/v2/check",
                         headers={"Key": config.ABUSEIPDB_API_KEY, "Accept": "application/json"},
                         params={"ipAddress": "8.8.8.8", "maxAgeInDays": 90}, timeout=10)
        if r.status_code == 200:
            d = r.json()["data"]
            print(f"AbuseIPDB: OK  — 8.8.8.8 score={d['abuseConfidenceScore']} country={d['countryCode']}"); return True
        print(f"AbuseIPDB: ERROR (HTTP {r.status_code})")
    except Exception as e:
        print(f"AbuseIPDB: ERROR — {e}")
    return False

def test_otx():
    if not config.ALIENVAULT_OTX_KEY:
        print("AlienVault OTX: NOT CONFIGURED"); return False
    try:
        r = requests.get("https://otx.alienvault.com/api/v1/indicators/IPv4/8.8.8.8/general",
                         headers={"X-OTX-API-KEY": config.ALIENVAULT_OTX_KEY}, timeout=10)
        if r.status_code == 200:
            pulses = r.json().get("pulse_info", {}).get("count", 0)
            print(f"AlienVault OTX: OK  — 8.8.8.8 pulses={pulses}"); return True
        print(f"AlienVault OTX: ERROR (HTTP {r.status_code})")
    except Exception as e:
        print(f"AlienVault OTX: ERROR — {e}")
    return False

if __name__ == "__main__":
    print("=" * 60)
    print("API KEY VERIFICATION")
    print("=" * 60)
    results = [test_virustotal(), test_abuseipdb(), test_otx()]
    ok = sum(results)
    print(f"\n{'=' * 60}")
    print(f"Result: {ok}/{len(results)} APIs working")
    if ok == len(results): print("All APIs OK — platform is ready.")
    elif ok > 0:            print("Some APIs working — check configuration for failures.")
    else:                   print("No APIs working — check your .env file.")
    print("=" * 60)
