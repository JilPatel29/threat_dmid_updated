import sqlite3
import re
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import config


class LogCorrelator:

    @staticmethod
    def parse_log_line(line):
        pattern = r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(\d+\.\d+\.\d+\.\d+)\s*->\s*(\d+\.\d+\.\d+\.\d+|[a-zA-Z0-9.-]+)'
        match = re.match(pattern, line.strip())
        if match:
            return {'timestamp': match.group(1), 'source_ip': match.group(2), 'destination': match.group(3)}
        return None

    @staticmethod
    def is_ip(value):
        return bool(re.match(r'^(\d+\.\d+\.\d+\.\d+)$', value))

    @staticmethod
    def correlate_logs():
        conn = sqlite3.connect(config.DB_PATH, check_same_thread=False, timeout=30)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=30000")
        cursor = conn.cursor()

        cursor.execute('SELECT indicator, type FROM enriched_indicators')
        indicator_dict = {row[0]: row[1] for row in cursor.fetchall()}

        cursor.execute('SELECT indicator, risk_level FROM risk_scores')
        risk_dict = {row[0]: row[1] for row in cursor.fetchall()}

        cursor.execute('SELECT timestamp, source_ip, matched_indicator FROM log_correlations')
        existing = {(r[0], r[1], r[2]) for r in cursor.fetchall()}

        all_logs = []
        for log_file in [config.SAMPLE_LOG_PATH, config.UPLOADED_LOG_PATH]:
            if not os.path.exists(log_file):
                continue
            try:
                if os.path.getsize(log_file) > config.MAX_LOG_SIZE_BYTES:
                    print(f"[CORRELATE] Skipping {log_file}: too large")
                    continue
                with open(log_file, 'r', encoding='utf-8', errors='ignore') as f:
                    all_logs.extend(f.readlines()[:config.MAX_LOG_LINES])
            except Exception as e:
                print(f"Error reading {log_file}: {e}")

        if not all_logs:
            conn.close()
            return

        new_matches = []
        for line in all_logs:
            parsed = LogCorrelator.parse_log_line(line)
            if not parsed:
                continue
            dest = parsed['destination']
            if dest not in indicator_dict:
                continue
            key = (parsed['timestamp'], parsed['source_ip'], dest)
            if key in existing:
                continue
            risk      = risk_dict.get(dest, 'Medium')
            dest_ip   = dest if LogCorrelator.is_ip(dest) else None
            dest_dom  = dest if not LogCorrelator.is_ip(dest) else None
            new_matches.append((parsed['timestamp'], parsed['source_ip'], dest_ip, dest_dom, dest, indicator_dict[dest], risk))
            existing.add(key)

        cursor.executemany(
            'INSERT INTO log_correlations '
            '(timestamp, source_ip, destination_ip, destination_domain, matched_indicator, indicator_type, risk_level) '
            'VALUES (?, ?, ?, ?, ?, ?, ?)',
            new_matches,
        )
        conn.commit()
        conn.close()
        print(f"[CORRELATE] {len(new_matches)} new matches found")


if __name__ == '__main__':
    LogCorrelator.correlate_logs()
