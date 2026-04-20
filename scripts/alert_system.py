import sqlite3
import smtplib
import ssl
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import config


class AlertSystem:

    def __init__(self):
        self.conn   = sqlite3.connect(config.DB_PATH, check_same_thread=False, timeout=30)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.cursor = self.conn.cursor()
        self._ensure_config_row()

    def close(self):
        if self.conn:
            self.conn.close()

    def _ensure_config_row(self):
        self.cursor.execute('SELECT COUNT(*) FROM alert_config')
        if self.cursor.fetchone()[0] == 0:
            self.cursor.execute(
                'INSERT INTO alert_config (alert_enabled, email_alerts, console_alerts, alert_email, gmail_sender, gmail_app_password) '
                'VALUES (1, 0, 1, ?, ?, ?)',
                (config.ALERT_RECIPIENT_EMAIL, config.GMAIL_SENDER_EMAIL, config.GMAIL_APP_PASSWORD),
            )
            self.conn.commit()

    def check_for_suspicious_activity(self):
        print("[ALERT] Checking for suspicious activity...")
        generated = []

        # High-risk indicators in the last hour
        self.cursor.execute(
            "SELECT indicator, type, risk_score, risk_level, threat_category, country "
            "FROM risk_scores WHERE risk_level='High' AND created_at >= datetime('now', '-1 hour')"
        )
        for row in self.cursor.fetchall():
            generated.append(self.create_alert(
                alert_type='HIGH_RISK_INDICATOR', severity='CRITICAL',
                title=f'High Risk {row[1].upper()} Detected',
                description=f'Indicator: {row[0]}\nCategory: {row[4]}\nCountry: {row[5]}\nRisk Score: {row[2]}',
                indicator=row[0], risk_level='High',
            ))

        # Critical log matches in the last hour
        self.cursor.execute(
            "SELECT COUNT(*) FROM log_correlations WHERE risk_level='High' AND created_at >= datetime('now', '-1 hour')"
        )
        n = self.cursor.fetchone()[0]
        if n > 0:
            generated.append(self.create_alert(
                alert_type='LOG_CORRELATION', severity='CRITICAL',
                title=f'{n} Critical Log Matches Detected',
                description=f'Network logs matched {n} high-risk indicators in the past hour',
                indicator='Multiple', risk_level='High',
            ))

        # MITRE technique clusters (>=3 hits in last hour)
        self.cursor.execute(
            "SELECT mitre_technique, COUNT(*) as cnt FROM mitre_mapping "
            "WHERE mitre_technique != 'N/A' AND created_at >= datetime('now', '-1 hour') "
            "GROUP BY mitre_technique HAVING cnt >= 3"
        )
        for technique, count in self.cursor.fetchall():
            generated.append(self.create_alert(
                alert_type='MITRE_DETECTION', severity='HIGH',
                title=f'Multiple Detections of {technique}',
                description=f'MITRE ATT&CK technique "{technique}" detected {count} times in the past hour',
                indicator=technique, risk_level='Medium',
            ))

        # Broad source activity (>=5 unique source IPs)
        self.cursor.execute(
            "SELECT COUNT(DISTINCT source_ip) FROM log_correlations WHERE created_at >= datetime('now', '-1 hour')"
        )
        unique_sources = self.cursor.fetchone()[0]
        if unique_sources >= 5:
            generated.append(self.create_alert(
                alert_type='MULTIPLE_SOURCES', severity='HIGH',
                title=f'Activity from {unique_sources} Different Sources',
                description=f'Suspicious activity from {unique_sources} unique source IPs in the past hour',
                indicator='Multiple', risk_level='High',
            ))

        print(f"[ALERT] Generated {len(generated)} new alerts")
        return generated

    def create_alert(self, alert_type, severity, title, description, indicator, risk_level):
        self.cursor.execute(
            'INSERT INTO alerts (alert_type, severity, title, description, indicator, risk_level) VALUES (?, ?, ?, ?, ?, ?)',
            (alert_type, severity, title, description, indicator, risk_level),
        )
        self.conn.commit()
        alert = {
            'id': self.cursor.lastrowid, 'type': alert_type, 'severity': severity,
            'title': title, 'description': description, 'indicator': indicator,
            'risk_level': risk_level, 'timestamp': datetime.now().isoformat(),
        }
        self.send_alert(alert)
        return alert

    def send_alert(self, alert):
        self.cursor.execute('SELECT console_alerts, email_alerts FROM alert_config')
        row = self.cursor.fetchone()
        if row and row[0]:
            self._console_alert(alert)
        if alert['severity'] in ('HIGH', 'CRITICAL'):
            self._email_alert(alert)

    def _console_alert(self, alert):
        colors = {'CRITICAL': '\033[91m', 'HIGH': '\033[93m', 'MEDIUM': '\033[94m', 'LOW': '\033[92m'}
        c = colors.get(alert['severity'], '\033[0m')
        print(f"\n{'='*70}\n{c}[{alert['severity']}] SECURITY ALERT\033[0m\n{'='*70}")
        print(f"Title: {alert['title']}\nType: {alert['type']}\nIndicator: {alert['indicator']}\nTime: {alert['timestamp']}\n\n{alert['description']}\n{'='*70}\n")

    def get_email_config(self):
        self.cursor.execute('SELECT alert_email, gmail_sender, gmail_app_password, email_alerts FROM alert_config WHERE id=1')
        row = self.cursor.fetchone()
        if row:
            return {'recipient': row[0] or '', 'sender': row[1] or '', 'password': row[2] or '', 'enabled': bool(row[3])}
        return {'recipient': '', 'sender': '', 'password': '', 'enabled': False}

    def _email_alert(self, alert):
        try:
            cfg = self.get_email_config()
            sender, recipient, password = cfg['sender'], cfg['recipient'], cfg['password']
            if not (sender and recipient and password):
                print(f"[ALERT] Email not configured — skipping email for: {alert['title']}")
                return False

            emoji = {'CRITICAL': '[!!]', 'HIGH': '[!]', 'MEDIUM': '[*]', 'LOW': '[i]'}.get(alert['severity'], '[?]')
            subject = f"{emoji} ThreatIntel [{alert['severity']}]: {alert['title']}"
            color   = '#dc2626' if alert['severity'] == 'CRITICAL' else '#f59e0b'

            html = f"""<!DOCTYPE html><html><head><style>
body{{font-family:Arial,sans-serif;background:#f4f4f4;margin:0;padding:20px}}
.c{{max-width:600px;margin:0 auto;background:#fff;border-radius:8px;overflow:hidden}}
.h{{background:{color};color:#fff;padding:24px}}
.h h1{{margin:0;font-size:20px}}
.b{{padding:24px}}
.r{{display:flex;margin-bottom:12px;border-bottom:1px solid #f0f0f0;padding-bottom:12px}}
.l{{font-weight:bold;color:#666;width:130px;flex-shrink:0}}
.d{{background:#f8f9fa;border-left:4px solid {color};padding:16px;border-radius:4px;margin-top:16px;white-space:pre-line;font-family:monospace;font-size:13px}}
.f{{background:#f8f9fa;padding:16px 24px;font-size:12px;color:#999;text-align:center}}
</style></head><body><div class="c">
<div class="h"><div style="display:inline-block;background:rgba(255,255,255,.2);padding:4px 12px;border-radius:20px;font-size:13px;margin-bottom:8px">{alert['severity']}</div>
<h1>{alert['title']}</h1></div>
<div class="b">
<div class="r"><span class="l">Alert Type:</span><span>{alert['type'].replace('_',' ').title()}</span></div>
<div class="r"><span class="l">Indicator:</span><span><code>{alert['indicator']}</code></span></div>
<div class="r"><span class="l">Risk Level:</span><span>{alert['risk_level']}</span></div>
<div class="r"><span class="l">Detected At:</span><span>{alert['timestamp']}</span></div>
<div class="d">{alert['description']}</div></div>
<div class="f">Automated security alert from Threat Intelligence Platform.<br>Log in to acknowledge and investigate.</div>
</div></body></html>"""

            msg = MIMEMultipart('alternative')
            msg['From'], msg['To'], msg['Subject'] = f"ThreatIntel <{sender}>", recipient, subject
            msg.attach(MIMEText(f"[{alert['severity']}] {alert['title']}\n\n{alert['description']}", 'plain'))
            msg.attach(MIMEText(html, 'html'))

            ctx = ssl.create_default_context()
            with smtplib.SMTP_SSL('smtp.gmail.com', 465, context=ctx) as srv:
                srv.login(sender, password.replace(' ', ''))
                srv.sendmail(sender, recipient, msg.as_string())
            print(f"[ALERT] Email sent to {recipient}")
            return True
        except smtplib.SMTPAuthenticationError:
            print("[ALERT] Gmail auth failed. Check App Password.")
        except Exception as e:
            print(f"[ALERT] Email error: {e}")
        return False

    def get_all_alerts(self, limit=200):
        self.cursor.execute(
            'SELECT id, alert_type, severity, title, description, indicator, risk_level, created_at, acknowledged '
            'FROM alerts ORDER BY created_at DESC LIMIT ?', (limit,)
        )
        keys = ['id', 'type', 'severity', 'title', 'description', 'indicator', 'risk_level', 'created_at', 'acknowledged']
        return [dict(zip(keys, r)) for r in self.cursor.fetchall()]

    def acknowledge_alert(self, alert_id):
        self.cursor.execute('UPDATE alerts SET acknowledged=1 WHERE id=?', (alert_id,))
        self.conn.commit()

    def acknowledge_all_alerts(self):
        self.cursor.execute('UPDATE alerts SET acknowledged=1 WHERE acknowledged=0')
        self.conn.commit()

    def get_alert_statistics(self):
        self.cursor.execute(
            "SELECT COUNT(*), SUM(severity='CRITICAL'), SUM(severity='HIGH'), SUM(acknowledged=0) "
            "FROM alerts WHERE created_at >= datetime('now', '-24 hours')"
        )
        r = self.cursor.fetchone()
        self.cursor.execute('SELECT COUNT(*) FROM alerts WHERE acknowledged=0')
        total_unack = self.cursor.fetchone()[0]
        return {
            'total_alerts_24h': r[0] or 0, 'critical_alerts': r[1] or 0,
            'high_alerts': r[2] or 0, 'unacknowledged': r[3] or 0,
            'total_unacknowledged': total_unack,
        }


def run_alert_check():
    a = AlertSystem()
    alerts = a.check_for_suspicious_activity()
    stats  = a.get_alert_statistics()
    print(f"[STATS] 24h: total={stats['total_alerts_24h']} critical={stats['critical_alerts']} high={stats['high_alerts']} unack={stats['unacknowledged']}")
    a.close()

if __name__ == '__main__':
    run_alert_check()
