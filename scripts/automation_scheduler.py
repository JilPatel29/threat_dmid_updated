import schedule
import time
from datetime import datetime
import threading
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from scripts.dvwa_scanner import run_automated_scan
from scripts.alert_system import run_alert_check
from scripts.daily_report import generate_daily_report


class AutomationScheduler:

    def __init__(self):
        self.running = False
        self._thread = None

    def _run(self, fn, label):
        print(f"\n[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {label}...")
        try:
            fn()
        except Exception as e:
            print(f"[ERROR] {label} failed: {e}")

    def setup_schedules(self):
        schedule.clear()
        schedule.every(4).hours.do(self._run, run_automated_scan, "DVWA scan")
        schedule.every(15).minutes.do(self._run, run_alert_check, "Alert check")
        schedule.every().day.at("08:00").do(self._run, generate_daily_report, "Daily report")
        print("\nScheduled: DVWA scan every 4h | Alert check every 15m | Daily report at 08:00\n")

    def _loop(self):
        self.running = True
        while self.running:
            schedule.run_pending()
            time.sleep(1)

    def start(self):
        self.setup_schedules()
        # Run immediately on start
        self._run(run_automated_scan, "Initial DVWA scan")
        self._run(run_alert_check, "Initial alert check")
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n[SHUTDOWN] Stopping scheduler...")
            self.running = False
            if self._thread:
                self._thread.join(timeout=5)
            print("[SHUTDOWN] Done")

    def stop(self):
        self.running = False


def main():
    AutomationScheduler().start()

if __name__ == '__main__':
    main()
