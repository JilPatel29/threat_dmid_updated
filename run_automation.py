#!/usr/bin/env python3
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from scripts.automation_scheduler import main
if __name__ == '__main__':
    print("\n" + "="*60)
    print("THREAT INTELLIGENCE PLATFORM — AUTOMATION MODE")
    print("="*60)
    print("Tasks: DVWA scan every 4h | Alert check every 15m | Daily report at 08:00")
    print("Press Ctrl+C to stop\n")
    main()
