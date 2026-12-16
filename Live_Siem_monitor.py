import time
import datetime
import win32evtlog
import mysql.connector

SERVER = "localhost"

# MySQL Database Configuration (Update your password below)
DB_CONFIG = {
    "host": "localhost",
    "user": "root",
    "password": "YOUR_MYSQL_PASSWORD",
    "database": "live_siem_db"
}

# Monitored Windows Event IDs & Regulatory Mappings
EVENT_RULES = {
    4624: ("INFO", "Successful Account Logon", "NCA ECC-2:2024 Control 2-10"),
    4625: ("HIGH", "Failed Logon Attempt", "NCA ECC-2:2024 Control 2-10 / SAMA CSF 3.1"),
    4740: ("CRITICAL", "User Account Locked Out", "NCA ECC-2:2024 Control 2-2"),
    4688: ("MEDIUM", "New Process Created", "NCA ECC-2:2024 Control 2-10"),
    4104: ("HIGH", "Suspicious PowerShell Script Execution", "NCA ECC-2:2024 Control 2-3")
}

SUSPICIOUS_KEYWORDS = ["-enc", "encodedcommand", "invoke-expression", "iex", "downloadstring", "net user", "whoami"]

def log_alert_to_mysql(event_time, event_id, severity, title, compliance, details):
    """Persists High and Critical security alerts into MySQL."""
    try:
        conn = mysql.connector.connect(**DB_CONFIG)
        cursor = conn.cursor()
        query = """
            INSERT INTO security_alerts (event_time, event_id, severity, alert_title, compliance_mapping, raw_details)
            VALUES (%s, %s, %s, %s, %s, %s)
        """
        cursor.execute(query, (event_time, event_id, severity, title, compliance, details[:1000]))
        conn.commit()
        cursor.close()
        conn.close()
    except mysql.connector.Error as err:
        print(f"[DB ERROR] Could not log to MySQL: {err}")

def get_latest_record(log_type):
    handle = win32evtlog.OpenEventLog(SERVER, log_type)
    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    events = win32evtlog.ReadEventLog(handle, flags, 0)
    latest = events[0].RecordNumber if events else 0
    win32evtlog.CloseEventLog(handle)
    return latest

def run_siem_engine():
    print("=================================================================")
    print("  ENTERPRISE HOST SIEM AGENT v2.0 - ACTIVE TELEMETRY & DB SYNC   ")
    print("=================================================================")
    print("[*] Monitoring Channels: Security, Microsoft-Windows-PowerShell/Operational")
    print("[*] Database Sink: MySQL (live_siem_db.security_alerts)")
    print("[*] Press Ctrl + C to terminate.\n")

    channels = ["Security", "Microsoft-Windows-PowerShell/Operational"]
    last_records = {ch: get_latest_record(ch) for ch in channels}
    failed_logon_timestamps = []

    while True:
        for ch in channels:
            try:
                handle = win32evtlog.OpenEventLog(SERVER, ch)
                flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
                events = win32evtlog.ReadEventLog(handle, flags, 0)
                new_events = [e for e in events if e.RecordNumber > last_records[ch]]

                for event in reversed(new_events):
                    event_id = event.EventID & 0xFFFF
                    timestamp = event.TimeGenerated.Format()
                    inserts = " ".join(event.StringInserts) if event.StringInserts else ""

                    if event_id in EVENT_RULES:
                        severity, title, compliance = EVENT_RULES[event_id]

                        # Filter PowerShell 4104 logs for malicious indicators only
                        if event_id == 4104 and not any(kw in inserts.lower() for kw in SUSPICIOUS_KEYWORDS):
                            last_records[ch] = max(last_records[ch], event.RecordNumber)
                            continue

                        print(f"[{timestamp}] [{severity}] ID {event_id}: {title} | {compliance}")

                        # Persist High/Critical alerts to MySQL
                        if severity in ("HIGH", "CRITICAL"):
                            log_alert_to_mysql(timestamp, event_id, severity, title, compliance, inserts)

                        # Time-windowed Brute-Force Correlation (3 failures within 60 seconds)
                        if event_id == 4625:
                            now = datetime.datetime.now()
                            failed_logon_timestamps.append(now)
                            failed_logon_timestamps = [t for t in failed_logon_timestamps if (now - t).seconds <= 60]

                            if len(failed_logon_timestamps) >= 3:
                                corr_title = f"CORRELATION ALERT: Brute-Force Detected ({len(failed_logon_timestamps)} failures in <60s)"
                                print(f"\n>>> [CRITICAL] {corr_title} [{compliance}] <<<\n")
                                log_alert_to_mysql(timestamp, 4625, "CRITICAL", corr_title, compliance, inserts)
                                failed_logon_timestamps.clear()

                    last_records[ch] = max(last_records[ch], event.RecordNumber)

                win32evtlog.CloseEventLog(handle)
            except Exception:
                pass

        time.sleep(2)

if __name__ == "__main__":
    run_siem_engine()
