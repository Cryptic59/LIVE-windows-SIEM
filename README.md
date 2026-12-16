# LIVE-windows-SIEM
🛡️ Enterprise Host SIEM Agent (Windows Telemetry & MySQL Persistence)

A lightweight, real-time Python Security Information and Event Management (SIEM) agent built for Windows endpoints. It monitors critical Windows Event Logs (Security and PowerShell/Operational), correlates time-windowed brute-force attacks, maps alerts to NCA ECC-2:2024 and SAMA CSF regulatory controls, and persists High/Critical telemetry into a MySQL database.

🚀 Key Capabilities

• Real-Time Multi-Channel Log Ingestion: Tails Windows Security and Microsoft-Windows-PowerShell/Operational logs using the native Windows Event Log API (pywin32).
• Malicious PowerShell Detection (Event ID 4104): Inspects PowerShell script blocks for high-risk execution indicators (-enc, Invoke-Expression, IEX, DownloadString, whoami, net user).
• Time-Windowed Brute-Force Correlation (Event ID 4625): Tracks failed authentication timestamps in memory and triggers a CRITICAL correlation alert if 3 or more failures occur within 60 seconds.
• Automated MySQL Alert Persistence: Writes all HIGH and CRITICAL security alerts directly into a structured MySQL schema (live_siem_db.security_alerts) for SOC triage, forensic auditing, and BI dashboarding.
• GRC Compliance Mapping: Automatically tags every alert with corresponding Saudi National Cybersecurity Authority (NCA ECC-2:2024) and Saudi Central Bank (SAMA CSF) controls.

📋 Monitored Events & Compliance Mapping


Event ID	Log Channel	Severity	Alert Description	Regulatory Control Mapping
4624
	Security	INFO	Successful Account Logon	NCA ECC-2:2024 Control 2-10
4625
	Security	HIGH / CRITICAL	Failed Logon & Brute-Force Correlation (<60s)	NCA ECC-2:2024 Control 2-10 / SAMA CSF 3.1
4740
	Security	CRITICAL	User Account Locked Out	NCA ECC-2:2024 Control 2-2
4688
	Security	MEDIUM	New Process Created	NCA ECC-2:2024 Control 2-10
4104
	PowerShell/Operational	HIGH	Suspicious PowerShell Script Block Execution	NCA ECC-2:2024 Control 2-3


🛠️ Setup & Installation


1. Prerequisites

• Windows 10 / 11 or Windows Server (Run terminal as Administrator to read Security logs)
• Python 3.9+
• MySQL Server & MySQL Workbench

2. Initialize the MySQL Database

Open MySQL Workbench and execute schema.sql to create the live_siem_db database and security_alerts table.

3. Install Python Dependencies

bash
pip install -r requirements.txt
Use code with caution.

4. Configure & Run the Agent

1. Open Live_Siem_monitor.py and update DB_CONFIG["password"] with your local MySQL password.
2. Launch an Administrator terminal and run:
bash
python Live_Siem_monitor.py
Use code with caution.

🧪 Attack Simulation & Validation


Test 1: Malicious PowerShell Execution (Event ID 4104)

powershell
powershell.exe -Command "Write-Host 'whoami simulation'"
Use code with caution.

Test 2: Brute-Force Window (Event ID 4625)

Lock the workstation (Win + L) and enter an invalid password 3 times within 60 seconds to trigger the CRITICAL correlation alert and verify database insertion:
sql
SELECT * FROM live_siem_db.security_alerts ORDER BY alert_id DESC;
Use code with caution.
## 📸 Proof of Execution
![Live SIEM Alert](live_siem_alert.png)


![MySQL Security Alerts Table](mysql-alerts.png)
