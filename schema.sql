CREATE DATABASE IF NOT EXISTS live_siem_db;
USE live_siem_db;
CREATE TABLE IF NOT EXISTS security_alerts (
alert_id INT AUTO_INCREMENT PRIMARY KEY,
event_time VARCHAR(50),
event_id INT,
severity VARCHAR(20),
alert_title VARCHAR(150),
compliance_mapping VARCHAR(100),
raw_details TEXT
);