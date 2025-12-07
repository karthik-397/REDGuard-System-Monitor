"""
REDGuard - Behavioral Endpoint Detection & Response Agent
A lightweight Python-based EDR solution for real-time threat detection
Author: Karthik - MCA Final Year Project
Version: 1.3
"""

import psutil
import time
import json
import os   
import smtplib
import socket
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime, timezone
from pathlib import Path
from collections import defaultdict


# ==================== CONFIGURATION ====================
class Config:
    # Host info
    HOSTNAME = socket.gethostname()

    # Email Settings
    SMTP_SERVER = "smtp.gmail.com"
    SMTP_PORT = 587
    SENDER_EMAIL = "test1@gmail.com"  # Change this
    SENDER_PASSWORD = "ABCD EFGH IJKL MNOP"  # Use Gmail App Password
    ALERT_EMAIL = "test2@gmail.com"  # Change this

    # Monitoring Thresholds
    CPU_THRESHOLD = 80.0  # CPU usage percentage
    RAM_THRESHOLD = 85.0  # RAM usage percentage
    PERSISTENT_THRESHOLD_COUNT = 3  # Consecutive violations

    # Process Monitoring
    PROCESS_CPU_THRESHOLD = 70.0  # Per-process CPU %

    # File Monitoring
    MONITORED_FOLDERS = [
        str(Path.home() / "Documents"),
        str(Path.home() / "Desktop"),
    ]
    FILE_CHANGE_THRESHOLD = 50  # Files changed in interval
    MONITORING_INTERVAL = 5  # Seconds between checks

    # Network Monitoring
    NETWORK_UPLOAD_THRESHOLD = 10 * 1024 * 1024  # 10 MB/s
    NETWORK_DOWNLOAD_THRESHOLD = 20 * 1024 * 1024  # 20 MB/s

    # Logging – single file, keep appending/updating
    LOG_DIR = r"D:\MCA_Project\Log"
    LOG_FILE = os.path.join(LOG_DIR, "redgarudlog.json")

    # Behavioural pattern samples required to treat as "real" alert
    MIN_PATTERN_SAMPLES_FOR_STRONG_ALERT = 1000

    # Health email interval (seconds) – 1 hour
    HEALTH_EMAIL_INTERVAL = 60 * 60


# ==================== SEVERITY LEVELS ====================
class Severity:
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


# ==================== EVENT LOGGER ====================
class EventLogger:
    def __init__(self):
        self.log_file = Config.LOG_FILE
        self._ensure_log_file()

    def _ensure_log_file(self):
        log_dir = os.path.dirname(self.log_file)
        if log_dir and not os.path.exists(log_dir):
            os.makedirs(log_dir, exist_ok=True)

        if not os.path.exists(self.log_file):
            with open(self.log_file, 'w') as f:
                json.dump([], f)

    def _utc_now_iso(self):
        ts = datetime.now(timezone.utc).isoformat()
        return ts.replace("+00:00", "Z")

    def _next_action(self, event_type, severity, details):
        if event_type == "SUSPICIOUS_PROCESS":
            proc = details.get("process")
            pid = details.get("pid")
            if severity in (Severity.HIGH, Severity.CRITICAL):
                return (
                    f"Immediately review process '{proc}' (PID {pid}) on host {Config.HOSTNAME}. "
                    f"If untrusted, kill the process and run a full malware scan."
                )
            else:
                return (
                    f"Monitor process '{proc}' (PID {pid}) on host {Config.HOSTNAME} for continued abnormal behavior."
                )
        elif event_type == "HIGH_CPU_USAGE":
            return (
                f"Check running applications and services on host {Config.HOSTNAME}. "
                f"Identify and optimize or terminate CPU-heavy tasks."
            )
        elif event_type == "HIGH_RAM_USAGE":
            return (
                f"Review memory-consuming applications on host {Config.HOSTNAME}. "
                f"Consider closing unnecessary programs."
            )
        elif event_type == "RANSOMWARE_LIKE_ACTIVITY":
            return (
                f"Immediately back up critical data, disconnect host {Config.HOSTNAME} from the network if activity "
                f"is not expected, and investigate for ransomware."
            )
        elif event_type in ("NETWORK_UPLOAD_SPIKE", "NETWORK_DOWNLOAD_SPIKE"):
            return (
                f"Inspect active network connections and running processes on host {Config.HOSTNAME} for possible "
                f"data exfiltration or large, unexpected transfers."
            )
        elif event_type == "SYSTEM_START":
            return "No action required. REDGuard monitoring has started successfully."
        elif event_type == "SYSTEM_STOP":
            return "No action required. REDGuard monitoring was intentionally stopped."
        else:
            return "Review this event in context of other alerts to determine next steps."

    def _load_logs(self):
        try:
            with open(self.log_file, 'r') as f:
                data = f.read().strip()
                if not data:
                    return []
                return json.loads(data)
        except (FileNotFoundError, json.JSONDecodeError):
            return []

    def _save_logs(self, logs):
        with open(self.log_file, 'w') as f:
            json.dump(logs, f, indent=2)

    def log_event(self, event_type, severity, message, details=None):
        if severity is None:
            return

        timestamp_utc = self._utc_now_iso()

        event = {
            "timestamp_utc": timestamp_utc,
            "host": Config.HOSTNAME,
            "event_type": event_type,
            "severity": severity,
            "message": message,
            "details": details or {}
        }

        event["next_action"] = self._next_action(event_type, severity, event["details"])

        try:
            logs = self._load_logs()
            logs.append(event)
            self._save_logs(logs)

            print("[LOG]", severity, event_type, ":", message)

            if severity == Severity.CRITICAL:
                self._send_email_alert(event)

        except Exception as e:
            print("Error logging event:", e)

    def _send_email_alert(self, event):
        try:
            msg = MIMEMultipart()
            msg['From'] = Config.SENDER_EMAIL
            msg['To'] = Config.ALERT_EMAIL
            msg['Subject'] = "[CRITICAL ALERT] " + event['event_type']

            body = f"""
REDGuard Critical Security Alert

Host: {event['host']}
Timestamp (UTC): {event['timestamp_utc']}
Event Type: {event['event_type']}
Severity: {event['severity']}
Message: {event['message']}

Details:
{json.dumps(event['details'], indent=2)}

Suggested Next Action:
{event['next_action']}

This is an automated alert from REDGuard Endpoint Monitoring Agent.
Investigate immediately.
"""
            msg.attach(MIMEText(body, 'plain'))

            server = smtplib.SMTP(Config.SMTP_SERVER, Config.SMTP_PORT)
            server.starttls()
            server.login(Config.SENDER_EMAIL, Config.SENDER_PASSWORD)
            server.send_message(msg)
            server.quit()

            print("[+] Critical alert email sent")

        except Exception as e:
            print("[!] Failed to send email:", e)

    def send_health_email(self, health_status: dict):
        try:
            msg = MIMEMultipart()
            msg['From'] = Config.SENDER_EMAIL
            msg['To'] = Config.ALERT_EMAIL
            msg['Subject'] = f"[HEALTH STATUS] {health_status['overall_status']} - {Config.HOSTNAME}"

            body = f"""
REDGuard Health Status Report

Host: {Config.HOSTNAME}
Timestamp (UTC): {health_status['timestamp_utc']}
Overall Status: {health_status['overall_status']}

CPU Usage: {health_status['cpu_percent']:.2f}% (Threshold: {Config.CPU_THRESHOLD}%)
RAM Usage: {health_status['ram_percent']:.2f}% (Threshold: {Config.RAM_THRESHOLD}%)

Top Processes by CPU:
{json.dumps(health_status['top_processes'], indent=2)}

Notes:
- This is an automated periodic health email from REDGuard.
- Frequency: On startup and every {Config.HEALTH_EMAIL_INTERVAL // 60} minutes while agent is running.
"""
            msg.attach(MIMEText(body, 'plain'))

            server = smtplib.SMTP(Config.SMTP_SERVER, Config.SMTP_PORT)
            server.starttls()
            server.login(Config.SENDER_EMAIL, Config.SENDER_PASSWORD)
            server.send_message(msg)
            server.quit()

            print("[+] Health status email sent")

        except Exception as e:
            print("[!] Failed to send health email:", e)


# ==================== CPU & RAM MONITOR ====================
class SystemResourceMonitor:
    def __init__(self, logger):
        self.logger = logger
        self.cpu_violations = 0
        self.ram_violations = 0

    def check_resources(self):
        cpu_percent = psutil.cpu_percent(interval=1)
        ram_percent = psutil.virtual_memory().percent

        if cpu_percent > Config.CPU_THRESHOLD:
            self.cpu_violations += 1
            severity = self._calc_severity(self.cpu_violations)
            self.logger.log_event(
                "HIGH_CPU_USAGE",
                severity,
                f"CPU {cpu_percent:.2f}% exceeds {Config.CPU_THRESHOLD}%",
                {"cpu_percent": cpu_percent, "violations": self.cpu_violations}
            )
        else:
            self.cpu_violations = 0

        if ram_percent > Config.RAM_THRESHOLD:
            self.ram_violations += 1
            severity = self._calc_severity(self.ram_violations)
            self.logger.log_event(
                "HIGH_RAM_USAGE",
                severity,
                f"RAM {ram_percent:.2f}% exceeds {Config.RAM_THRESHOLD}%",
                {"ram_percent": ram_percent, "violations": self.ram_violations}
            )
        else:
            self.ram_violations = 0

    def _calc_severity(self, count):
        if count >= Config.PERSISTENT_THRESHOLD_COUNT * 2:
            return Severity.CRITICAL
        elif count >= Config.PERSISTENT_THRESHOLD_COUNT:
            return Severity.HIGH
        elif count >= 2:
            return Severity.MEDIUM
        return Severity.LOW


# ==================== PROCESS MONITOR ====================
class ProcessMonitor:
    def __init__(self, logger):
        self.logger = logger
        self.suspicious_processes = defaultdict(int)
        self.process_sample_counts = defaultdict(int)

        self.whitelist_names = {
            "System Idle Process",
            "System",
        }

        self.high_risk_names = {
            "powershell.exe",
            "cmd.exe",
            "wscript.exe",
            "cscript.exe",
            "mshta.exe",
            "rundll32.exe",
            "regsvr32.exe",
            "python.exe",
            "pythonw.exe",
        }

    def check_processes(self):
        try:
            for proc in psutil.process_iter(['pid', 'name']):
                try:
                    pid = proc.info['pid']
                    name = proc.info['name'] or "UNKNOWN"

                    if pid == 0 or name in self.whitelist_names:
                        continue

                    self.process_sample_counts[name] += 1
                    sample_count = self.process_sample_counts[name]

                    raw_cpu = proc.cpu_percent(interval=0.1)
                    cpu = max(0.0, min(raw_cpu, 100.0))

                    if cpu > Config.PROCESS_CPU_THRESHOLD:
                        self.suspicious_processes[pid] += 1
                        violation_count = self.suspicious_processes[pid]

                        severity = self._calc_severity(
                            pid=pid,
                            process_name=name,
                            violation_count=violation_count,
                            sample_count=sample_count
                        )

                        if severity is None:
                            continue

                        details = {
                            "process": name,
                            "pid": pid,
                            "cpu_percent": cpu,
                            "violations": violation_count,
                            "pattern_sample_count": sample_count,
                            "pattern_min_samples_for_strong_alert": Config.MIN_PATTERN_SAMPLES_FOR_STRONG_ALERT,
                            "learning_mode": sample_count < Config.MIN_PATTERN_SAMPLES_FOR_STRONG_ALERT,
                            "reference_pattern": "HIGH_CPU_PERSISTENT_BEHAVIOR"
                        }

                        self.logger.log_event(
                            "SUSPICIOUS_PROCESS",
                            severity,
                            f"Process {name} (PID {pid}) CPU {cpu:.2f}%",
                            details
                        )

                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue

        except Exception as e:
            print("Process monitoring error:", e)

    def _calc_severity(self, pid, process_name, violation_count, sample_count):
        high_risk = process_name in self.high_risk_names

        if sample_count < Config.MIN_PATTERN_SAMPLES_FOR_STRONG_ALERT and not high_risk:
            if violation_count >= 5:
                return Severity.MEDIUM
            elif violation_count >= 3:
                return Severity.LOW
            else:
                return None

        if violation_count >= 8:
            return Severity.CRITICAL
        elif violation_count >= 5:
            return Severity.HIGH
        elif violation_count >= 3:
            return Severity.MEDIUM
        elif violation_count >= 2:
            return Severity.LOW
        else:
            return None


# ==================== FILE MONITOR ====================
class FileActivityMonitor:
    def __init__(self, logger):
        self.logger = logger
        self.file_snapshots = {}
        self.rapid_change_count = 0

    def _snapshot(self, folder):
        snap = {}
        try:
            for root, _, files in os.walk(folder):
                for f in files:
                    path = os.path.join(root, f)
                    try:
                        stat = os.stat(path)
                        snap[path] = {'mtime': stat.st_mtime, 'size': stat.st_size}
                    except (OSError, PermissionError):
                        pass
        except Exception:
            pass
        return snap

    def _detect_changes(self, old, new):
        changes = 0
        for p, data in new.items():
            if p not in old or data['mtime'] != old[p]['mtime']:
                changes += 1
        for p in old:
            if p not in new:
                changes += 1
        return changes

    def check_file_activity(self):
        total = 0
        for folder in Config.MONITORED_FOLDERS:
            if not os.path.exists(folder):
                continue

            current = self._snapshot(folder)
            if folder in self.file_snapshots:
                old = self.file_snapshots[folder]
                changes = self._detect_changes(old, current)
                total += changes

            self.file_snapshots[folder] = current

        if total > Config.FILE_CHANGE_THRESHOLD:
            self.rapid_change_count += 1
            severity = self._file_severity(total)

            self.logger.log_event(
                "RANSOMWARE_LIKE_ACTIVITY",
                severity,
                f"Rapid file changes detected: {total}",
                {
                    "file_changes": total,
                    "consecutive_intervals": self.rapid_change_count,
                    "threshold": Config.FILE_CHANGE_THRESHOLD
                }
            )
        else:
            self.rapid_change_count = 0

    def _file_severity(self, count):
        if self.rapid_change_count >= 3:
            return Severity.CRITICAL
        elif count > Config.FILE_CHANGE_THRESHOLD * 2:
            return Severity.HIGH
        return Severity.MEDIUM


# ==================== NETWORK MONITOR ====================
class NetworkMonitor:
    def __init__(self, logger):
        self.logger = logger
        self.last_stats = None
        self.spike_count = 0

    def check_network_activity(self):
        try:
            stats = psutil.net_io_counters()

            if self.last_stats:
                up = stats.bytes_sent - self.last_stats.bytes_sent
                down = stats.bytes_recv - self.last_stats.bytes_recv

                up_rate = up / Config.MONITORING_INTERVAL
                down_rate = down / Config.MONITORING_INTERVAL

                if up_rate > Config.NETWORK_UPLOAD_THRESHOLD:
                    self.spike_count += 1
                    severity = self._net_severity()
                    self.logger.log_event(
                        "NETWORK_UPLOAD_SPIKE",
                        severity,
                        f"Upload spike {up_rate:.2f} bytes/sec",
                        {"rate": up_rate, "threshold": Config.NETWORK_UPLOAD_THRESHOLD,
                         "spike_count": self.spike_count}
                    )

                if down_rate > Config.NETWORK_DOWNLOAD_THRESHOLD:
                    self.spike_count += 1
                    severity = self._net_severity()
                    self.logger.log_event(
                        "NETWORK_DOWNLOAD_SPIKE",
                        severity,
                        f"Download spike {down_rate:.2f} bytes/sec",
                        {"rate": down_rate, "threshold": Config.NETWORK_DOWNLOAD_THRESHOLD,
                         "spike_count": self.spike_count}
                    )

                if up_rate < Config.NETWORK_UPLOAD_THRESHOLD and down_rate < Config.NETWORK_DOWNLOAD_THRESHOLD:
                    self.spike_count = 0

            self.last_stats = stats

        except Exception as e:
            print("Network monitoring error:", e)

    def _net_severity(self):
        if self.spike_count >= 3:
            return Severity.CRITICAL
        return Severity.MEDIUM


# ==================== MAIN ENGINE ====================
class REDGuard:
    def __init__(self):
        print("=" * 60)
        print("REDGuard - Endpoint Monitoring Agent")
        print("Behavioral-Based Threat Detection System")
        print("=" * 60)

        self.logger = EventLogger()
        self.system_monitor = SystemResourceMonitor(self.logger)
        self.process_monitor = ProcessMonitor(self.logger)
        self.file_monitor = FileActivityMonitor(self.logger)
        self.network_monitor = NetworkMonitor(self.logger)

        self.running = False
        self.last_health_email_time = None

    def _build_health_snapshot(self):
        cpu = psutil.cpu_percent(interval=1)
        ram = psutil.virtual_memory().percent

        procs = []
        try:
            # One pass with real CPU sampling for each process
            for p in psutil.process_iter(['pid', 'name']):
                try:
                    name = p.info['name'] or "UNKNOWN"
                    pid = p.info['pid']
                    cpu_p = p.cpu_percent(interval=0.1)  # small sampling window
                    cpu_p = max(0.0, min(cpu_p, 100.0))
                    procs.append({
                        "name": name,
                        "pid": pid,
                        "cpu_percent": cpu_p
                    })
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception:
            pass

        procs.sort(key=lambda x: x['cpu_percent'], reverse=True)
        top5 = [p for p in procs if p['cpu_percent'] > 0][:5]

        overall_status = "OK"
        if cpu > Config.CPU_THRESHOLD or ram > Config.RAM_THRESHOLD:
            overall_status = "WARNING"

        timestamp_utc = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

        return {
            "timestamp_utc": timestamp_utc,
            "overall_status": overall_status,
            "cpu_percent": cpu,
            "ram_percent": ram,
            "top_processes": top5
        }

    def _send_health_if_needed(self, force=False):
        now = datetime.now(timezone.utc)
        if force or self.last_health_email_time is None:
            health = self._build_health_snapshot()
            self.logger.send_health_email(health)
            self.last_health_email_time = now
            return

        elapsed = (now - self.last_health_email_time).total_seconds()
        if elapsed >= Config.HEALTH_EMAIL_INTERVAL:
            health = self._build_health_snapshot()
            self.logger.send_health_email(health)
            self.last_health_email_time = now

    def start(self):
        self.running = True

        print("\n[+] Starting REDGuard monitoring...")
        print("[+] Host:", Config.HOSTNAME)
        print("[+] Monitoring interval:", Config.MONITORING_INTERVAL, "seconds")
        print("[+] Log file:", Config.LOG_FILE)
        print("[+] Alert email:", Config.ALERT_EMAIL)
        print("\nPress Ctrl+C to stop...\n")

        self.logger.log_event(
            "SYSTEM_START",
            Severity.LOW,
            "REDGuard monitoring started",
            {"interval": Config.MONITORING_INTERVAL}
        )

        # Send initial health email at startup
        self._send_health_if_needed(force=True)

        try:
            while self.running:
                print("[INFO]", datetime.now().strftime("%H:%M:%S"), "Running checks...")
                self.system_monitor.check_resources()
                self.process_monitor.check_processes()
                self.file_monitor.check_file_activity()
                self.network_monitor.check_network_activity()

                # Periodic health email (every 1 hour)
                self._send_health_if_needed(force=False)

                time.sleep(Config.MONITORING_INTERVAL)

        except KeyboardInterrupt:
            self.stop()

    def stop(self):
        print("\n[+] Stopping REDGuard monitoring...")
        self.running = False

        self.logger.log_event(
            "SYSTEM_STOP",
            Severity.LOW,
            "Monitoring stopped",
            {}
        )
        print("[+] Logs saved to", Config.LOG_FILE)


# ==================== ENTRY POINT ====================
if __name__ == "__main__":
    redguard = REDGuard()
    redguard.start()
