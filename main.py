import datetime
import hashlib
import json
import os
import platform
import psutil


class GostyyLogSentry:

  def __init__(self):
    self.timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    self.report_data = {
        "scan_info": {
            "timestamp": self.timestamp,
            "os": platform.system(),
            "os_release": platform.release(),
            "machine": platform.machine(),
        },
        "running_processes": [],
        "active_connections": [],
    }

  def collect_processes(self):
    """جمع العمليات النشطة في النظام مع تفاصيل المسار والـ PID"""
    print("[+] Collecting running processes...")
    for proc in psutil.process_iter(
        ["pid", "name", "username", "exe", "create_time"]
    ):
      try:
        self.report_data["running_processes"].append(proc.info)
      except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        pass

  def collect_network_connections(self):
    """جمع الاتصالات الشبكية الحالية (IPs & Ports)"""
    print("[+] Collecting network connections...")
    try:
      connections = psutil.net_connections(kind="inet")
      for conn in connections:
        if conn.status == "ESTABLISHED":
          self.report_data["active_connections"].append({
              "fd": conn.fd,
              "family": str(conn.family),
              "type": str(conn.type),
              "laddr": f"{conn.laddr.ip}:{conn.laddr.port}",
              "raddr": (
                  f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "N/A"
              ),
              "status": conn.status,
              "pid": conn.pid,
          })
    except Exception as e:
      print(f"[-] Error collecting connections: {e}")

  def generate_json_report(self):
    """توليد التقرير الجنائي بصيغة JSON"""
    filename = f"Gostyy_Report_{self.timestamp}.json"
    print(f"[+] Generating report: {filename}")

    with open(filename, "w", encoding="utf-8") as f:
      json.dump(self.report_data, f, indent=4)

    # حساب الـ SHA-256 لحماية سلامة الدليل (Integrity Verification)
    sha256_hash = self.calculate_file_hash(filename)
    print(f"[✔] Report generated successfully!")
    print(f"[🔒] Evidence SHA-256 Hash: {sha256_hash}")

  @staticmethod
  def calculate_file_hash(filepath):
    """حساب هاش SHA256 لإثبات سلامة التقرير الجنائي"""
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
      for byte_block in iter(lambda: f.read(4096), b""):
        sha256.update(byte_block)
    return sha256.hexdigest()


if __name__ == "__main__":
  print("=" * 50)
  print("🛡️  GOSTYY-LOGSENTRY - LIVE FORENSICS EXTRACTOR  🛡️")
  print("=" * 50)

  sentry = GostyyLogSentry()
  sentry.collect_processes()
  sentry.collect_network_connections()
  sentry.generate_json_report()