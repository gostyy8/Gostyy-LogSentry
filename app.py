import datetime
import hashlib
import json
import os
import platform
import threading
import customtkinter as ctk
import psutil

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")


class GostyyLogSentryApp(ctk.CTk):

  def __init__(self):
    super().__init__()

    self.title("Gostyy-LogSentry v1.1 | Live Forensics Extractor")
    self.geometry("850x580")
    self.resizable(False, False)

    self.grid_columnconfigure(1, weight=1)
    self.grid_rowconfigure(0, weight=1)

    # --- القائمة الجانبية (Left Sidebar) ---
    self.sidebar_frame = ctk.CTkFrame(self, width=220, corner_radius=0)
    self.sidebar_frame.grid(row=0, column=0, sticky="nsew")

    self.logo_label = ctk.CTkLabel(
        self.sidebar_frame,
        text="🛡️ Gostyy Sentry",
        font=ctk.CTkFont(size=20, weight="bold"),
    )
    self.logo_label.pack(padx=20, pady=(20, 5))

    self.sub_label = ctk.CTkLabel(
        self.sidebar_frame,
        text="DFIR Live Artifact Extractor",
        font=ctk.CTkFont(size=11, slant="italic"),
        text_color="gray",
    )
    self.sub_label.pack(padx=20, pady=(0, 20))

    # أزرار التحكم
    self.btn_scan = ctk.CTkButton(
        self.sidebar_frame,
        text="🚀 Start Live Scan",
        command=self.start_scan_thread,
    )
    self.btn_scan.pack(padx=20, pady=10)

    # زر تنظيف الملفات القديمة الناري🔥
    self.btn_purge = ctk.CTkButton(
        self.sidebar_frame,
        text="🗑️ Purge Old Reports",
        fg_color="#C0392B",
        hover_color="#922B21",
        command=self.purge_old_reports,
    )
    self.btn_purge.pack(padx=20, pady=10)

    self.btn_clear = ctk.CTkButton(
        self.sidebar_frame,
        text="🧹 Clear Console",
        fg_color="transparent",
        border_width=1,
        command=self.clear_console,
    )
    self.btn_clear.pack(padx=20, pady=10)

    # --- منطقة العرض الرئيسية (Main Console) ---
    self.main_frame = ctk.CTkFrame(self)
    self.main_frame.grid(row=0, column=1, padx=15, pady=15, sticky="nsew")
    self.main_frame.grid_columnconfigure(0, weight=1)
    self.main_frame.grid_rowconfigure(1, weight=1)

    self.status_label = ctk.CTkLabel(
        self.main_frame,
        text="System Status: Ready",
        font=ctk.CTkFont(size=14, weight="bold"),
        anchor="w",
    )
    self.status_label.grid(row=0, column=0, padx=15, pady=10, sticky="w")

    self.console_textbox = ctk.CTkTextbox(
        self.main_frame,
        font=ctk.CTkFont(family="Consolas", size=12),
        wrap="none",
    )
    self.console_textbox.grid(
        row=1, column=0, padx=15, pady=(0, 15), sticky="nsew"
    )

    self.log_message(
        "[+] App initialized. Old reports rotation enabled (Max 5 reports)."
    )

  def log_message(self, message):
    self.console_textbox.insert("end", message + "\n")
    self.console_textbox.see("end")

  def clear_console(self):
    self.console_textbox.delete("1.0", "end")

  def auto_rotate_reports(self, max_reports=5):
    """دالة التدوير التلقائي: تبقي آخر 5 تقارير فقط وتمسح الباقي"""
    report_files = [
        f
        for f in os.listdir(".")
        if f.startswith("Gostyy_Report_") and f.endswith(".json")
    ]
    report_files.sort(key=os.path.getmtime)  # ترتيب حسب وقت الإنشاء

    if len(report_files) > max_reports:
      files_to_remove = report_files[:-max_reports]
      for old_file in files_to_remove:
        try:
          os.remove(old_file)
          self.log_message(f"[🧹 Auto-Rotate] Purged old report: {old_file}")
        except Exception as e:
          self.log_message(f"[-] Failed to delete {old_file}: {e}")

  def purge_old_reports(self):
    """زر التفريغ اليدوي بالكامل"""
    report_files = [
        f
        for f in os.listdir(".")
        if f.startswith("Gostyy_Report_") and f.endswith(".json")
    ]
    if not report_files:
      self.log_message("[ℹ] No report files found to purge.")
      return

    count = 0
    for file in report_files:
      try:
        os.remove(file)
        count += 1
      except Exception as e:
        self.log_message(f"[-] Error deleting {file}: {e}")

    self.log_message(
        f"[🔥 Purge Complete] Successfully deleted {count} report file(s)."
    )

  def start_scan_thread(self):
    self.btn_scan.configure(state="disabled")
    self.status_label.configure(
        text="System Status: Scanning...", text_color="#E67E22"
    )
    threading.Thread(target=self.run_forensic_scan, daemon=True).start()

  def run_forensic_scan(self):
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    report_data = {
        "scan_info": {
            "timestamp": timestamp,
            "os": platform.system(),
            "os_release": platform.release(),
        },
        "running_processes": [],
        "active_connections": [],
    }

    self.log_message(f"\n[=] Starting Forensic Scan at {timestamp}")

    # 1. جمع العمليات
    for proc in psutil.process_iter(["pid", "name", "username"]):
      try:
        report_data["running_processes"].append(proc.info)
      except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass

    # 2. جمع الاتصالات
    try:
      connections = psutil.net_connections(kind="inet")
      for conn in connections:
        if conn.status == "ESTABLISHED":
          report_data["active_connections"].append({
              "laddr": f"{conn.laddr.ip}:{conn.laddr.port}",
              "raddr": (
                  f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "N/A"
              ),
              "pid": conn.pid,
          })
    except Exception as e:
      pass

    # 3. حفظ الملف
    filename = f"Gostyy_Report_{timestamp}.json"
    with open(filename, "w", encoding="utf-8") as f:
      json.dump(report_data, f, indent=4)

    # 4. حساب الهاش
    sha256 = hashlib.sha256()
    with open(filename, "rb") as f:
      for block in iter(lambda: f.read(4096), b""):
        sha256.update(block)

    self.log_message(f"[✔] Report generated: {filename}")
    self.log_message(f"[🔒] Integrity SHA-256: {sha256.hexdigest()}")

    # 5. تنظيف وتدوير تلقائي
    self.auto_rotate_reports(max_reports=5)

    self.status_label.configure(
        text="System Status: Ready", text_color="#2ECC71"
    )
    self.btn_scan.configure(state="normal")


if __name__ == "__main__":
  app = GostyyLogSentryApp()
  app.mainloop()