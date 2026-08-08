# 🛡️ Gostyy-LogSentry

> **Live DFIR Artifact Extractor & Forensic Report Generator**

`Gostyy-LogSentry` is a lightweight Python-based incident response and live digital forensics tool. It allows security analysts and system admins to capture real-time memory artifacts, process states, and active network connections, wrapping the evidence with SHA-256 cryptographic hashes to ensure data integrity and chain of custody.

---

## ✨ Features

* **⚡ Live RAM & Process Extraction:** Scans running processes, parent PIDs, user sessions, and executable paths.
* **🌐 Network Connection Auditing:** Identifies active `ESTABLISHED` inbound and outbound sockets with port numbers.
* **🔒 Evidence Integrity Protection:** Calculates a **SHA-256 Hash** for every generated JSON report to prevent tampering.
* **🖥️ Modern GUI Interface:** Built with `CustomTkinter` featuring a clean dark-mode dashboard.
* **🧹 Automated Log Rotation:** Automatically holds the last 5 forensic reports and includes a manual purge function to prevent disk clutter.

---

## 🛠️ Tech Stack

* **Language:** Python 3.x
* **GUI Framework:** CustomTkinter
* **System Metrics:** `psutil`
* **Cryptography:** `hashlib` (SHA-256)

---

## 🚀 Quick Start

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/YOUR_USERNAME/Gostyy-LogSentry.git](https://github.com/YOUR_USERNAME/Gostyy-LogSentry.git)
   cd Gostyy-LogSentry


## 1/ Install dependencies
    
    pip install customtkinter psutil

## 2/ Run the Application

 - GUI App: Run python app.py or double-click GostyyLogSentry.bat.

 - CLI Script: Run python main.py.
  
## 📸 Screenshots
![Gostyy Sentry Dashboard](assets/dashboard.png)
![Gostyy Sentry Dashboard](assets/Filesystem.png)
![Gostyy Sentry Dashboard](assets/genral.png)
![Gostyy Sentry Dashboard](assets/livescan.png)


