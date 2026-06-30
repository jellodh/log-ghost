# 👻 Log Ghost

A location-agnostic, real-time Linux log sanitization engine and security watchdog. `log-ghost` automatically detects, redacts, and alerts users to sensitive data leaks (such as IP addresses, credentials, private keys, and hardware configurations) before they get published or uploaded to public spaces.

## 🚀 Features

*   **Dynamic Rule Engine**: Loads custom regex rules dynamically from an external configuration file.
*   **Real-time Tail Monitoring**: Follows live active system logs with `--tail`.
*   **Logrotate Immune**: Automatically tracks and recovers from log-rotation events using inode verification.
*   **Desktop Banner Alerts**: Sends critical native Linux system notifications when data exposure events occur.
*   **CLI Rule Manipulation**: Append and customize detection behaviors instantly from the terminal.

## 🛠️ Installation

Clone the repository to any directory on your local system and execute the installer:

```bash
git clone https://github.com
cd log-ghost
sudo ./install.sh
```

The tool uses relative symbol linking to guarantee the code will execute flawlessly regardless of the installation directory path.

## 💡 Usage Reference

### Static Scan (One-Time Execution)
To securely analyze and sanitize a static log file, generating a clean `*_clean.log` output copy:
```bash
log-ghost active_syslog.log
```

### Live Background Tailing
To monitor a system log interface continuously as entries arrive in real-time:
```bash
log-ghost --tail /var/log/auth.log
```

### Dynamic Configuration Insertion
To inject a custom tracking rule pattern straight from the CLI:
```bash
log-ghost --add "Internal_ID" "\bID-[0-9]{5}\b"
```
