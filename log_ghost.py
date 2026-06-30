#!/usr/bin/env python3
import re
import sys
import os
import subprocess
import time

def load_rules():
    """Finds and loads rules relative to the script's installation directory."""
    script_dir = os.path.dirname(os.path.realpath(__file__))
    rules_file = os.path.join(script_dir, "rules.conf")
    
    rules = {}
    if not os.path.exists(rules_file):
        return {
            "IPv4": r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"
        }
    
    with open(rules_file, 'r') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if ":" in line:
                label, pattern = line.split(":", 1)
                rules[label.strip()] = pattern.strip()
    return rules

def add_new_rule(label, pattern):
    """Appends a new sensitive regex pattern rule safely to rules.conf."""
    script_dir = os.path.dirname(os.path.realpath(__file__))
    rules_file = os.path.join(script_dir, "rules.conf")
    
    label = label.strip()
    pattern = pattern.strip()
    
    try:
        with open(rules_file, 'a') as f:
            f.write(f"\n{label} : {pattern}")
        print(f"[+] Successfully added new rule '{label}' to configuration.")
    except Exception as e:
        print(f"[-] Failed to update rules.conf: {e}")

def send_notification(summary_counts):
    """Sends a native Linux desktop notification about intercepted leaks."""
    details = ", ".join([f"{k}: {v}" for k, v in summary_counts.items()])
    title = "⚠️ Log Ghost Monitor Alert"
    message = f"Sensitive leaks blocked in real-time!\n{details}"
    
    try:
        subprocess.run(["notify-send", "-u", "critical", title, message], check=True)
    except FileNotFoundError:
        pass

def sanitize_line(line, patterns, leak_counts):
    """Scans and redacts a single line against all rules."""
    modified_line = line
    for label, pattern in patterns.items():
        matches = re.findall(pattern, modified_line)
        if matches:
            leak_counts[label] = leak_counts.get(label, 0) + len(matches)
            modified_line = re.sub(pattern, f"[{label.upper()}_REDACTED]", modified_line)
    return modified_line

def tail_and_monitor(file_path):
    """Continuously monitors a file, following it even through log rotations."""
    patterns = load_rules()
    leak_counts = {}
    last_alert_time = 0
    
    print(f"[*] Starting live monitor on {file_path}...")
    print("[*] Press Ctrl+C to stop monitoring.\n---")
    
    try:
        f = open(file_path, 'r')
        f.seek(0, os.SEEK_END)
        current_inode = os.stat(file_path).st_ino
        
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                try:
                    if os.stat(file_path).st_ino != current_inode:
                        print("\n[!] Log rotation detected! Reopening fresh log file...")
                        f.close()
                        f = open(file_path, 'r')
                        current_inode = os.stat(file_path).st_ino
                except FileNotFoundError:
                    continue
                continue
                
            clean_line = sanitize_line(line, patterns, leak_counts)
            print(clean_line, end='', flush=True)
            
            if leak_counts and (time.time() - last_alert_time > 5):
                send_notification(leak_counts)
                leak_counts.clear()
                last_alert_time = time.time()
                
    except KeyboardInterrupt:
        print("\n[-] Live monitoring stopped.")
    finally:
        f.close()

def main():
    if len(sys.argv) < 2:
        print("Usage:")
        print("  log-ghost <file_path>             # Static single-run scan")
        print("  log-ghost --tail <file_path>      # Live monitoring + Logrotate protection")
        print("  log-ghost --add '<Label>' '<Regex>' # Add a custom tracking pattern")
        sys.exit(1)
        
    # Check flags FIRST before processing positional file paths
    if sys.argv[1] == "--add":
        if len(sys.argv) < 4:
            print("[-] Error: Missing arguments. Use: log-ghost --add 'LabelName' 'RegexPattern'")
            sys.exit(1)
        add_new_rule(sys.argv[2], sys.argv[3])
        sys.exit(0)
        
    if sys.argv[1] == "--tail":
        if len(sys.argv) < 3:
            print("[-] Error: Please specify a file path to monitor.")
            sys.exit(1)
        file_path = sys.argv[2]
        if not os.path.exists(file_path):
            print(f"[-] Error: File '{file_path}' not found.")
            sys.exit(1)
        tail_and_monitor(file_path)
        sys.exit(0)

    # Standard One-Time execution path
    file_path = sys.argv[1]
    if not os.path.exists(file_path):
        print(f"[-] Error: File '{file_path}' not found.")
        sys.exit(1)
        
    patterns = load_rules()
    leak_counts = {}
    sanitized_lines = []
    
    print(f"[*] Ghosting {file_path}...\n---")
    with open(file_path, 'r') as file:
        for line in file:
            clean_line = sanitize_line(line, patterns, leak_counts)
            sanitized_lines.append(clean_line)
            print(clean_line, end='')

    base, ext = os.path.splitext(file_path)
    output_path = f"{base}_clean{ext}"
    with open(output_path, 'w') as out_file:
        out_file.writelines(sanitized_lines)
    print(f"\n[+] Saved clean log to: {output_path}")

    if leak_counts:
        send_notification(leak_counts)

if __name__ == "__main__":
    main()
