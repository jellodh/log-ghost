#!/usr/bin/env bash

if [ "$EUID" -ne 0 ]; then
  echo "[-] Please run as root (sudo ./install.sh)"
  exit 1
fi

# Get the absolute current directory path of where the user cloned the repo
REPO_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )"

echo "[*] Creating global symlink for Log-Ghost..."
echo "[*] Target source: ${REPO_DIR}/log_ghost.py"

# Create a clean symlink to the script in the global path
ln -sf "${REPO_DIR}/log_ghost.py" /usr/local/bin/log-ghost

echo "[+] Success! You can now run 'log-ghost' from any folder on this machine."
