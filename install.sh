#!/bin/bash
# Install k8s-rbac-analyzer to ~/bin

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="$HOME/bin"

mkdir -p "$BIN_DIR"

chmod +x "$SCRIPT_DIR/k8s_rbac_analyzer.py"
ln -sf "$SCRIPT_DIR/k8s_rbac_analyzer.py" "$BIN_DIR/k8s-rbac-analyzer"

echo "Installed k8s-rbac-analyzer to $BIN_DIR/k8s-rbac-analyzer"
echo ""
echo "Usage:"
echo "  k8s-rbac-analyzer              # Summary with security issues"
echo "  k8s-rbac-analyzer roles        # List all roles"
echo "  k8s-rbac-analyzer risks        # Detailed security analysis"
echo "  k8s-rbac-analyzer unused       # Find unused roles/bindings"
echo "  k8s-rbac-analyzer --json       # JSON output for scripting"
