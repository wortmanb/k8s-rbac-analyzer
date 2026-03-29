# Kubernetes RBAC Analyzer

CLI tool for auditing Kubernetes RBAC configurations. Identifies security risks, overly permissive roles, unused bindings, and privilege escalation paths.

## Features

- **🔍 Security Analysis:** Detects overly permissive roles, wildcard access, and privilege escalation paths
- **📊 Role Inventory:** Lists all Roles and ClusterRoles with permission counts
- **🔗 Binding Analysis:** Shows role bindings with subject details
- **👤 Subject View:** Analyze permissions by user, group, or ServiceAccount
- **👻 Unused Detection:** Finds roles without bindings and orphaned bindings
- **📋 Multiple Output Formats:** Terminal (colorized), JSON, Markdown
- **🚦 CI/CD Friendly:** Exit codes (0=healthy, 1=warning, 2=critical, 3=error)
- **⚡ Parallel Fetching:** Fast concurrent API queries
- **⚙️ Zero Dependencies:** Pure Python stdlib

## Installation

```bash
./install.sh
```

This creates a symlink at `~/bin/k8s-rbac-analyzer`.

## Usage

```bash
# Summary with security issues (default)
k8s-rbac-analyzer

# List all roles with permissions
k8s-rbac-analyzer roles

# Show role bindings
k8s-rbac-analyzer bindings

# Analyze by subject (users, groups, ServiceAccounts)
k8s-rbac-analyzer subjects

# Detailed security risk analysis
k8s-rbac-analyzer risks

# Find unused roles and orphaned bindings
k8s-rbac-analyzer unused

# JSON output for scripting
k8s-rbac-analyzer --json

# Markdown report
k8s-rbac-analyzer --markdown

# Include system roles in output
k8s-rbac-analyzer roles --show-system

# Save report to file
k8s-rbac-analyzer --markdown -o rbac-report.md
```

## Sample Output

```
Kubernetes RBAC Analysis
============================================================

Overview
----------------------------------------
  ClusterRoles: 85
  Roles: 32
  ClusterRoleBindings: 52
  RoleBindings: 45

Security Issues
----------------------------------------
  🟢 Critical: 0
  🟡 Warning: 12

🟡 Warnings
----------------------------------------
  ! custom-admin
    Wildcard verbs on sensitive resources: secrets, configmaps
  ! monitoring-role
    Sensitive resource access: pods/exec with create

👻 Unused Resources
----------------------------------------
  Unused Roles/ClusterRoles: 3
  Orphaned Bindings: 1

============================================================
Status: HEALTHY
```

## Security Checks

The analyzer detects:

### Critical Issues
- **Full wildcard access:** `*` verbs on `*` resources
- **Privilege escalation verbs:** `bind`, `escalate`, `impersonate`
- **Pod exec/attach access:** Can execute commands in containers
- **Secrets with dangerous verbs:** create/update/delete on secrets
- **ServiceAccount token creation:** Can create tokens for impersonation

### Warnings
- **Wildcard verbs:** `*` verbs on specific resources
- **Wildcard resources:** All resources with dangerous verbs
- **Sensitive resource access:** configmaps, nodes, RBAC resources
- **Node-level access:** Direct node manipulation capabilities

## Exit Codes

- `0` - No issues found
- `1` - Warnings present (no critical issues)
- `2` - Critical issues found
- `3` - Error (kubectl unavailable, API errors)

## Use Cases

- **Security Audits:** Regular RBAC security reviews
- **Compliance:** Document RBAC configurations for auditors
- **Cleanup:** Identify unused roles for removal
- **Onboarding:** Understand cluster RBAC structure
- **CI/CD:** Automated RBAC validation in pipelines

## Technical Details

- **Python 3.8+** required
- **kubectl** must be configured with cluster access
- Uses `kubectl get` with JSON output for data gathering
- Parallel API queries using ThreadPoolExecutor
- No external Python dependencies

## License

MIT
