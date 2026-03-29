#!/usr/bin/env python3
"""
Kubernetes RBAC Analyzer

CLI tool for auditing Kubernetes RBAC configurations. Identifies security
risks, overly permissive roles, unused bindings, and privilege escalation
paths.

Usage:
    k8s-rbac-analyzer                    # Summary with security issues
    k8s-rbac-analyzer roles              # List all roles with permissions
    k8s-rbac-analyzer bindings           # Show role bindings
    k8s-rbac-analyzer subjects           # Analyze by subject (users/SAs)
    k8s-rbac-analyzer risks              # Security risk analysis
    k8s-rbac-analyzer unused             # Find unused roles/bindings
    k8s-rbac-analyzer --json             # JSON output
    k8s-rbac-analyzer --markdown         # Markdown report
"""

import argparse
import json
import subprocess
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Set, Tuple

# ANSI colors
class Colors:
    RED = '\033[91m'
    YELLOW = '\033[93m'
    GREEN = '\033[92m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    MAGENTA = '\033[95m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    RESET = '\033[0m'

# Disable colors when not a TTY
if not sys.stdout.isatty():
    for attr in dir(Colors):
        if not attr.startswith('_'):
            setattr(Colors, attr, '')


# Security risk definitions
DANGEROUS_VERBS = {'*', 'create', 'update', 'patch', 'delete', 'deletecollection'}
ESCALATION_VERBS = {'bind', 'escalate', 'impersonate'}
SENSITIVE_RESOURCES = {
    'secrets', 'configmaps', 'pods/exec', 'pods/attach', 'pods/portforward',
    'serviceaccounts', 'serviceaccounts/token', 'nodes', 'nodes/proxy',
    'persistentvolumes', 'clusterroles', 'clusterrolebindings', 'roles',
    'rolebindings', 'certificatesigningrequests', 'tokenreviews',
    'subjectaccessreviews', 'selfsubjectaccessreviews', 'selfsubjectrulesreviews',
    'mutatingwebhookconfigurations', 'validatingwebhookconfigurations'
}
WILDCARD_RISK_RESOURCES = {'*', 'secrets', 'pods', 'deployments', 'daemonsets', 'statefulsets'}


@dataclass
class Rule:
    """Single RBAC rule."""
    api_groups: List[str]
    resources: List[str]
    verbs: List[str]
    resource_names: List[str] = field(default_factory=list)
    non_resource_urls: List[str] = field(default_factory=list)


@dataclass
class Role:
    """Role or ClusterRole."""
    name: str
    namespace: Optional[str]  # None for ClusterRole
    rules: List[Rule]
    is_cluster_role: bool
    labels: Dict[str, str] = field(default_factory=dict)
    annotations: Dict[str, str] = field(default_factory=dict)


@dataclass
class Binding:
    """RoleBinding or ClusterRoleBinding."""
    name: str
    namespace: Optional[str]  # None for ClusterRoleBinding
    role_ref: str
    role_ref_kind: str  # Role or ClusterRole
    subjects: List[Dict[str, str]]
    is_cluster_binding: bool


@dataclass
class SecurityIssue:
    """Security finding."""
    severity: str  # critical, warning, info
    category: str
    resource_type: str
    resource_name: str
    namespace: Optional[str]
    description: str
    details: str = ""


def run_kubectl(args: List[str], timeout: int = 30) -> Tuple[bool, str]:
    """Run kubectl command and return (success, output)."""
    try:
        result = subprocess.run(
            ['kubectl'] + args,
            capture_output=True,
            text=True,
            timeout=timeout
        )
        if result.returncode != 0:
            return False, result.stderr.strip()
        return True, result.stdout.strip()
    except subprocess.TimeoutExpired:
        return False, "Command timed out"
    except FileNotFoundError:
        return False, "kubectl not found"
    except Exception as e:
        return False, str(e)


def get_cluster_roles() -> List[Role]:
    """Fetch all ClusterRoles."""
    success, output = run_kubectl(['get', 'clusterroles', '-o', 'json'])
    if not success:
        return []
    
    roles = []
    try:
        data = json.loads(output)
        for item in data.get('items', []):
            rules = []
            for r in item.get('rules', []) or []:
                rules.append(Rule(
                    api_groups=r.get('apiGroups', ['']),
                    resources=r.get('resources', []),
                    verbs=r.get('verbs', []),
                    resource_names=r.get('resourceNames', []),
                    non_resource_urls=r.get('nonResourceURLs', [])
                ))
            roles.append(Role(
                name=item['metadata']['name'],
                namespace=None,
                rules=rules,
                is_cluster_role=True,
                labels=item['metadata'].get('labels', {}),
                annotations=item['metadata'].get('annotations', {})
            ))
    except json.JSONDecodeError:
        pass
    return roles


def get_roles() -> List[Role]:
    """Fetch all Roles across namespaces."""
    success, output = run_kubectl(['get', 'roles', '-A', '-o', 'json'])
    if not success:
        return []
    
    roles = []
    try:
        data = json.loads(output)
        for item in data.get('items', []):
            rules = []
            for r in item.get('rules', []) or []:
                rules.append(Rule(
                    api_groups=r.get('apiGroups', ['']),
                    resources=r.get('resources', []),
                    verbs=r.get('verbs', []),
                    resource_names=r.get('resourceNames', []),
                    non_resource_urls=r.get('nonResourceURLs', [])
                ))
            roles.append(Role(
                name=item['metadata']['name'],
                namespace=item['metadata'].get('namespace'),
                rules=rules,
                is_cluster_role=False,
                labels=item['metadata'].get('labels', {}),
                annotations=item['metadata'].get('annotations', {})
            ))
    except json.JSONDecodeError:
        pass
    return roles


def get_cluster_role_bindings() -> List[Binding]:
    """Fetch all ClusterRoleBindings."""
    success, output = run_kubectl(['get', 'clusterrolebindings', '-o', 'json'])
    if not success:
        return []
    
    bindings = []
    try:
        data = json.loads(output)
        for item in data.get('items', []):
            role_ref = item.get('roleRef', {})
            bindings.append(Binding(
                name=item['metadata']['name'],
                namespace=None,
                role_ref=role_ref.get('name', ''),
                role_ref_kind=role_ref.get('kind', 'ClusterRole'),
                subjects=item.get('subjects', []) or [],
                is_cluster_binding=True
            ))
    except json.JSONDecodeError:
        pass
    return bindings


def get_role_bindings() -> List[Binding]:
    """Fetch all RoleBindings across namespaces."""
    success, output = run_kubectl(['get', 'rolebindings', '-A', '-o', 'json'])
    if not success:
        return []
    
    bindings = []
    try:
        data = json.loads(output)
        for item in data.get('items', []):
            role_ref = item.get('roleRef', {})
            bindings.append(Binding(
                name=item['metadata']['name'],
                namespace=item['metadata'].get('namespace'),
                role_ref=role_ref.get('name', ''),
                role_ref_kind=role_ref.get('kind', 'Role'),
                subjects=item.get('subjects', []) or [],
                is_cluster_binding=False
            ))
    except json.JSONDecodeError:
        pass
    return bindings


def is_system_role(role: Role) -> bool:
    """Check if role is a system/built-in role."""
    name = role.name
    # System roles
    if name.startswith('system:'):
        return True
    # K8s built-in roles
    if name in {'admin', 'edit', 'view', 'cluster-admin'}:
        return True
    # Aggregated roles
    if 'aggregate-to' in str(role.labels):
        return True
    return False


def analyze_rule_risks(rule: Rule) -> List[Tuple[str, str]]:
    """Analyze a single rule for security risks. Returns list of (severity, description)."""
    risks = []
    
    # Check for wildcards
    if '*' in rule.verbs:
        if '*' in rule.resources:
            risks.append(('critical', 'Full wildcard access (all verbs on all resources)'))
        elif any(r in SENSITIVE_RESOURCES for r in rule.resources):
            risks.append(('critical', f'Wildcard verbs on sensitive resources: {", ".join(rule.resources)}'))
        else:
            risks.append(('warning', f'Wildcard verbs on: {", ".join(rule.resources)}'))
    
    if '*' in rule.resources and '*' not in rule.verbs:
        if any(v in DANGEROUS_VERBS for v in rule.verbs):
            risks.append(('warning', f'All resources with dangerous verbs: {", ".join(rule.verbs)}'))
    
    # Check for escalation verbs
    escalation = set(rule.verbs) & ESCALATION_VERBS
    if escalation:
        risks.append(('critical', f'Privilege escalation verbs: {", ".join(escalation)}'))
    
    # Check sensitive resource access
    for resource in rule.resources:
        if resource in SENSITIVE_RESOURCES:
            dangerous = set(rule.verbs) & DANGEROUS_VERBS
            if dangerous or '*' in rule.verbs:
                severity = 'critical' if resource in {'secrets', 'pods/exec', 'serviceaccounts/token'} else 'warning'
                risks.append((severity, f'Sensitive resource access: {resource} with {", ".join(rule.verbs)}'))
    
    # Check for pod/exec or attach
    if 'pods/exec' in rule.resources or 'pods/attach' in rule.resources:
        if 'create' in rule.verbs or '*' in rule.verbs:
            risks.append(('critical', 'Can exec/attach to pods (container escape risk)'))
    
    # Check for node access
    if 'nodes' in rule.resources or 'nodes/proxy' in rule.resources:
        if any(v in {'*', 'get', 'list', 'watch', 'update', 'patch'} for v in rule.verbs):
            risks.append(('warning', 'Node-level access'))
    
    return risks


def analyze_role_risks(role: Role) -> List[SecurityIssue]:
    """Analyze a role for security issues."""
    issues = []
    
    for rule in role.rules:
        risks = analyze_rule_risks(rule)
        for severity, description in risks:
            issues.append(SecurityIssue(
                severity=severity,
                category='permissions',
                resource_type='ClusterRole' if role.is_cluster_role else 'Role',
                resource_name=role.name,
                namespace=role.namespace,
                description=description,
                details=f"Rule: {rule.verbs} on {rule.resources}"
            ))
    
    return issues


def find_unused_roles(roles: List[Role], bindings: List[Binding]) -> List[Role]:
    """Find roles that have no bindings."""
    bound_cluster_roles = set()
    bound_roles = defaultdict(set)  # namespace -> role names
    
    for binding in bindings:
        if binding.role_ref_kind == 'ClusterRole':
            bound_cluster_roles.add(binding.role_ref)
        else:
            ns = binding.namespace or 'default'
            bound_roles[ns].add(binding.role_ref)
    
    unused = []
    for role in roles:
        if role.is_cluster_role:
            if role.name not in bound_cluster_roles and not is_system_role(role):
                unused.append(role)
        else:
            ns = role.namespace or 'default'
            if role.name not in bound_roles[ns]:
                unused.append(role)
    
    return unused


def find_unused_bindings(bindings: List[Binding], roles: List[Role]) -> List[Binding]:
    """Find bindings that reference non-existent roles."""
    cluster_roles = {r.name for r in roles if r.is_cluster_role}
    ns_roles = defaultdict(set)
    for r in roles:
        if not r.is_cluster_role:
            ns_roles[r.namespace or 'default'].add(r.name)
    
    unused = []
    for binding in bindings:
        if binding.role_ref_kind == 'ClusterRole':
            if binding.role_ref not in cluster_roles:
                unused.append(binding)
        else:
            ns = binding.namespace or 'default'
            if binding.role_ref not in ns_roles[ns]:
                unused.append(binding)
    
    return unused


def get_subjects_permissions(roles: List[Role], bindings: List[Binding]) -> Dict[str, Dict]:
    """Build a map of subjects to their effective permissions."""
    role_map = {}
    for role in roles:
        key = f"{'ClusterRole' if role.is_cluster_role else 'Role'}:{role.namespace or ''}:{role.name}"
        role_map[key] = role
    
    subjects = defaultdict(lambda: {
        'roles': [],
        'cluster_roles': [],
        'namespaces': set(),
        'is_cluster_wide': False
    })
    
    for binding in bindings:
        role_key = f"{binding.role_ref_kind}:{binding.namespace or ''}:{binding.role_ref}"
        role = role_map.get(role_key)
        
        for subj in binding.subjects:
            kind = subj.get('kind', 'Unknown')
            name = subj.get('name', 'unknown')
            ns = subj.get('namespace', '')
            
            key = f"{kind}:{ns}:{name}" if ns else f"{kind}:{name}"
            
            if binding.is_cluster_binding:
                subjects[key]['is_cluster_wide'] = True
                if role:
                    subjects[key]['cluster_roles'].append(role)
            else:
                subjects[key]['namespaces'].add(binding.namespace or 'default')
                if role:
                    subjects[key]['roles'].append(role)
    
    return dict(subjects)


def count_permissions(role: Role) -> int:
    """Count total permissions in a role."""
    count = 0
    for rule in role.rules:
        verbs = len(rule.verbs) if '*' not in rule.verbs else 10
        resources = len(rule.resources) if '*' not in rule.resources else 50
        count += verbs * resources
    return count


def severity_order(severity: str) -> int:
    """Return sort order for severity."""
    return {'critical': 0, 'warning': 1, 'info': 2}.get(severity, 3)


def format_terminal_summary(
    roles: List[Role],
    bindings: List[Binding],
    issues: List[SecurityIssue],
    unused_roles: List[Role],
    unused_bindings: List[Binding]
) -> str:
    """Format summary for terminal output."""
    lines = []
    
    # Header
    lines.append(f"\n{Colors.BOLD}Kubernetes RBAC Analysis{Colors.RESET}")
    lines.append("=" * 60)
    
    # Overview
    cluster_roles = [r for r in roles if r.is_cluster_role]
    ns_roles = [r for r in roles if not r.is_cluster_role]
    cluster_bindings = [b for b in bindings if b.is_cluster_binding]
    ns_bindings = [b for b in bindings if not b.is_cluster_binding]
    
    lines.append(f"\n{Colors.BOLD}Overview{Colors.RESET}")
    lines.append("-" * 40)
    lines.append(f"  ClusterRoles: {len(cluster_roles)}")
    lines.append(f"  Roles: {len(ns_roles)}")
    lines.append(f"  ClusterRoleBindings: {len(cluster_bindings)}")
    lines.append(f"  RoleBindings: {len(ns_bindings)}")
    
    # Security Issues
    critical = [i for i in issues if i.severity == 'critical']
    warnings = [i for i in issues if i.severity == 'warning']
    
    lines.append(f"\n{Colors.BOLD}Security Issues{Colors.RESET}")
    lines.append("-" * 40)
    
    if critical:
        lines.append(f"  {Colors.RED}🔴 Critical: {len(critical)}{Colors.RESET}")
    else:
        lines.append(f"  {Colors.GREEN}🟢 Critical: 0{Colors.RESET}")
    
    if warnings:
        lines.append(f"  {Colors.YELLOW}🟡 Warning: {len(warnings)}{Colors.RESET}")
    else:
        lines.append(f"  {Colors.GREEN}🟢 Warning: 0{Colors.RESET}")
    
    # Show critical issues
    if critical:
        lines.append(f"\n{Colors.RED}{Colors.BOLD}🔴 Critical Issues{Colors.RESET}")
        lines.append("-" * 40)
        seen = set()
        for issue in critical[:10]:
            key = f"{issue.resource_name}:{issue.description}"
            if key not in seen:
                seen.add(key)
                loc = f"{issue.namespace}/" if issue.namespace else ""
                lines.append(f"  {Colors.RED}✗{Colors.RESET} {loc}{issue.resource_name}")
                lines.append(f"    {issue.description}")
        if len(critical) > 10:
            lines.append(f"  ... and {len(critical) - 10} more")
    
    # Show warnings
    if warnings:
        lines.append(f"\n{Colors.YELLOW}{Colors.BOLD}🟡 Warnings{Colors.RESET}")
        lines.append("-" * 40)
        seen = set()
        for issue in warnings[:10]:
            key = f"{issue.resource_name}:{issue.description}"
            if key not in seen:
                seen.add(key)
                loc = f"{issue.namespace}/" if issue.namespace else ""
                lines.append(f"  {Colors.YELLOW}!{Colors.RESET} {loc}{issue.resource_name}")
                lines.append(f"    {issue.description}")
        if len(warnings) > 10:
            lines.append(f"  ... and {len(warnings) - 10} more")
    
    # Unused
    if unused_roles or unused_bindings:
        lines.append(f"\n{Colors.CYAN}{Colors.BOLD}👻 Unused Resources{Colors.RESET}")
        lines.append("-" * 40)
        if unused_roles:
            lines.append(f"  Unused Roles/ClusterRoles: {len(unused_roles)}")
        if unused_bindings:
            lines.append(f"  Orphaned Bindings: {len(unused_bindings)}")
    
    # Summary line
    lines.append("\n" + "=" * 60)
    status = "HEALTHY" if not critical else "NEEDS ATTENTION"
    color = Colors.GREEN if not critical else Colors.RED
    lines.append(f"Status: {color}{Colors.BOLD}{status}{Colors.RESET}")
    
    return "\n".join(lines)


def format_roles_output(roles: List[Role], show_system: bool = False) -> str:
    """Format roles listing."""
    lines = []
    lines.append(f"\n{Colors.BOLD}Roles & ClusterRoles{Colors.RESET}")
    lines.append("=" * 60)
    
    cluster_roles = [r for r in roles if r.is_cluster_role]
    ns_roles = [r for r in roles if not r.is_cluster_role]
    
    # ClusterRoles
    lines.append(f"\n{Colors.CYAN}ClusterRoles ({len(cluster_roles)}){Colors.RESET}")
    lines.append("-" * 40)
    
    # Sort by permission count (most permissive first)
    for role in sorted(cluster_roles, key=count_permissions, reverse=True):
        if is_system_role(role) and not show_system:
            continue
        
        perm_count = count_permissions(role)
        issues = analyze_role_risks(role)
        critical = any(i.severity == 'critical' for i in issues)
        
        color = Colors.RED if critical else Colors.RESET
        system_tag = f" {Colors.DIM}[system]{Colors.RESET}" if is_system_role(role) else ""
        
        lines.append(f"  {color}{role.name}{Colors.RESET}{system_tag}")
        lines.append(f"    Rules: {len(role.rules)} | Permissions: ~{perm_count}")
        
        if issues:
            for issue in issues[:3]:
                sev_color = Colors.RED if issue.severity == 'critical' else Colors.YELLOW
                lines.append(f"    {sev_color}⚠ {issue.description}{Colors.RESET}")
    
    # Namespace Roles
    if ns_roles:
        lines.append(f"\n{Colors.CYAN}Roles by Namespace{Colors.RESET}")
        lines.append("-" * 40)
        
        by_ns = defaultdict(list)
        for role in ns_roles:
            by_ns[role.namespace or 'default'].append(role)
        
        for ns in sorted(by_ns.keys()):
            lines.append(f"\n  📁 {ns}")
            for role in sorted(by_ns[ns], key=count_permissions, reverse=True):
                perm_count = count_permissions(role)
                lines.append(f"    • {role.name} ({len(role.rules)} rules, ~{perm_count} perms)")
    
    return "\n".join(lines)


def format_bindings_output(bindings: List[Binding]) -> str:
    """Format bindings listing."""
    lines = []
    lines.append(f"\n{Colors.BOLD}Role Bindings{Colors.RESET}")
    lines.append("=" * 60)
    
    cluster_bindings = [b for b in bindings if b.is_cluster_binding]
    ns_bindings = [b for b in bindings if not b.is_cluster_binding]
    
    # ClusterRoleBindings
    lines.append(f"\n{Colors.CYAN}ClusterRoleBindings ({len(cluster_bindings)}){Colors.RESET}")
    lines.append("-" * 40)
    
    for binding in sorted(cluster_bindings, key=lambda b: b.name):
        lines.append(f"  {binding.name}")
        lines.append(f"    → {binding.role_ref_kind}/{binding.role_ref}")
        if binding.subjects:
            for subj in binding.subjects[:5]:
                kind = subj.get('kind', '?')
                name = subj.get('name', '?')
                ns = subj.get('namespace', '')
                loc = f"{ns}/" if ns else ""
                lines.append(f"    • {kind}: {loc}{name}")
            if len(binding.subjects) > 5:
                lines.append(f"    ... and {len(binding.subjects) - 5} more subjects")
    
    # RoleBindings by namespace
    if ns_bindings:
        lines.append(f"\n{Colors.CYAN}RoleBindings by Namespace{Colors.RESET}")
        lines.append("-" * 40)
        
        by_ns = defaultdict(list)
        for binding in ns_bindings:
            by_ns[binding.namespace or 'default'].append(binding)
        
        for ns in sorted(by_ns.keys()):
            lines.append(f"\n  📁 {ns}")
            for binding in sorted(by_ns[ns], key=lambda b: b.name):
                lines.append(f"    {binding.name} → {binding.role_ref}")
                for subj in binding.subjects[:3]:
                    kind = subj.get('kind', '?')
                    name = subj.get('name', '?')
                    lines.append(f"      • {kind}: {name}")
    
    return "\n".join(lines)


def format_subjects_output(subjects: Dict[str, Dict]) -> str:
    """Format subjects analysis."""
    lines = []
    lines.append(f"\n{Colors.BOLD}RBAC by Subject{Colors.RESET}")
    lines.append("=" * 60)
    
    # Group by kind
    by_kind = defaultdict(dict)
    for key, info in subjects.items():
        parts = key.split(':')
        kind = parts[0]
        name = ':'.join(parts[1:])
        by_kind[kind][name] = info
    
    for kind in ['ServiceAccount', 'User', 'Group']:
        if kind not in by_kind:
            continue
        
        lines.append(f"\n{Colors.CYAN}{kind}s{Colors.RESET}")
        lines.append("-" * 40)
        
        # Sort by permission level (cluster-wide first)
        sorted_subjects = sorted(
            by_kind[kind].items(),
            key=lambda x: (not x[1]['is_cluster_wide'], -len(x[1]['cluster_roles']), -len(x[1]['roles']))
        )
        
        for name, info in sorted_subjects[:20]:
            cluster_wide = info['is_cluster_wide']
            cluster_roles = info['cluster_roles']
            roles = info['roles']
            
            badge = f"{Colors.RED}[cluster-wide]{Colors.RESET}" if cluster_wide else ""
            lines.append(f"  {name} {badge}")
            
            if cluster_roles:
                cr_names = [r.name for r in cluster_roles]
                lines.append(f"    ClusterRoles: {', '.join(cr_names[:5])}")
            
            if roles:
                r_info = [f"{r.namespace}/{r.name}" for r in roles]
                lines.append(f"    Roles: {', '.join(r_info[:5])}")
            
            if info['namespaces'] and not cluster_wide:
                lines.append(f"    Namespaces: {', '.join(sorted(info['namespaces'])[:5])}")
        
        if len(by_kind[kind]) > 20:
            lines.append(f"  ... and {len(by_kind[kind]) - 20} more {kind}s")
    
    return "\n".join(lines)


def format_risks_output(issues: List[SecurityIssue]) -> str:
    """Format detailed risk analysis."""
    lines = []
    lines.append(f"\n{Colors.BOLD}Security Risk Analysis{Colors.RESET}")
    lines.append("=" * 60)
    
    if not issues:
        lines.append(f"\n{Colors.GREEN}✓ No security issues detected{Colors.RESET}")
        return "\n".join(lines)
    
    # Group by severity
    critical = [i for i in issues if i.severity == 'critical']
    warnings = [i for i in issues if i.severity == 'warning']
    
    if critical:
        lines.append(f"\n{Colors.RED}{Colors.BOLD}🔴 Critical ({len(critical)}){Colors.RESET}")
        lines.append("-" * 40)
        
        # Deduplicate by role+description
        seen = {}
        for issue in critical:
            key = f"{issue.resource_name}:{issue.description}"
            if key not in seen:
                seen[key] = issue
        
        for issue in list(seen.values())[:15]:
            loc = f"{issue.namespace}/" if issue.namespace else ""
            lines.append(f"  {Colors.RED}✗{Colors.RESET} {issue.resource_type}: {loc}{issue.resource_name}")
            lines.append(f"    {issue.description}")
            if issue.details:
                lines.append(f"    {Colors.DIM}{issue.details}{Colors.RESET}")
    
    if warnings:
        lines.append(f"\n{Colors.YELLOW}{Colors.BOLD}🟡 Warnings ({len(warnings)}){Colors.RESET}")
        lines.append("-" * 40)
        
        seen = {}
        for issue in warnings:
            key = f"{issue.resource_name}:{issue.description}"
            if key not in seen:
                seen[key] = issue
        
        for issue in list(seen.values())[:15]:
            loc = f"{issue.namespace}/" if issue.namespace else ""
            lines.append(f"  {Colors.YELLOW}!{Colors.RESET} {issue.resource_type}: {loc}{issue.resource_name}")
            lines.append(f"    {issue.description}")
    
    # Summary
    lines.append("\n" + "-" * 40)
    lines.append(f"Total: {len(critical)} critical, {len(warnings)} warnings")
    
    return "\n".join(lines)


def format_unused_output(unused_roles: List[Role], unused_bindings: List[Binding]) -> str:
    """Format unused resources output."""
    lines = []
    lines.append(f"\n{Colors.BOLD}Unused RBAC Resources{Colors.RESET}")
    lines.append("=" * 60)
    
    if not unused_roles and not unused_bindings:
        lines.append(f"\n{Colors.GREEN}✓ No unused resources detected{Colors.RESET}")
        return "\n".join(lines)
    
    if unused_roles:
        lines.append(f"\n{Colors.CYAN}Unused Roles/ClusterRoles ({len(unused_roles)}){Colors.RESET}")
        lines.append("-" * 40)
        
        cluster_unused = [r for r in unused_roles if r.is_cluster_role]
        ns_unused = [r for r in unused_roles if not r.is_cluster_role]
        
        if cluster_unused:
            lines.append(f"\n  {Colors.BOLD}ClusterRoles:{Colors.RESET}")
            for role in sorted(cluster_unused, key=lambda r: r.name)[:20]:
                lines.append(f"    • {role.name}")
            if len(cluster_unused) > 20:
                lines.append(f"    ... and {len(cluster_unused) - 20} more")
        
        if ns_unused:
            by_ns = defaultdict(list)
            for role in ns_unused:
                by_ns[role.namespace or 'default'].append(role)
            
            lines.append(f"\n  {Colors.BOLD}Roles:{Colors.RESET}")
            for ns in sorted(by_ns.keys()):
                lines.append(f"    📁 {ns}")
                for role in sorted(by_ns[ns], key=lambda r: r.name)[:10]:
                    lines.append(f"      • {role.name}")
    
    if unused_bindings:
        lines.append(f"\n{Colors.CYAN}Orphaned Bindings ({len(unused_bindings)}){Colors.RESET}")
        lines.append("-" * 40)
        lines.append(f"  {Colors.DIM}(Reference non-existent roles){Colors.RESET}")
        
        for binding in sorted(unused_bindings, key=lambda b: b.name)[:20]:
            loc = f"{binding.namespace}/" if binding.namespace else ""
            kind = "ClusterRoleBinding" if binding.is_cluster_binding else "RoleBinding"
            lines.append(f"  • {loc}{binding.name}")
            lines.append(f"    Missing: {binding.role_ref_kind}/{binding.role_ref}")
    
    return "\n".join(lines)


def to_json(
    roles: List[Role],
    bindings: List[Binding],
    issues: List[SecurityIssue],
    unused_roles: List[Role],
    unused_bindings: List[Binding]
) -> str:
    """Convert analysis to JSON."""
    data = {
        'timestamp': datetime.now().isoformat(),
        'summary': {
            'cluster_roles': len([r for r in roles if r.is_cluster_role]),
            'roles': len([r for r in roles if not r.is_cluster_role]),
            'cluster_role_bindings': len([b for b in bindings if b.is_cluster_binding]),
            'role_bindings': len([b for b in bindings if not b.is_cluster_binding]),
            'critical_issues': len([i for i in issues if i.severity == 'critical']),
            'warnings': len([i for i in issues if i.severity == 'warning']),
            'unused_roles': len(unused_roles),
            'orphaned_bindings': len(unused_bindings)
        },
        'issues': [
            {
                'severity': i.severity,
                'category': i.category,
                'resource_type': i.resource_type,
                'resource_name': i.resource_name,
                'namespace': i.namespace,
                'description': i.description,
                'details': i.details
            }
            for i in sorted(issues, key=lambda x: severity_order(x.severity))
        ],
        'unused_roles': [
            {
                'name': r.name,
                'namespace': r.namespace,
                'is_cluster_role': r.is_cluster_role
            }
            for r in unused_roles
        ],
        'orphaned_bindings': [
            {
                'name': b.name,
                'namespace': b.namespace,
                'missing_role': b.role_ref,
                'missing_role_kind': b.role_ref_kind
            }
            for b in unused_bindings
        ]
    }
    return json.dumps(data, indent=2)


def to_markdown(
    roles: List[Role],
    bindings: List[Binding],
    issues: List[SecurityIssue],
    unused_roles: List[Role],
    unused_bindings: List[Binding]
) -> str:
    """Convert analysis to Markdown."""
    lines = []
    lines.append("# Kubernetes RBAC Analysis Report")
    lines.append(f"\n*Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}*\n")
    
    # Summary
    lines.append("## Summary\n")
    lines.append("| Metric | Count |")
    lines.append("|--------|-------|")
    lines.append(f"| ClusterRoles | {len([r for r in roles if r.is_cluster_role])} |")
    lines.append(f"| Roles | {len([r for r in roles if not r.is_cluster_role])} |")
    lines.append(f"| ClusterRoleBindings | {len([b for b in bindings if b.is_cluster_binding])} |")
    lines.append(f"| RoleBindings | {len([b for b in bindings if not b.is_cluster_binding])} |")
    lines.append(f"| Critical Issues | {len([i for i in issues if i.severity == 'critical'])} |")
    lines.append(f"| Warnings | {len([i for i in issues if i.severity == 'warning'])} |")
    lines.append(f"| Unused Roles | {len(unused_roles)} |")
    lines.append(f"| Orphaned Bindings | {len(unused_bindings)} |")
    
    # Issues
    critical = [i for i in issues if i.severity == 'critical']
    warnings = [i for i in issues if i.severity == 'warning']
    
    if critical:
        lines.append("\n## 🔴 Critical Issues\n")
        seen = set()
        for issue in critical:
            key = f"{issue.resource_name}:{issue.description}"
            if key not in seen:
                seen.add(key)
                loc = f"{issue.namespace}/" if issue.namespace else ""
                lines.append(f"- **{issue.resource_type}:** `{loc}{issue.resource_name}`")
                lines.append(f"  - {issue.description}")
    
    if warnings:
        lines.append("\n## 🟡 Warnings\n")
        seen = set()
        for issue in warnings[:20]:
            key = f"{issue.resource_name}:{issue.description}"
            if key not in seen:
                seen.add(key)
                loc = f"{issue.namespace}/" if issue.namespace else ""
                lines.append(f"- **{issue.resource_type}:** `{loc}{issue.resource_name}`")
                lines.append(f"  - {issue.description}")
    
    # Unused
    if unused_roles or unused_bindings:
        lines.append("\n## 👻 Unused Resources\n")
        if unused_roles:
            lines.append("### Unused Roles\n")
            for role in unused_roles[:20]:
                kind = "ClusterRole" if role.is_cluster_role else "Role"
                loc = f"{role.namespace}/" if role.namespace else ""
                lines.append(f"- `{kind}: {loc}{role.name}`")
        
        if unused_bindings:
            lines.append("\n### Orphaned Bindings\n")
            for binding in unused_bindings[:20]:
                loc = f"{binding.namespace}/" if binding.namespace else ""
                lines.append(f"- `{loc}{binding.name}` → missing `{binding.role_ref}`")
    
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description='Kubernetes RBAC Analyzer - Audit RBAC configurations for security issues',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  k8s-rbac-analyzer              # Summary with security issues
  k8s-rbac-analyzer roles        # List all roles
  k8s-rbac-analyzer risks        # Detailed security analysis
  k8s-rbac-analyzer unused       # Find unused roles/bindings
  k8s-rbac-analyzer --json       # JSON output for scripting
        """
    )
    
    parser.add_argument('command', nargs='?', default='summary',
                        choices=['summary', 'roles', 'bindings', 'subjects', 'risks', 'unused'],
                        help='Command to run (default: summary)')
    parser.add_argument('--json', action='store_true', help='Output as JSON')
    parser.add_argument('--markdown', action='store_true', help='Output as Markdown')
    parser.add_argument('--show-system', action='store_true', help='Include system roles in output')
    parser.add_argument('--output', '-o', help='Write output to file')
    
    args = parser.parse_args()
    
    # Check kubectl
    success, _ = run_kubectl(['version', '--client'])
    if not success:
        print(f"{Colors.RED}Error: kubectl not available{Colors.RESET}", file=sys.stderr)
        sys.exit(3)
    
    # Fetch data in parallel
    print(f"{Colors.DIM}Fetching RBAC data...{Colors.RESET}", file=sys.stderr)
    
    with ThreadPoolExecutor(max_workers=4) as executor:
        futures = {
            executor.submit(get_cluster_roles): 'cluster_roles',
            executor.submit(get_roles): 'roles',
            executor.submit(get_cluster_role_bindings): 'cluster_bindings',
            executor.submit(get_role_bindings): 'role_bindings'
        }
        
        results = {}
        for future in as_completed(futures):
            key = futures[future]
            results[key] = future.result()
    
    all_roles = results['cluster_roles'] + results['roles']
    all_bindings = results['cluster_bindings'] + results['role_bindings']
    
    # Analyze
    all_issues = []
    for role in all_roles:
        if not is_system_role(role) or args.show_system:
            all_issues.extend(analyze_role_risks(role))
    
    unused_roles = find_unused_roles(all_roles, all_bindings)
    unused_bindings = find_unused_bindings(all_bindings, all_roles)
    subjects = get_subjects_permissions(all_roles, all_bindings)
    
    # Generate output
    if args.json:
        output = to_json(all_roles, all_bindings, all_issues, unused_roles, unused_bindings)
    elif args.markdown:
        output = to_markdown(all_roles, all_bindings, all_issues, unused_roles, unused_bindings)
    else:
        if args.command == 'summary':
            output = format_terminal_summary(all_roles, all_bindings, all_issues, unused_roles, unused_bindings)
        elif args.command == 'roles':
            output = format_roles_output(all_roles, args.show_system)
        elif args.command == 'bindings':
            output = format_bindings_output(all_bindings)
        elif args.command == 'subjects':
            output = format_subjects_output(subjects)
        elif args.command == 'risks':
            output = format_risks_output(all_issues)
        elif args.command == 'unused':
            output = format_unused_output(unused_roles, unused_bindings)
        else:
            output = format_terminal_summary(all_roles, all_bindings, all_issues, unused_roles, unused_bindings)
    
    # Output
    if args.output:
        with open(args.output, 'w') as f:
            f.write(output)
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(output)
    
    # Exit code
    critical_count = len([i for i in all_issues if i.severity == 'critical'])
    warning_count = len([i for i in all_issues if i.severity == 'warning'])
    
    if critical_count > 0:
        sys.exit(2)
    elif warning_count > 0:
        sys.exit(1)
    else:
        sys.exit(0)


if __name__ == '__main__':
    main()
