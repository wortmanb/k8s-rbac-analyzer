#!/usr/bin/env python3
"""Tests for k8s-rbac-analyzer."""

import json
import unittest
from k8s_rbac_analyzer import (
    Rule, Role, Binding, SecurityIssue,
    analyze_rule_risks, analyze_role_risks,
    find_unused_roles, find_unused_bindings,
    is_system_role, count_permissions,
    get_subjects_permissions
)


class TestRuleRiskAnalysis(unittest.TestCase):
    """Test security risk detection in rules."""
    
    def test_wildcard_verbs_on_wildcard_resources(self):
        """Full wildcard access is critical."""
        rule = Rule(
            api_groups=['*'],
            resources=['*'],
            verbs=['*']
        )
        risks = analyze_rule_risks(rule)
        self.assertTrue(any(r[0] == 'critical' for r in risks))
        self.assertTrue(any('wildcard' in r[1].lower() for r in risks))
    
    def test_wildcard_verbs_on_secrets(self):
        """Wildcard verbs on secrets is critical."""
        rule = Rule(
            api_groups=[''],
            resources=['secrets'],
            verbs=['*']
        )
        risks = analyze_rule_risks(rule)
        self.assertTrue(any(r[0] == 'critical' for r in risks))
    
    def test_escalation_verbs(self):
        """Privilege escalation verbs are critical."""
        rule = Rule(
            api_groups=['rbac.authorization.k8s.io'],
            resources=['clusterroles'],
            verbs=['bind', 'escalate']
        )
        risks = analyze_rule_risks(rule)
        self.assertTrue(any(r[0] == 'critical' for r in risks))
        self.assertTrue(any('escalation' in r[1].lower() for r in risks))
    
    def test_pod_exec_create(self):
        """Pod exec with create is critical."""
        rule = Rule(
            api_groups=[''],
            resources=['pods/exec'],
            verbs=['create']
        )
        risks = analyze_rule_risks(rule)
        self.assertTrue(any(r[0] == 'critical' for r in risks))
        self.assertTrue(any('exec' in r[1].lower() for r in risks))
    
    def test_safe_read_only_rule(self):
        """Read-only access to pods is safe."""
        rule = Rule(
            api_groups=[''],
            resources=['pods'],
            verbs=['get', 'list', 'watch']
        )
        risks = analyze_rule_risks(rule)
        # Should have no critical or warning risks
        self.assertEqual(len(risks), 0)
    
    def test_configmap_delete(self):
        """Delete on configmaps is warning."""
        rule = Rule(
            api_groups=[''],
            resources=['configmaps'],
            verbs=['delete']
        )
        risks = analyze_rule_risks(rule)
        # Configmap delete is sensitive but not critical
        self.assertTrue(any(r[0] in ('warning', 'critical') for r in risks))


class TestRoleAnalysis(unittest.TestCase):
    """Test role-level analysis."""
    
    def test_cluster_admin_like_role(self):
        """Role with full access has critical issues."""
        role = Role(
            name='custom-admin',
            namespace=None,
            rules=[
                Rule(api_groups=['*'], resources=['*'], verbs=['*'])
            ],
            is_cluster_role=True
        )
        issues = analyze_role_risks(role)
        self.assertTrue(any(i.severity == 'critical' for i in issues))
    
    def test_safe_viewer_role(self):
        """View-only role has no issues."""
        role = Role(
            name='custom-viewer',
            namespace=None,
            rules=[
                Rule(api_groups=[''], resources=['pods', 'services'], verbs=['get', 'list', 'watch'])
            ],
            is_cluster_role=True
        )
        issues = analyze_role_risks(role)
        self.assertEqual(len(issues), 0)


class TestSystemRoleDetection(unittest.TestCase):
    """Test system role identification."""
    
    def test_system_prefix(self):
        """Roles with system: prefix are system roles."""
        role = Role(
            name='system:controller:deployment-controller',
            namespace=None,
            rules=[],
            is_cluster_role=True
        )
        self.assertTrue(is_system_role(role))
    
    def test_builtin_roles(self):
        """Built-in roles are system roles."""
        for name in ['admin', 'edit', 'view', 'cluster-admin']:
            role = Role(name=name, namespace=None, rules=[], is_cluster_role=True)
            self.assertTrue(is_system_role(role))
    
    def test_custom_role(self):
        """Custom roles are not system roles."""
        role = Role(
            name='my-custom-role',
            namespace=None,
            rules=[],
            is_cluster_role=True
        )
        self.assertFalse(is_system_role(role))


class TestUnusedDetection(unittest.TestCase):
    """Test unused role/binding detection."""
    
    def test_unused_cluster_role(self):
        """Detect ClusterRole with no binding."""
        roles = [
            Role(name='used-role', namespace=None, rules=[], is_cluster_role=True),
            Role(name='unused-role', namespace=None, rules=[], is_cluster_role=True)
        ]
        bindings = [
            Binding(
                name='binding1',
                namespace=None,
                role_ref='used-role',
                role_ref_kind='ClusterRole',
                subjects=[{'kind': 'User', 'name': 'alice'}],
                is_cluster_binding=True
            )
        ]
        
        unused = find_unused_roles(roles, bindings)
        self.assertEqual(len(unused), 1)
        self.assertEqual(unused[0].name, 'unused-role')
    
    def test_orphaned_binding(self):
        """Detect binding referencing non-existent role."""
        roles = [
            Role(name='existing-role', namespace=None, rules=[], is_cluster_role=True)
        ]
        bindings = [
            Binding(
                name='valid-binding',
                namespace=None,
                role_ref='existing-role',
                role_ref_kind='ClusterRole',
                subjects=[{'kind': 'User', 'name': 'alice'}],
                is_cluster_binding=True
            ),
            Binding(
                name='orphan-binding',
                namespace=None,
                role_ref='deleted-role',
                role_ref_kind='ClusterRole',
                subjects=[{'kind': 'User', 'name': 'bob'}],
                is_cluster_binding=True
            )
        ]
        
        orphans = find_unused_bindings(bindings, roles)
        self.assertEqual(len(orphans), 1)
        self.assertEqual(orphans[0].name, 'orphan-binding')


class TestPermissionCounting(unittest.TestCase):
    """Test permission count calculation."""
    
    def test_simple_rule(self):
        """Count permissions for simple rule."""
        role = Role(
            name='simple',
            namespace=None,
            rules=[
                Rule(api_groups=[''], resources=['pods', 'services'], verbs=['get', 'list'])
            ],
            is_cluster_role=True
        )
        count = count_permissions(role)
        # 2 resources * 2 verbs = 4
        self.assertEqual(count, 4)
    
    def test_wildcard_expansion(self):
        """Wildcards expand to higher counts."""
        role = Role(
            name='wildcard',
            namespace=None,
            rules=[
                Rule(api_groups=[''], resources=['*'], verbs=['get'])
            ],
            is_cluster_role=True
        )
        count = count_permissions(role)
        # wildcard resources = 50, 1 verb
        self.assertEqual(count, 50)


class TestSubjectPermissions(unittest.TestCase):
    """Test subject permission mapping."""
    
    def test_cluster_wide_subject(self):
        """ClusterRoleBinding grants cluster-wide access."""
        roles = [
            Role(name='admin', namespace=None, rules=[], is_cluster_role=True)
        ]
        bindings = [
            Binding(
                name='admin-binding',
                namespace=None,
                role_ref='admin',
                role_ref_kind='ClusterRole',
                subjects=[{'kind': 'User', 'name': 'alice'}],
                is_cluster_binding=True
            )
        ]
        
        subjects = get_subjects_permissions(roles, bindings)
        self.assertIn('User:alice', subjects)
        self.assertTrue(subjects['User:alice']['is_cluster_wide'])
    
    def test_namespace_scoped_subject(self):
        """RoleBinding grants namespace-scoped access."""
        roles = [
            Role(name='dev-role', namespace='dev', rules=[], is_cluster_role=False)
        ]
        bindings = [
            Binding(
                name='dev-binding',
                namespace='dev',
                role_ref='dev-role',
                role_ref_kind='Role',
                subjects=[{'kind': 'User', 'name': 'bob'}],
                is_cluster_binding=False
            )
        ]
        
        subjects = get_subjects_permissions(roles, bindings)
        self.assertIn('User:bob', subjects)
        self.assertFalse(subjects['User:bob']['is_cluster_wide'])
        self.assertIn('dev', subjects['User:bob']['namespaces'])


if __name__ == '__main__':
    unittest.main()
