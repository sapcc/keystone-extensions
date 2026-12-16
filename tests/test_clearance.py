# Copyright 2026 SAP SE
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License. You may obtain
# a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.

"""Test clearance, admin-domain grant rules, and SQL group membership rules."""

import configparser
import importlib
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from oslo_config import cfg
from oslo_policy import _checks
from oslo_policy import policy

from keystone import exception

from cc.keystone import clearance


DEFAULT = 'default'
CCADMIN = '582d6603e91d4d3d8193fa9160a599f0'
CLOUD_ADMIN_PROJECT = 'adc7f04e690a4357a59098c6b2a48db0'
TENANT_ONE = 'tenant-one-domain-id'
TENANT_TWO = 'tenant-two-domain-id'
CLEARANCE_GROUP_NAME = 'SCI_OPENSTACK_EU-DE-1_CCADMIN-DOMAIN_USER'


class _IdentityApi:
    """Fake Keystone identity manager supporting cached lookups and hints."""

    def __init__(self, recipients, members):
        self.users = {ref['id']: ref for kind, ref in recipients.values()
                      if kind == 'user'}
        self.groups = {ref['id']: ref for kind, ref in recipients.values()
                       if kind == 'group'}
        self.members = members
        self.list_groups_calls = []

    def get_user(self, user_id):
        if user_id not in self.users:
            raise exception.UserNotFound(user_id=user_id)
        return self.users[user_id].copy()

    def get_group(self, group_id):
        if group_id not in self.groups:
            raise exception.GroupNotFound(group_id=group_id)
        return self.groups[group_id].copy()

    def list_groups_for_user(self, user_id, hints=None):
        user = self.get_user(user_id)
        self.list_groups_calls.append((user_id, hints))
        matched = []
        for group_id, member_ids in self.members.items():
            if user_id not in member_ids:
                continue
            group = self.groups[group_id]
            if group['domain_id'] != user['domain_id']:
                continue
            if self._matches_hints(group, hints):
                matched.append(group.copy())
        return matched

    @staticmethod
    def _matches_hints(group, hints):
        if not hints:
            return True
        for entry in hints.filters:
            if entry['name'] != 'name' or entry['comparator'] != 'equals':
                continue
            actual = group.get('name', '')
            expected = entry['value']
            if entry['case_sensitive']:
                if actual != expected:
                    return False
            elif actual.lower() != expected.lower():
                return False
        return True


def _build_policy_rules(admin_domains=(DEFAULT, CCADMIN),
                        restricted_domain=CCADMIN):
    """Build the policy rules documented in README.md."""
    def _or_expr(template, values):
        return ' or '.join(template % value for value in values)

    admin_user = _or_expr("'%s':%%(target.user.domain_id)s", admin_domains)
    admin_group = _or_expr("'%s':%%(target.group.domain_id)s", admin_domains)
    admin_target = ' or '.join((
        _or_expr("'%s':%%(target.project.domain_id)s", admin_domains),
        _or_expr("'%s':%%(target.project.id)s", admin_domains),
        _or_expr("'%s':%%(target.domain.id)s", admin_domains),
    ))
    narrow_blocked = ' or '.join((
        'rule:blocklist_projects',
        "'%s':%%(target.project.domain_id)s" % DEFAULT,
        "'%s':%%(target.project.id)s" % DEFAULT,
        "'%s':%%(target.domain.id)s" % DEFAULT,
        "'%s':%%(target.project.id)s" % restricted_domain,
        "'%s':%%(target.domain.id)s" % restricted_domain,
    ))
    return {
        'authorized_to_grant': 'role:admin and system_scope:all',
        'blocklist_roles': "'cloud_network_admin':%(target.role.name)s",
        'blocklist_projects': (
            "'%s':%%(target.project.id)s" % CLOUD_ADMIN_PROJECT),
        'admin_domain_user': admin_user,
        'admin_domain_group': admin_group,
        'admin_domain_recipient': (
            'rule:admin_domain_user or rule:admin_domain_group'),
        'admin_domain_target': admin_target,
        'admin_domain_grant_ok': (
            'not rule:admin_domain_target or rule:admin_domain_recipient'),
        'admin_domain_group_membership_ok': (
            'not rule:admin_domain_group or rule:admin_domain_user'),
        'blocklisted_role_grant_ok': (
            'not rule:blocklist_roles or rule:admin_domain_recipient'),
        'ccadmin_narrow_role_names': (
            "None:%(target.role.domain_id)s and ("
            "'registry_viewer':%(target.role.name)s or "
            "'objectstore_viewer':%(target.role.name)s)"),
        'ccadmin_narrow_role_blocked_target': narrow_blocked,
        'ccadmin_narrow_roles': (
            'rule:ccadmin_narrow_role_names and '
            'not rule:ccadmin_narrow_role_blocked_target'),
        'ccadmin_recipient_ok': (
            'rule:ccadmin_narrow_roles or cc_clearance:recipient'),
        'identity:create_grant': (
            '(rule:authorized_to_grant and rule:blocklisted_role_grant_ok) '
            'and rule:admin_domain_grant_ok and rule:ccadmin_recipient_ok'),
        'identity:create_system_grant_for_user': (
            '(rule:authorized_to_grant) and rule:admin_domain_recipient '
            'and cc_clearance:recipient'),
        'identity:create_system_grant_for_group': (
            '(rule:authorized_to_grant) and rule:admin_domain_recipient '
            'and cc_clearance:recipient'),
        'identity:add_user_to_group': (
            '(rule:authorized_to_grant or '
            '(role:admin and domain_id:%(target.group.domain_id)s '
            'and domain_id:%(target.user.domain_id)s)) '
            'and rule:admin_domain_group_membership_ok'),
    }


class ClearanceGrantTests(unittest.TestCase):
    def setUp(self):
        super().setUp()
        users = {
            'cleared-user': (CCADMIN, 'I123456'),
            'uncleared-user': (CCADMIN, 'D654321'),
            'tcc-user': (CCADMIN, 'TCC_BM_ANSL'),
            'tcc-personal-user': (CCADMIN, 'TCC_I515926_01'),
            'tm3-user': (CCADMIN, 'TM3_I550476_04'),
            'tm3-cleared-user': (CCADMIN, 'TM3_CLEARED_01'),
            'tcis-user': (CCADMIN, 'TCIS_CIEA_18K'),
            'thda-user': (CCADMIN, 'THDA_HC_SS0'),
            'tsov-user': (CCADMIN, 'TSOV_DEV_CFOS1'),
            'tc3-user': (CCADMIN, 'TC3_OBS_TA1'),
            'tcc-hex-user': (CCADMIN, 'TCC1234567890ABC'),
            'tcc-bare-user': (CCADMIN, 'TCC_'),
            'tcc-lower-user': (CCADMIN, 'tcc_bm_ansl'),
            'wrong-case-cleared-user': (CCADMIN, 'C999999'),
            'service-user': (DEFAULT, 'nova'),
            'tenant-one-user': (TENANT_ONE, 'I111111'),
            'tenant-two-user': (TENANT_TWO, 'I222222'),
        }
        groups = {
            'clearance-group': (CCADMIN, CLEARANCE_GROUP_NAME),
            'wrong-case-clearance-group': (
                CCADMIN, CLEARANCE_GROUP_NAME.lower()),
            'cloud-admins-group': (CCADMIN, 'CCADMIN_CLOUD_ADMINS'),
            'api-support-group': (CCADMIN, 'CCADMIN_API_SUPPORT'),
            'domain-admins-group': (CCADMIN, 'CCADMIN_DOMAIN_ADMINS'),
            'registry-users-group': (CCADMIN, 'CCADMIN_REGISTRY_USERS'),
            'other-cleared-group': (CCADMIN, 'other-cleared-group'),
            'other-mixed-group': (CCADMIN, 'other-mixed-group'),
            'other-empty-group': (CCADMIN, 'other-empty-group'),
            'service-group': (DEFAULT, 'administrators'),
            'tenant-one-group': (TENANT_ONE, 'tenant-one-group'),
            'tenant-one-spoof-group': (TENANT_ONE, CLEARANCE_GROUP_NAME),
            'tenant-two-group': (TENANT_TWO, 'tenant-two-group'),
        }
        self.recipients = {
            identifier: ('user', {'id': identifier, 'name': name,
                                  'domain_id': domain})
            for identifier, (domain, name) in users.items()
        }
        self.recipients.update({
            identifier: ('group', {'id': identifier, 'name': name,
                                   'domain_id': domain})
            for identifier, (domain, name) in groups.items()
        })
        self.identity = _IdentityApi(self.recipients, {
            'clearance-group': {'cleared-user', 'tm3-cleared-user'},
            'wrong-case-clearance-group': {'wrong-case-cleared-user'},
            'cloud-admins-group': {'cleared-user'},
            'api-support-group': {'cleared-user'},
            'domain-admins-group': {'cleared-user'},
            'registry-users-group': {'cleared-user', 'uncleared-user'},
            'other-cleared-group': {'cleared-user'},
            'other-mixed-group': {'cleared-user', 'uncleared-user'},
            'other-empty-group': set(),
            'service-group': {'service-user'},
            'tenant-one-group': {'tenant-one-user'},
            'tenant-one-spoof-group': {'tenant-one-user'},
            'tenant-two-group': {'tenant-two-user'},
        })
        providers = SimpleNamespace(identity_api=self.identity)
        provider_patch = mock.patch.object(clearance, 'PROVIDERS', providers)
        provider_patch.start()
        self.addCleanup(provider_patch.stop)

        self.conf = cfg.ConfigOpts()
        self.conf([], default_config_files=[])
        clearance.register_opts(self.conf)
        self.conf.set_override('restricted_domain_id', CCADMIN,
                               group='cc_clearance')
        self.conf.set_override('clearance_group', CLEARANCE_GROUP_NAME,
                               group='cc_clearance')
        self.addCleanup(self.conf.clear_override, 'restricted_domain_id',
                        group='cc_clearance')
        self.addCleanup(self.conf.clear_override, 'clearance_group',
                        group='cc_clearance')
        conf_patch = mock.patch.object(clearance, 'CONF', self.conf)
        conf_patch.start()
        self.addCleanup(conf_patch.stop)

        # Supply the real check through oslo.policy's extension hook so tests
        # run directly from the source tree without installing metadata.
        extension_patch = mock.patch.object(
            _checks, 'get_extensions',
            return_value={'cc_clearance': clearance.ClearanceCheck})
        extension_patch.start()
        self.addCleanup(extension_patch.stop)

        self.rules = _build_policy_rules()
        self.enforcer = self._make_enforcer(self.rules)
        self.grantor = {'user_id': 'grantor', 'roles': ['admin'],
                        'system_scope': 'all'}

    @staticmethod
    def _make_enforcer(rules):
        config = cfg.ConfigOpts()
        config([], default_config_files=[])
        return policy.Enforcer(
            config, policy_file='unused-test-policy.yaml', use_conf=False,
            rules=policy.Rules.from_dict(rules))

    def target(self, recipient, scope='project', domain=CCADMIN, role='admin',
               project_id=None, role_domain_id=None, is_domain=False):
        kind, ref = self.recipients[recipient]
        target = {
            'target.%s.id' % kind: ref['id'],
            'target.%s.name' % kind: ref['name'],
            'target.%s.domain_id' % kind: ref['domain_id'],
            'target.role.id': 'role-' + role,
            'target.role.name': role,
            'target.role.domain_id': role_domain_id,
        }
        if scope == 'project':
            target.update({
                'target.project.id': project_id or ('project-' + domain),
                'target.project.domain_id': None if is_domain else domain,
                'target.project.is_domain': is_domain,
            })
        elif scope == 'domain':
            target['target.domain.id'] = domain
        elif scope != 'system':
            raise ValueError('Unknown test scope: ' + scope)
        return target

    def authorize(self, target, action='identity:create_grant', grantor=None,
                  enforcer=None):
        if grantor is None:
            grantor = self.grantor
        if enforcer is None:
            enforcer = self.enforcer
        return enforcer.enforce(action, target, grantor, do_raise=False)

    def allowed(self, recipient, scope='project', domain=CCADMIN, role='admin',
                grantor=None, project_id=None, role_domain_id=None,
                is_domain=False):
        action = 'identity:create_grant'
        if scope == 'system':
            kind, _ref = self.recipients[recipient]
            action = 'identity:create_system_grant_for_' + kind
        return self.authorize(
            self.target(recipient, scope, domain, role, project_id=project_id,
                        role_domain_id=role_domain_id, is_domain=is_domain),
            action, grantor)

    def test_uncleared_ccadmin_user_can_receive_narrow_roles_on_projects(self):
        for domain in (CCADMIN, TENANT_ONE):
            for role in ('registry_viewer', 'objectstore_viewer'):
                with self.subTest(domain=domain, role=role):
                    self.assertTrue(self.allowed(
                        'uncleared-user', domain=domain, role=role))

    def test_uncleared_ccadmin_user_cannot_receive_powerful_roles(self):
        for scope in ('project', 'domain'):
            for domain in (DEFAULT, CCADMIN, TENANT_ONE):
                with self.subTest(scope=scope, domain=domain):
                    self.assertFalse(self.allowed(
                        'uncleared-user', scope=scope, domain=domain))
        self.assertFalse(self.allowed('uncleared-user', scope='system'))

    def test_uncleared_ccadmin_user_cannot_receive_narrow_roles_on_restricted_scopes(self):  # noqa: E501
        for role in ('registry_viewer', 'objectstore_viewer'):
            with self.subTest(case='system', role=role):
                self.assertFalse(self.allowed(
                    'uncleared-user', scope='system', role=role))
            with self.subTest(case='cloud_admin', role=role):
                self.assertFalse(self.allowed(
                    'uncleared-user', domain=CCADMIN,
                    project_id=CLOUD_ADMIN_PROJECT, role=role))
            with self.subTest(case='default_project', role=role):
                self.assertFalse(self.allowed(
                    'uncleared-user', domain=DEFAULT, role=role))
            with self.subTest(case='default_domain', role=role):
                self.assertFalse(self.allowed(
                    'uncleared-user', scope='domain', domain=DEFAULT,
                    role=role))
            with self.subTest(case='ccadmin_domain', role=role):
                self.assertFalse(self.allowed(
                    'uncleared-user', scope='domain', domain=CCADMIN,
                    role=role))
            with self.subTest(case='domain_specific_role', role=role):
                self.assertFalse(self.allowed(
                    'uncleared-user', domain=CCADMIN, role=role,
                    role_domain_id=CCADMIN))

    def test_cleared_ccadmin_user_can_receive_powerful_roles(self):
        for scope in ('project', 'domain'):
            for domain in (DEFAULT, CCADMIN, TENANT_ONE):
                with self.subTest(scope=scope, domain=domain):
                    self.assertTrue(self.allowed(
                        'cleared-user', scope=scope, domain=domain))
        self.assertTrue(self.allowed(
            'cleared-user', domain=CCADMIN, project_id=CLOUD_ADMIN_PROJECT))
        self.assertTrue(self.allowed('cleared-user', scope='system'))

    def test_tcc_technical_users_work_as_privileged_users(self):
        with mock.patch.object(self.identity, 'list_groups_for_user',
                               side_effect=AssertionError('AD lookup unused')):
            for user in ('tcc-user', 'tcc-personal-user'):
                for scope in ('project', 'domain'):
                    for domain in (DEFAULT, CCADMIN, TENANT_ONE):
                        with self.subTest(user=user, scope=scope,
                                          domain=domain):
                            self.assertTrue(self.allowed(
                                user, scope=scope, domain=domain))
                with self.subTest(user=user, scope='cloud_admin'):
                    self.assertTrue(self.allowed(
                        user, domain=CCADMIN, project_id=CLOUD_ADMIN_PROJECT))
                with self.subTest(user=user, scope='system'):
                    self.assertTrue(self.allowed(user, scope='system'))

    def test_other_technical_user_prefixes_remain_blocked_without_clearance(self):  # noqa: E501
        for user in ('tm3-user', 'tcis-user', 'thda-user', 'tsov-user',
                     'tc3-user', 'tcc-hex-user', 'tcc-bare-user',
                     'tcc-lower-user'):
            with self.subTest(user=user):
                self.assertFalse(self.allowed(user))
                self.assertFalse(self.allowed(user, scope='system'))
                self.assertTrue(self.allowed(user, role='registry_viewer'))
        # A non-TCC user who actually has AD clearance still passes.
        self.assertTrue(self.allowed('tm3-cleared-user'))

    def test_clearance_lookup_uses_filtered_user_groups_and_exact_name(self):
        self.assertTrue(self.allowed('cleared-user'))
        self.assertEqual(1, len(self.identity.list_groups_calls))
        user_id, hints = self.identity.list_groups_calls[0]
        self.assertEqual('cleared-user', user_id)
        self.assertIsNotNone(hints)
        self.assertEqual(
            [{'name': 'name', 'value': CLEARANCE_GROUP_NAME,
              'comparator': 'equals', 'case_sensitive': False}],
            hints.filters)

        # Case-insensitive LDAP filter match must not pass exact name check.
        self.assertFalse(self.allowed('wrong-case-cleared-user'))

        # Even if a backend ignores hints and returns unrelated groups, only
        # the exact clearance group in the restricted domain counts.
        fake_groups = [
            {'id': 'g1', 'name': CLEARANCE_GROUP_NAME.lower(),
             'domain_id': CCADMIN},
            {'id': 'g2', 'name': CLEARANCE_GROUP_NAME,
             'domain_id': TENANT_ONE},
            {'id': 'g3', 'name': 'CCADMIN_CLOUD_ADMINS',
             'domain_id': CCADMIN},
        ]
        with mock.patch.object(self.identity, 'list_groups_for_user',
                               return_value=fake_groups):
            self.assertFalse(self.allowed('uncleared-user'))

    def test_clearance_of_grantor_does_not_clear_the_recipient(self):
        grantor = dict(self.grantor, user_id='cleared-user')
        self.assertFalse(self.allowed('uncleared-user', grantor=grantor))

    def test_authorized_uncleared_grantor_can_assign_a_cleared_user(self):
        grantor = dict(self.grantor, user_id='uncleared-user')
        self.assertTrue(self.allowed('cleared-user', grantor=grantor))

    def test_ccadmin_groups_can_receive_powerful_roles(self):
        # cc_ldap only exposes ccadmin group membership to cleared users and
        # TCC_* technical users, so operational and other ccadmin groups can
        # receive roles safely through the API.
        for group in ('clearance-group', 'cloud-admins-group',
                      'api-support-group', 'domain-admins-group',
                      'other-cleared-group', 'other-mixed-group',
                      'other-empty-group'):
            for scope in ('project', 'domain'):
                for domain in (DEFAULT, CCADMIN, TENANT_ONE):
                    with self.subTest(group=group, scope=scope, domain=domain):
                        self.assertTrue(self.allowed(
                            group, scope=scope, domain=domain))
            with self.subTest(group=group, scope='cloud_admin'):
                self.assertTrue(self.allowed(
                    group, domain=CCADMIN, project_id=CLOUD_ADMIN_PROJECT))
            with self.subTest(group=group, scope='system'):
                self.assertTrue(self.allowed(group, scope='system'))

    def test_uncleared_allowlisted_groups_are_limited_to_narrow_roles(self):
        # Groups in uncleared_group_allowlist are visible to uncleared users
        # in cc_ldap, so they must not receive roles outside narrow policy
        # rules.
        self.conf.set_override(
            'uncleared_group_allowlist', ['CCADMIN_REGISTRY_USERS'],
            group='cc_clearance')
        self.addCleanup(self.conf.clear_override, 'uncleared_group_allowlist',
                        group='cc_clearance')

        # Allowed narrow global roles on ordinary projects.
        for domain in (CCADMIN, TENANT_ONE):
            for role in ('registry_viewer', 'objectstore_viewer'):
                with self.subTest(allowed=True, domain=domain, role=role):
                    self.assertTrue(self.allowed(
                        'registry-users-group', domain=domain, role=role))

        # Blocked from powerful roles everywhere and narrow roles on
        # restricted scopes.
        for scope in ('project', 'domain'):
            for domain in (DEFAULT, CCADMIN, TENANT_ONE):
                with self.subTest(scope=scope, domain=domain):
                    self.assertFalse(self.allowed(
                        'registry-users-group', scope=scope, domain=domain))
        self.assertFalse(self.allowed('registry-users-group', scope='system'))
        self.assertFalse(self.allowed(
            'registry-users-group', scope='system', role='registry_viewer'))
        self.assertFalse(self.allowed(
            'registry-users-group', domain=CCADMIN,
            project_id=CLOUD_ADMIN_PROJECT, role='registry_viewer'))
        self.assertFalse(self.allowed(
            'registry-users-group', domain=DEFAULT, role='registry_viewer'))
        self.assertFalse(self.allowed(
            'registry-users-group', scope='domain', domain=CCADMIN,
            role='registry_viewer'))
        self.assertFalse(self.allowed(
            'registry-users-group', domain=CCADMIN, role='registry_viewer',
            role_domain_id=CCADMIN))

        # Non-allowlisted ccadmin operational groups still pass.
        self.assertTrue(self.allowed('cloud-admins-group'))

    def test_clearance_group_in_uncleared_allowlist_fails_closed(self):
        self.addCleanup(self.conf.clear_override, 'uncleared_group_allowlist',
                        group='cc_clearance')
        for bad_entry in (CLEARANCE_GROUP_NAME, CLEARANCE_GROUP_NAME.lower()):
            with self.subTest(bad_entry=bad_entry):
                self.conf.set_override(
                    'uncleared_group_allowlist', [bad_entry],
                    group='cc_clearance')
                with mock.patch.object(clearance, 'LOG') as mock_log:
                    self.assertFalse(self.allowed('cleared-user'))
                    self.assertFalse(self.allowed('cloud-admins-group'))
                self.assertTrue(mock_log.error.called)

    def test_group_with_mismatched_directory_domain_is_denied(self):
        target = self.target('tenant-one-group', domain=CCADMIN)
        # Claim ccadmin in the target while directory still reports TENANT_ONE.
        target['target.group.domain_id'] = CCADMIN
        self.assertFalse(self.authorize(target))

    def test_clearance_group_does_not_need_current_members_for_a_grant(self):
        self.identity.members['clearance-group'].clear()
        self.assertTrue(self.allowed('clearance-group'))

    def test_membership_loss_blocks_new_powerful_user_grants(self):
        self.assertTrue(self.allowed('cleared-user'))
        self.identity.members['clearance-group'].remove('cleared-user')
        self.assertFalse(self.allowed('cleared-user'))
        self.assertTrue(self.allowed('cleared-user', role='registry_viewer'))

    def test_role_allowlist_can_be_changed_without_changing_the_plugin(self):
        self.assertTrue(self.allowed('uncleared-user', role='registry_viewer'))
        rules = dict(self.rules)
        rules['ccadmin_narrow_role_names'] = (
            "None:%(target.role.domain_id)s and "
            "'objectstore_viewer':%(target.role.name)s")
        self.enforcer.set_rules(policy.Rules.from_dict(rules))
        self.assertFalse(self.allowed(
            'uncleared-user', role='registry_viewer'))
        self.assertTrue(self.allowed('uncleared-user',
                                     role='objectstore_viewer'))

    def test_unavailable_directory_cannot_allow_powerful_roles(self):
        secret_msg = 'ldap bind password leaked'
        with mock.patch.object(clearance, 'LOG') as mock_log:
            with mock.patch.object(self.identity, 'list_groups_for_user',
                                   side_effect=RuntimeError(secret_msg)):
                self.assertFalse(self.allowed('cleared-user'))
            with mock.patch.object(self.identity, 'get_user',
                                   side_effect=RuntimeError(secret_msg)):
                self.assertFalse(self.allowed('tcc-user'))
            with mock.patch.object(self.identity, 'get_group',
                                   side_effect=RuntimeError(secret_msg)):
                self.assertFalse(self.allowed('clearance-group'))

        self.assertEqual(3, mock_log.error.call_count)
        for call in mock_log.error.call_args_list:
            rendered = call.args[0] % call.args[1:]
            self.assertIn('cc_clearance:recipient', rendered)
            self.assertIn('RuntimeError', rendered)
            self.assertNotIn(secret_msg, rendered)

    def test_not_found_directory_errors_deny_without_error_log(self):
        with mock.patch.object(clearance, 'LOG') as mock_log:
            with mock.patch.object(
                    self.identity, 'get_user',
                    side_effect=exception.UserNotFound(user_id='x')):
                self.assertFalse(self.allowed('cleared-user'))
            with mock.patch.object(
                    self.identity, 'get_group',
                    side_effect=exception.GroupNotFound(group_id='g')):
                self.assertFalse(self.allowed('clearance-group'))
        mock_log.error.assert_not_called()

    def test_policy_allowed_roles_do_not_require_a_clearance_lookup(self):
        with mock.patch.object(self.identity, 'list_groups_for_user',
                               side_effect=RuntimeError('Directory offline')):
            for recipient in ('uncleared-user', 'cloud-admins-group'):
                with self.subTest(recipient=recipient):
                    self.assertTrue(self.allowed(
                        recipient, role='registry_viewer'))

    def test_ordinary_domain_grants_are_not_clearance_restricted(self):
        with mock.patch.object(self.identity, 'list_groups_for_user',
                               side_effect=RuntimeError('Directory offline')):
            for recipient in ('tenant-one-user', 'tenant-one-group',
                              'tenant-two-user', 'tenant-two-group'):
                for domain in (TENANT_ONE, TENANT_TWO):
                    for scope in ('project', 'domain'):
                        for role in ('admin', 'registry_viewer',
                                     'custom_role'):
                            with self.subTest(recipient=recipient,
                                              domain=domain, scope=scope,
                                              role=role):
                                self.assertTrue(self.allowed(
                                    recipient, scope=scope, domain=domain,
                                    role=role))

    def test_blocklisted_cloud_roles_still_blocked_on_tenant_projects(self):
        self.assertFalse(self.allowed(
            'tenant-one-user', domain=TENANT_ONE, role='cloud_network_admin'))
        self.assertTrue(self.allowed(
            'cleared-user', domain=TENANT_ONE, role='cloud_network_admin'))

    def test_default_service_accounts_can_receive_admin_domain_grants(self):
        for recipient in ('service-user', 'service-group'):
            for domain in (DEFAULT, CCADMIN):
                for scope in ('project', 'domain'):
                    with self.subTest(recipient=recipient, domain=domain,
                                      scope=scope):
                        self.assertTrue(self.allowed(
                            recipient, scope=scope, domain=domain))
            with self.subTest(recipient=recipient, scope='system'):
                self.assertTrue(self.allowed(recipient, scope='system'))

    def test_outside_recipients_cannot_receive_admin_domain_roles(self):
        for recipient in ('tenant-one-user', 'tenant-one-group',
                          'tenant-one-spoof-group',
                          'tenant-two-user', 'tenant-two-group'):
            for domain in (DEFAULT, CCADMIN):
                for scope in ('project', 'domain'):
                    for role in ('admin', 'registry_viewer'):
                        with self.subTest(recipient=recipient, domain=domain,
                                          scope=scope, role=role):
                            self.assertFalse(self.allowed(
                                recipient, scope=scope, domain=domain,
                                role=role))

    def test_outside_recipients_cannot_receive_system_roles(self):
        for recipient in ('tenant-one-user', 'tenant-one-group',
                          'tenant-two-user', 'tenant-two-group'):
            for role in ('admin', 'registry_viewer'):
                with self.subTest(recipient=recipient, role=role):
                    self.assertFalse(self.allowed(
                        recipient, scope='system', role=role))

    def test_domain_id_passed_as_project_id_is_protected(self):
        # Keystone's get_project() returns domains (is_domain=True) with
        # domain_id=None. admin_domain_target must still catch them.
        for domain in (DEFAULT, CCADMIN):
            for recipient in ('tenant-one-user', 'tenant-one-group',
                              'uncleared-user'):
                for role in ('admin', 'registry_viewer'):
                    with self.subTest(domain=domain, recipient=recipient,
                                      role=role):
                        self.assertFalse(self.allowed(
                            recipient, scope='project', domain=domain,
                            project_id=domain, role=role, is_domain=True))
            for recipient in ('cleared-user', 'tcc-user', 'service-user'):
                with self.subTest(allowed=True, domain=domain,
                                  recipient=recipient):
                    self.assertTrue(self.allowed(
                        recipient, scope='project', domain=domain,
                        project_id=domain, role='admin', is_domain=True))

    def test_add_user_to_group_blocks_outside_users_on_admin_domain_groups(self):  # noqa: E501
        def add_target(user_key, group_key):
            _uk, uref = self.recipients[user_key]
            _gk, gref = self.recipients[group_key]
            return {
                'target.user.id': uref['id'],
                'target.user.domain_id': uref['domain_id'],
                'target.group.id': gref['id'],
                'target.group.domain_id': gref['domain_id'],
            }

        # Non-admin SQL users cannot be added to a Default group even by
        # cloud_admin.
        for user_key in ('tenant-one-user', 'tenant-two-user'):
            with self.subTest(blocked_user=user_key):
                self.assertFalse(self.authorize(
                    add_target(user_key, 'service-group'),
                    action='identity:add_user_to_group'))

        # Admin-domain users can still be added to Default groups.
        self.assertTrue(self.authorize(
            add_target('service-user', 'service-group'),
            action='identity:add_user_to_group'))

        # Ordinary tenant group membership works for cloud_admin and the
        # domain's own admin.
        tenant_target = add_target('tenant-one-user', 'tenant-one-group')
        self.assertTrue(self.authorize(
            tenant_target, action='identity:add_user_to_group'))
        domain_admin = {'roles': ['admin'], 'domain_id': TENANT_ONE}
        self.assertTrue(self.authorize(
            tenant_target, action='identity:add_user_to_group',
            grantor=domain_admin))

        # Missing user target on an admin-domain group fails closed.
        missing_user = {
            'target.group.id': 'service-group',
            'target.group.domain_id': DEFAULT,
        }
        self.assertFalse(self.authorize(
            missing_user, action='identity:add_user_to_group'))

        # Unauthorized caller stays blocked.
        reader = {'roles': ['reader'], 'system_scope': 'all'}
        self.assertFalse(self.authorize(
            add_target('service-user', 'service-group'),
            action='identity:add_user_to_group', grantor=reader))

    def test_clearance_or_allowed_role_does_not_replace_grant_permission(self):
        grantor = {'roles': ['reader'], 'system_scope': 'all'}
        for recipient in ('cleared-user', 'tcc-user', 'clearance-group',
                          'service-user'):
            for scope in ('project', 'domain', 'system'):
                for role in ('admin', 'registry_viewer'):
                    with self.subTest(recipient=recipient, scope=scope,
                                      role=role):
                        self.assertFalse(self.allowed(
                            recipient, scope=scope, role=role,
                            grantor=grantor))

    def test_missing_or_ambiguous_recipients_are_denied(self):
        for recipient in ('cleared-user', 'clearance-group'):
            kind, _ref = self.recipients[recipient]
            other = ('clearance-group' if kind == 'user' else 'cleared-user')
            other_kind, other_ref = self.recipients[other]
            for scope in ('project', 'system'):
                target = self.target(recipient, scope=scope, role='admin')
                missing = {
                    key: value for key, value in target.items()
                    if not key.startswith('target.%s.' % kind)}
                ambiguous = dict(target, **{
                    'target.%s.id' % other_kind: other_ref['id'],
                    'target.%s.domain_id' % other_kind:
                        other_ref['domain_id']})
                empty_id = dict(target, **{'target.%s.id' % kind: ''})
                blank_id = dict(target, **{'target.%s.id' % kind: '   '})
                missing_domain = dict(target)
                missing_domain.pop('target.%s.domain_id' % kind)
                action = ('identity:create_system_grant_for_' + kind
                          if scope == 'system'
                          else 'identity:create_grant')
                for invalid in (missing, ambiguous, empty_id, blank_id,
                                missing_domain):
                    with self.subTest(recipient=recipient, scope=scope,
                                      target=invalid):
                        self.assertFalse(self.authorize(invalid, action))

    def test_unknown_check_match_is_denied(self):
        for match in ('domain_boundary', 'other', ''):
            with self.subTest(match=match):
                enforcer = self._make_enforcer({
                    'identity:create_grant': 'cc_clearance:' + match,
                })
                self.assertFalse(self.authorize(
                    self.target('cleared-user'), enforcer=enforcer))

    def test_check_works_when_wrapped_inside_another_rule(self):
        rules = dict(self.rules)
        rules['wrapped_recipient'] = 'cc_clearance:recipient'
        rules['identity:create_system_grant_for_user'] = (
            '(rule:authorized_to_grant) and rule:admin_domain_recipient '
            'and rule:wrapped_recipient')
        enforcer = self._make_enforcer(rules)
        self.assertTrue(self.authorize(
            self.target('cleared-user', scope='system'),
            action='identity:create_system_grant_for_user',
            enforcer=enforcer))
        self.assertFalse(self.authorize(
            self.target('uncleared-user', scope='system'),
            action='identity:create_system_grant_for_user',
            enforcer=enforcer))

    def test_missing_keystone_conf_settings_fail_closed(self):
        for domain_id, group_name in (('', CLEARANCE_GROUP_NAME),
                                      ('   ', CLEARANCE_GROUP_NAME),
                                      (CCADMIN, ''),
                                      (CCADMIN, '   ')):
            with self.subTest(domain_id=domain_id, group_name=group_name):
                self.conf.set_override('restricted_domain_id', domain_id,
                                       group='cc_clearance')
                self.conf.set_override('clearance_group', group_name,
                                       group='cc_clearance')
                with mock.patch.object(clearance, 'LOG') as mock_log:
                    self.assertFalse(self.allowed('cleared-user'))
                    self.assertFalse(self.allowed('tcc-user'))
                    self.assertFalse(self.allowed('service-user'))
                self.assertTrue(mock_log.error.called)

    def test_settings_load_from_keystone_conf_after_parse(self):
        # Keystone parses keystone.conf before oslo.policy loads check plugins.
        with tempfile.NamedTemporaryFile('w', suffix='.conf') as conf_file:
            conf_file.write(
                '[cc_clearance]\n'
                'restricted_domain_id = %s\n'
                'clearance_group = %s\n'
                'uncleared_group_allowlist = tenant-one-group, extra-group\n'
                % (TENANT_ONE, CLEARANCE_GROUP_NAME))
            conf_file.flush()

            parsed_conf = cfg.ConfigOpts()
            parsed_conf([], default_config_files=[conf_file.name])
            with mock.patch.object(clearance, 'CONF', parsed_conf):
                enforcer = self._make_enforcer({
                    'identity:create_grant': 'cc_clearance:recipient',
                })
                # tenant-one-user is in tenant-one-spoof-group, which has
                # CLEARANCE_GROUP_NAME in TENANT_ONE.
                self.assertTrue(self.authorize(
                    self.target('tenant-one-user', domain=TENANT_ONE),
                    enforcer=enforcer))
                # tenant-one-group is in uncleared_group_allowlist, so it must
                # not pass cc_clearance:recipient for unrestricted roles.
                self.assertFalse(self.authorize(
                    self.target('tenant-one-group', domain=TENANT_ONE),
                    enforcer=enforcer))
                # uncleared-user is in CCADMIN, which is no longer restricted
                # under this alternate config.
                self.assertTrue(self.authorize(
                    self.target('uncleared-user', domain=CCADMIN),
                    enforcer=enforcer))
                # Removing membership in TENANT_ONE blocks tenant-one-user.
                self.identity.members['tenant-one-spoof-group'].clear()
                self.assertFalse(self.authorize(
                    self.target('tenant-one-user', domain=TENANT_ONE),
                    enforcer=enforcer))

    def test_setup_cfg_declares_policy_check_entry_point(self):
        setup_cfg = Path(__file__).resolve().parent.parent / 'setup.cfg'
        parser = configparser.ConfigParser()
        parser.read(setup_cfg)
        entry_points = parser.get('entry_points', 'oslo.policy.rule_checks')
        entries = {}
        for line in entry_points.splitlines():
            line = line.strip()
            if not line:
                continue
            name, spec = [part.strip() for part in line.split('=', 1)]
            entries[name] = spec
        self.assertIn('cc_clearance', entries)
        module_name, attr_name = entries['cc_clearance'].split(':', 1)
        loaded = getattr(importlib.import_module(module_name), attr_name)
        self.assertIs(loaded, clearance.ClearanceCheck)


if __name__ == '__main__':
    unittest.main()
