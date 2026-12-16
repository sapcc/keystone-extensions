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

"""Test clearance-gated AD group membership in the cc_ldap identity driver."""

from types import SimpleNamespace
import unittest
from unittest import mock

from oslo_config import cfg

from keystone.common import driver_hints
from keystone import exception

from cc.keystone import clearance
from cc.keystone.identity.backends import cc_ldap


CCADMIN = '582d6603e91d4d3d8193fa9160a599f0'
MONSOON3 = 'monsoon3-domain-id'
CLEARANCE_GROUP = 'SCI_OPENSTACK_EU-DE-1_CCADMIN-DOMAIN_USER'


class _FakeUserApi:
    """In-memory LDAP UserApi backing cc_ldap tests."""

    def __init__(self, users):
        self._users = users
        self.get_filtered_queries = []

    def get(self, user_id):
        if user_id not in self._users:
            raise exception.UserNotFound(user_id=user_id)
        return self._users[user_id].copy()

    def get_filtered(self, user_id):
        self.get_filtered_queries.append(user_id)
        user = self.get(user_id)
        user.pop('dn', None)
        return user

    def _dn_to_id(self, user_dn):
        for user_id, ref in self._users.items():
            if ref['dn'] == user_dn:
                return user_id
        return user_dn


class _FakeGroupApi:
    """In-memory LDAP GroupApi tracking queries and simulating AD filters."""

    def __init__(self, groups, members, members_are_ids=False):
        self._groups = groups
        self.members = members
        self.members_are_ids = members_are_ids
        self.user_group_queries = []
        self.group_member_queries = []

    def get(self, group_id):
        if group_id not in self._groups:
            raise exception.GroupNotFound(group_id=group_id)
        return self._groups[group_id].copy()

    def get_filtered(self, group_id):
        return self.get(group_id)

    def get_filtered_by_name(self, name):
        # Active Directory name matching is case-insensitive.
        for group in self._groups.values():
            if group['name'].lower() == name.lower():
                return group.copy()
        raise exception.GroupNotFound(group_id=name)

    def list_user_groups_filtered(self, user_key, hints):
        self.user_group_queries.append((user_key, hints))
        effective_hints = hints if hints is not None else driver_hints.Hints()
        satisfied = [
            entry for entry in effective_hints.filters
            if self._is_ldap_name_filter(entry)
        ]
        matched = []
        for group_id, member_keys in self.members.items():
            if user_key not in member_keys:
                continue
            group = self._groups[group_id]
            if self._matches_filters(group, satisfied):
                matched.append(group.copy())
        for entry in satisfied:
            effective_hints.filters.remove(entry)
        return self._truncate(effective_hints, matched)

    @driver_hints.truncated
    def _truncate(self, hints, matched):
        return matched

    def list_group_users(self, group_id):
        self.group_member_queries.append(group_id)
        if group_id not in self._groups:
            raise exception.GroupNotFound(group_id=group_id)
        return list(self.members.get(group_id, ()))

    @staticmethod
    def _is_ldap_name_filter(entry):
        return (entry['name'] == 'name',
                entry['comparator'] == 'equals',
                not entry['case_sensitive']) == (True, True, True)

    @staticmethod
    def _matches_filters(group, filters):
        for entry in filters:
            actual = group.get('name', '')
            expected = entry['value']
            if actual.lower() != expected.lower():
                return False
        return True


def _make_driver(users, groups, members, members_are_ids=False):
    """Build a cc_ldap.Identity instance without a live LDAP server."""
    driver = cc_ldap.Identity.__new__(cc_ldap.Identity)
    driver.conf = SimpleNamespace(
        ldap=SimpleNamespace(group_members_are_ids=members_are_ids))
    driver.user = _FakeUserApi(users)
    driver.group = _FakeGroupApi(groups, members,
                                 members_are_ids=members_are_ids)
    return driver


class TestCcLdapClearance(unittest.TestCase):

    def setUp(self):
        super().setUp()
        self.users = {
            'I123456': {'id': 'I123456', 'name': 'I123456',
                        'dn': 'CN=I123456,OU=Identities'},
            'I999999': {'id': 'I999999', 'name': 'I999999',
                        'dn': 'CN=I999999,OU=Identities'},
            'C888888': {'id': 'C888888', 'name': 'C888888',
                        'dn': 'CN=C888888,OU=Identities'},
            'TCC_BM_ANSL': {'id': 'TCC_BM_ANSL', 'name': 'TCC_BM_ANSL',
                            'dn': 'CN=TCC_BM_ANSL,OU=Identities'},
            'TM3_I550476_04': {'id': 'TM3_I550476_04',
                               'name': 'TM3_I550476_04',
                               'dn': 'CN=TM3_I550476_04,OU=Identities'},
        }
        self.groups = {
            'clearance-grp': {'id': 'clearance-grp', 'name': CLEARANCE_GROUP},
            'wrong-case-grp': {'id': 'wrong-case-grp',
                               'name': CLEARANCE_GROUP.lower()},
            'cloud-admins': {'id': 'cloud-admins',
                             'name': 'CCADMIN_CLOUD_ADMINS'},
            'api-support': {'id': 'api-support',
                            'name': 'CCADMIN_API_SUPPORT'},
            'registry-users': {'id': 'registry-users',
                               'name': 'CCADMIN_REGISTRY_USERS'},
            'wrong-case-registry': {'id': 'wrong-case-registry',
                                    'name': 'ccadmin_registry_users'},
            'objectstore-users': {'id': 'objectstore-users',
                                  'name': 'CCADMIN_OBJECTSTORE_USERS'},
        }
        self.members = {
            'clearance-grp': {'CN=I123456,OU=Identities'},
            'wrong-case-grp': {'CN=C888888,OU=Identities'},
            'cloud-admins': {
                'CN=I123456,OU=Identities',
                'CN=I999999,OU=Identities',
                'CN=C888888,OU=Identities',
                'CN=TCC_BM_ANSL,OU=Identities',
                'CN=TM3_I550476_04,OU=Identities',
            },
            'api-support': {
                'CN=I123456,OU=Identities',
                'CN=I999999,OU=Identities',
            },
            'registry-users': {
                'CN=I123456,OU=Identities',
                'CN=I999999,OU=Identities',
                'CN=TM3_I550476_04,OU=Identities',
            },
            'wrong-case-registry': {
                'CN=I999999,OU=Identities',
            },
            'objectstore-users': {
                'CN=I123456,OU=Identities',
            },
        }
        self.ccadmin_driver = _make_driver(
            self.users, self.groups, self.members)
        self.monsoon_driver = _make_driver(
            self.users, self.groups, self.members)

        self.domain_configs = {
            CCADMIN: {'driver': self.ccadmin_driver},
            MONSOON3: {'driver': self.monsoon_driver},
        }
        providers = SimpleNamespace(
            identity_api=SimpleNamespace(domain_configs=self.domain_configs))
        provider_patch = mock.patch.object(cc_ldap, 'PROVIDERS', providers)
        provider_patch.start()
        self.addCleanup(provider_patch.stop)

        self.conf = cfg.ConfigOpts()
        self.conf([], default_config_files=[])
        clearance.register_opts(self.conf)
        self.conf.set_override('restricted_domain_id', CCADMIN,
                               group='cc_clearance')
        self.conf.set_override('clearance_group', CLEARANCE_GROUP,
                               group='cc_clearance')
        self.addCleanup(self.conf.clear_override, 'restricted_domain_id',
                        group='cc_clearance')
        self.addCleanup(self.conf.clear_override, 'clearance_group',
                        group='cc_clearance')
        conf_patch = mock.patch.object(cc_ldap, 'CONF', self.conf)
        conf_patch.start()
        self.addCleanup(conf_patch.stop)

    def test_uncleared_global_admin_inherits_no_ccadmin_groups(self):
        groups = self.ccadmin_driver.list_groups_for_user(
            'I999999', driver_hints.Hints())
        self.assertEqual([], groups)
        # Single LDAP query for unfiltered group lookup.
        self.assertEqual(1, len(self.ccadmin_driver.group.user_group_queries))

    def test_filtered_group_lookup_cannot_bypass_clearance(self):
        for group_name in ('CCADMIN_CLOUD_ADMINS', CLEARANCE_GROUP):
            with self.subTest(group_name=group_name):
                hints = driver_hints.Hints()
                hints.add_filter('name', group_name, case_sensitive=False)
                groups = self.ccadmin_driver.list_groups_for_user(
                    'I999999', hints)
                self.assertEqual([], groups)

    def test_cleared_admin_keeps_all_operational_groups(self):
        groups = self.ccadmin_driver.list_groups_for_user(
            'I123456', driver_hints.Hints())
        names = {group['name'] for group in groups}
        self.assertEqual(
            {CLEARANCE_GROUP, 'CCADMIN_CLOUD_ADMINS', 'CCADMIN_API_SUPPORT',
             'CCADMIN_REGISTRY_USERS', 'CCADMIN_OBJECTSTORE_USERS'},
            names)
        # No extra LDAP query needed when checking unfiltered groups.
        self.assertEqual(1, len(self.ccadmin_driver.group.user_group_queries))

        # Filtered lookup for operational group or clearance group works.
        for group_name in ('CCADMIN_CLOUD_ADMINS', CLEARANCE_GROUP):
            with self.subTest(group_name=group_name):
                hints = driver_hints.Hints()
                hints.add_filter('name', group_name, case_sensitive=False)
                filtered = self.ccadmin_driver.list_groups_for_user(
                    'I123456', hints)
                self.assertEqual([group_name], [g['name'] for g in filtered])

    def test_losing_clearance_immediately_drops_operational_groups(self):
        self.assertTrue(self.ccadmin_driver.list_groups_for_user(
            'I123456', driver_hints.Hints()))
        self.ccadmin_driver.check_user_in_group('I123456', 'cloud-admins')

        # Remove user from clearance group while leaving them in global
        # CCADMIN_CLOUD_ADMINS.
        self.members['clearance-grp'].remove('CN=I123456,OU=Identities')

        self.assertEqual([], self.ccadmin_driver.list_groups_for_user(
            'I123456', driver_hints.Hints()))
        self.assertRaises(
            exception.NotFound,
            self.ccadmin_driver.check_user_in_group, 'I123456', 'cloud-admins')
        users = self.ccadmin_driver.list_users_in_group(
            'cloud-admins', driver_hints.Hints())
        self.assertNotIn('I123456', {user['id'] for user in users})

    def test_tcc_technical_user_keeps_groups_while_tm3_is_filtered(self):
        tcc_groups = self.ccadmin_driver.list_groups_for_user(
            'TCC_BM_ANSL', driver_hints.Hints())
        self.assertEqual(['CCADMIN_CLOUD_ADMINS'],
                         [group['name'] for group in tcc_groups])
        self.ccadmin_driver.check_user_in_group('TCC_BM_ANSL', 'cloud-admins')

        tm3_groups = self.ccadmin_driver.list_groups_for_user(
            'TM3_I550476_04', driver_hints.Hints())
        self.assertEqual([], tm3_groups)
        self.assertRaises(
            exception.NotFound,
            self.ccadmin_driver.check_user_in_group,
            'TM3_I550476_04', 'cloud-admins')

    def test_wrong_case_clearance_group_does_not_grant_clearance(self):
        self.assertEqual([], self.ccadmin_driver.list_groups_for_user(
            'C888888', driver_hints.Hints()))
        self.assertRaises(
            exception.NotFound,
            self.ccadmin_driver.check_user_in_group, 'C888888', 'cloud-admins')

    def test_check_user_in_group_enforces_clearance_and_preserves_errors(self):
        self.ccadmin_driver.check_user_in_group('I123456', 'cloud-admins')
        self.assertRaises(
            exception.NotFound,
            self.ccadmin_driver.check_user_in_group, 'I999999', 'cloud-admins')
        self.assertRaises(
            exception.UserNotFound,
            self.ccadmin_driver.check_user_in_group, 'missing', 'cloud-admins')
        self.assertRaises(
            exception.GroupNotFound,
            self.ccadmin_driver.check_user_in_group, 'I999999', 'missing-grp')

    def test_list_users_in_group_hides_uncleared_users(self):
        users = self.ccadmin_driver.list_users_in_group(
            'cloud-admins', driver_hints.Hints())
        self.assertEqual({'I123456', 'TCC_BM_ANSL'},
                         {user['id'] for user in users})

        # Listing the clearance group itself does not need a second query.
        self.ccadmin_driver.group.group_member_queries.clear()
        cleared_users = self.ccadmin_driver.list_users_in_group(
            'clearance-grp', driver_hints.Hints())
        self.assertEqual({'I123456'}, {user['id'] for user in cleared_users})
        self.assertEqual(['clearance-grp'],
                         self.ccadmin_driver.group.group_member_queries)

    def test_list_users_in_group_fails_closed_when_clearance_group_missing(self):  # noqa: E501
        del self.groups['clearance-grp']
        del self.groups['wrong-case-grp']
        self.assertEqual([], self.ccadmin_driver.list_users_in_group(
            'cloud-admins', driver_hints.Hints()))
        self.assertRaises(
            exception.GroupNotFound,
            self.ccadmin_driver.list_users_in_group,
            'missing-grp', driver_hints.Hints())

    def test_other_domains_and_unconfigured_regions_are_unaffected(self):
        # Other LDAP domains in the same region are never filtered, even when
        # uncleared_group_allowlist is configured.
        self.conf.set_override(
            'uncleared_group_allowlist', ['CCADMIN_REGISTRY_USERS'],
            group='cc_clearance')
        self.addCleanup(self.conf.clear_override, 'uncleared_group_allowlist',
                        group='cc_clearance')
        expected_i999999 = {
            'CCADMIN_CLOUD_ADMINS', 'CCADMIN_API_SUPPORT',
            'CCADMIN_REGISTRY_USERS', 'ccadmin_registry_users',
        }
        monsoon_groups = self.monsoon_driver.list_groups_for_user(
            'I999999', driver_hints.Hints())
        self.assertEqual(expected_i999999,
                         {group['name'] for group in monsoon_groups})
        self.monsoon_driver.check_user_in_group('I999999', 'cloud-admins')
        monsoon_users = self.monsoon_driver.list_users_in_group(
            'cloud-admins', driver_hints.Hints())
        self.assertIn('I999999', {user['id'] for user in monsoon_users})

        # Unconfigured region (no [cc_clearance] section at all) leaves every
        # cc_ldap group operation completely untouched, without needing
        # domain_configs lookup.
        empty_conf = cfg.ConfigOpts()
        empty_conf([], default_config_files=[])
        unregistered_driver = _make_driver(
            self.users, self.groups, self.members)
        with mock.patch.object(cc_ldap, 'CONF', empty_conf):
            unfiltered = unregistered_driver.list_groups_for_user(
                'I999999', driver_hints.Hints())
            self.assertEqual(expected_i999999,
                             {group['name'] for group in unfiltered})
            unregistered_driver.check_user_in_group('I999999', 'cloud-admins')
            all_admins = unregistered_driver.list_users_in_group(
                'cloud-admins', driver_hints.Hints())
            self.assertIn('I999999', {user['id'] for user in all_admins})

    def test_partial_config_and_superseded_driver_fail_closed(self):
        # Partial configuration fails closed.
        for dom_id, grp_name in ((CCADMIN, ''), ('', CLEARANCE_GROUP)):
            with self.subTest(dom_id=dom_id, grp_name=grp_name):
                self.conf.set_override('restricted_domain_id', dom_id,
                                       group='cc_clearance')
                self.conf.set_override('clearance_group', grp_name,
                                       group='cc_clearance')
                with mock.patch.object(cc_ldap, 'LOG') as mock_log:
                    self.assertEqual(
                        [],
                        self.ccadmin_driver.list_groups_for_user(
                            'I123456', driver_hints.Hints()))
                    self.assertRaises(
                        exception.NotFound,
                        self.ccadmin_driver.check_user_in_group,
                        'I123456', 'cloud-admins')
                    self.assertEqual(
                        [],
                        self.ccadmin_driver.list_users_in_group(
                            'cloud-admins', driver_hints.Hints()))
                self.assertTrue(mock_log.error.called)

        # Restore valid config and verify hot-reload safety:
        # 1) Already-used ccadmin driver stays restricted after reload.
        self.conf.set_override('restricted_domain_id', CCADMIN,
                               group='cc_clearance')
        self.conf.set_override('clearance_group', CLEARANCE_GROUP,
                               group='cc_clearance')
        self.assertEqual([], self.ccadmin_driver.list_groups_for_user(
            'I999999', driver_hints.Hints()))
        replacement = _make_driver(self.users, self.groups, self.members)
        self.domain_configs[CCADMIN] = {'driver': replacement}
        self.assertEqual([], self.ccadmin_driver.list_groups_for_user(
            'I999999', driver_hints.Hints()))

        # 2) Never-called orphaned driver fails closed when not in
        # domain_configs.
        orphaned = _make_driver(self.users, self.groups, self.members)
        with mock.patch.object(cc_ldap, 'LOG') as mock_log:
            self.assertEqual([], orphaned.list_groups_for_user(
                'I123456', driver_hints.Hints()))
        self.assertTrue(mock_log.error.called)

    def test_group_members_are_ids_mode_enforces_clearance(self):
        id_members = {
            'clearance-grp': {'I123456'},
            'cloud-admins': {'I123456', 'I999999'},
        }
        id_driver = _make_driver(self.users, self.groups, id_members,
                                 members_are_ids=True)
        self.domain_configs[CCADMIN] = {'driver': id_driver}

        self.assertEqual([], id_driver.list_groups_for_user(
            'I999999', driver_hints.Hints()))
        self.assertEqual(
            {CLEARANCE_GROUP, 'CCADMIN_CLOUD_ADMINS'},
            {g['name'] for g in id_driver.list_groups_for_user(
                'I123456', driver_hints.Hints())})
        users = id_driver.list_users_in_group(
            'cloud-admins', driver_hints.Hints())
        self.assertEqual({'I123456'}, {u['id'] for u in users})

    def test_uncleared_group_allowlist_exposes_only_allowlisted_groups(self):
        self.conf.set_override(
            'uncleared_group_allowlist',
            ['CCADMIN_REGISTRY_USERS', 'CCADMIN_OBJECTSTORE_USERS'],
            group='cc_clearance')
        self.addCleanup(self.conf.clear_override, 'uncleared_group_allowlist',
                        group='cc_clearance')

        # Uncleared global admin keeps only exact-matched allowlisted groups
        # they belong to; operational and wrong-case groups stay hidden.
        groups = self.ccadmin_driver.list_groups_for_user(
            'I999999', driver_hints.Hints())
        self.assertEqual(['CCADMIN_REGISTRY_USERS'],
                         [group['name'] for group in groups])
        self.assertEqual(1, len(self.ccadmin_driver.group.user_group_queries))

        # Non-TCC technical user also sees only allowlisted groups.
        tm3_groups = self.ccadmin_driver.list_groups_for_user(
            'TM3_I550476_04', driver_hints.Hints())
        self.assertEqual(['CCADMIN_REGISTRY_USERS'],
                         [group['name'] for group in tm3_groups])

        # Filtered lookup allows allowlisted group and still blocks others.
        allow_hints = driver_hints.Hints()
        allow_hints.add_filter(
            'name', 'CCADMIN_REGISTRY_USERS', case_sensitive=False)
        self.assertEqual(
            ['CCADMIN_REGISTRY_USERS'],
            [g['name'] for g in self.ccadmin_driver.list_groups_for_user(
                'I999999', allow_hints)])

        block_hints = driver_hints.Hints()
        block_hints.add_filter(
            'name', 'CCADMIN_CLOUD_ADMINS', case_sensitive=False)
        self.assertEqual(
            [],
            self.ccadmin_driver.list_groups_for_user('I999999', block_hints))

        # check_user_in_group succeeds for allowlisted member, fails for
        # non-member allowlisted group and for non-allowlisted admin group.
        self.ccadmin_driver.check_user_in_group('I999999', 'registry-users')
        self.assertRaises(
            exception.NotFound,
            self.ccadmin_driver.check_user_in_group,
            'I999999', 'objectstore-users')
        self.assertRaises(
            exception.NotFound,
            self.ccadmin_driver.check_user_in_group, 'I999999', 'cloud-admins')
        self.assertRaises(
            exception.NotFound,
            self.ccadmin_driver.check_user_in_group,
            'I999999', 'wrong-case-registry')

        # list_users_in_group returns all members for an allowlisted group,
        # while still hiding uncleared users from non-allowlisted groups.
        reg_users = self.ccadmin_driver.list_users_in_group(
            'registry-users', driver_hints.Hints())
        self.assertEqual({'I123456', 'I999999', 'TM3_I550476_04'},
                         {user['id'] for user in reg_users})
        admin_users = self.ccadmin_driver.list_users_in_group(
            'cloud-admins', driver_hints.Hints())
        self.assertEqual({'I123456', 'TCC_BM_ANSL'},
                         {user['id'] for user in admin_users})

        # Losing clearance drops operational groups but keeps allowlisted ones.
        self.members['clearance-grp'].remove('CN=I123456,OU=Identities')
        remaining = self.ccadmin_driver.list_groups_for_user(
            'I123456', driver_hints.Hints())
        self.assertEqual(
            {'CCADMIN_REGISTRY_USERS', 'CCADMIN_OBJECTSTORE_USERS'},
            {group['name'] for group in remaining})

    def test_invalid_uncleared_group_allowlist_config_fails_closed(self):
        self.addCleanup(self.conf.clear_override, 'uncleared_group_allowlist',
                        group='cc_clearance')

        # Listing clearance_group (exact or different case) inside
        # uncleared_group_allowlist fails closed in ccadmin while leaving
        # other LDAP domains in the same region unaffected.
        for bad_entry in (CLEARANCE_GROUP, CLEARANCE_GROUP.lower()):
            with self.subTest(bad_entry=bad_entry):
                self.conf.set_override(
                    'uncleared_group_allowlist',
                    [bad_entry, 'CCADMIN_REGISTRY_USERS'],
                    group='cc_clearance')
                with mock.patch.object(cc_ldap, 'LOG') as mock_log:
                    self.assertEqual(
                        [],
                        self.ccadmin_driver.list_groups_for_user(
                            'I123456', driver_hints.Hints()))
                    self.assertRaises(
                        exception.NotFound,
                        self.ccadmin_driver.check_user_in_group,
                        'I123456', 'registry-users')
                    self.assertEqual(
                        [],
                        self.ccadmin_driver.list_users_in_group(
                            'registry-users', driver_hints.Hints()))
                self.assertTrue(mock_log.error.called)
                self.monsoon_driver.check_user_in_group(
                    'I999999', 'cloud-admins')

        # Setting restricted_domain_id and uncleared_group_allowlist without
        # clearance_group fails closed in ccadmin (even for allowlisted
        # groups) while leaving other domains unaffected.
        self.conf.set_override('clearance_group', '', group='cc_clearance')
        self.conf.set_override(
            'uncleared_group_allowlist', ['CCADMIN_REGISTRY_USERS'],
            group='cc_clearance')
        with mock.patch.object(cc_ldap, 'LOG') as mock_log:
            self.assertEqual([], self.ccadmin_driver.list_groups_for_user(
                'I999999', driver_hints.Hints()))
            self.assertRaises(
                exception.NotFound,
                self.ccadmin_driver.check_user_in_group,
                'I999999', 'registry-users')
            self.assertEqual([], self.ccadmin_driver.list_users_in_group(
                'registry-users', driver_hints.Hints()))
        self.assertTrue(mock_log.error.called)
        self.monsoon_driver.check_user_in_group('I999999', 'cloud-admins')

        # Setting uncleared_group_allowlist without restricted_domain_id
        # fails closed.
        self.conf.set_override('restricted_domain_id', '',
                               group='cc_clearance')
        self.conf.set_override('clearance_group', '', group='cc_clearance')
        self.conf.set_override(
            'uncleared_group_allowlist', ['CCADMIN_REGISTRY_USERS'],
            group='cc_clearance')
        with mock.patch.object(cc_ldap, 'LOG') as mock_log:
            self.assertEqual([], self.ccadmin_driver.list_groups_for_user(
                'I999999', driver_hints.Hints()))
        self.assertTrue(mock_log.error.called)

    def test_clearance_check_works_through_cc_ldap_driver(self):
        # Wire cc_clearance:recipient directly to cc_ldap to verify both
        # layers together for cleared, uncleared, and group recipients.
        self.conf.set_override(
            'uncleared_group_allowlist', ['CCADMIN_REGISTRY_USERS'],
            group='cc_clearance')
        self.addCleanup(self.conf.clear_override, 'uncleared_group_allowlist',
                        group='cc_clearance')

        def _with_domain(ref):
            copy = ref.copy()
            copy['domain_id'] = CCADMIN
            return copy

        identity_api = SimpleNamespace(
            domain_configs=self.domain_configs,
            get_user=lambda uid: _with_domain(
                self.ccadmin_driver.get_user(uid)),
            get_group=lambda gid: _with_domain(
                self.ccadmin_driver.get_group(gid)),
            list_groups_for_user=lambda uid, hints=None: [
                _with_domain(g)
                for g in self.ccadmin_driver.list_groups_for_user(uid, hints)
            ],
        )
        check = clearance.ClearanceCheck('cc_clearance', 'recipient')
        with mock.patch.object(clearance, 'CONF', self.conf), \
                mock.patch.object(
                    clearance, 'PROVIDERS',
                    SimpleNamespace(identity_api=identity_api)):
            # Uncleared global admin is denied even though cc_ldap exposes
            # their allowlisted compliance group.
            self.assertFalse(check(
                {'target.user.id': 'I999999',
                 'target.user.domain_id': CCADMIN},
                {}, None))
            # Cleared admin is allowed.
            self.assertTrue(check(
                {'target.user.id': 'I123456',
                 'target.user.domain_id': CCADMIN},
                {}, None))
            # Allowlisted group is denied unrestricted roles because uncleared
            # users can inherit roles from it through cc_ldap.
            self.assertFalse(check(
                {'target.group.id': 'registry-users',
                 'target.group.domain_id': CCADMIN},
                {}, None))
            # Operational group itself passes because cc_ldap blocks uncleared
            # users from inheriting it.
            self.assertTrue(check(
                {'target.group.id': 'cloud-admins',
                 'target.group.domain_id': CCADMIN},
                {}, None))

    def test_resolve_domain_id_handles_concurrent_domain_config_updates(self):
        # Simulate another thread adding a domain config while
        # _resolve_domain_id scans domain_configs.
        fresh_driver = _make_driver(self.users, self.groups, self.members)
        mutating_configs = {}

        class _MutatingEntry(dict):
            def get(self, key, default=None):
                mutating_configs['new-domain'] = {'driver': object()}
                return super().get(key, default)

        mutating_configs[MONSOON3] = _MutatingEntry(
            driver=self.monsoon_driver)
        mutating_configs[CCADMIN] = {'driver': fresh_driver}

        providers = SimpleNamespace(
            identity_api=SimpleNamespace(domain_configs=mutating_configs))
        with mock.patch.object(cc_ldap, 'PROVIDERS', providers):
            self.assertEqual([], fresh_driver.list_groups_for_user(
                'I999999', driver_hints.Hints()))
            self.assertEqual(CCADMIN, fresh_driver._driver_domain_id)

    def test_list_users_in_group_skips_ldap_user_lookup_for_uncleared_members(self):  # noqa: E501
        self.users['TCC_SPOOF'] = {
            'id': 'TCC_SPOOF',
            'name': 'I000001',
            'dn': 'CN=TCC_SPOOF,OU=Identities',
        }
        self.members['cloud-admins'].add('CN=TCC_SPOOF,OU=Identities')
        self.ccadmin_driver.user.get_filtered_queries.clear()

        users = self.ccadmin_driver.list_users_in_group(
            'cloud-admins', driver_hints.Hints())
        self.assertEqual({'I123456', 'TCC_BM_ANSL'},
                         {user['id'] for user in users})
        # Uncleared non-TCC members must not trigger per-user LDAP lookups.
        self.assertEqual(
            {'I123456', 'TCC_BM_ANSL', 'TCC_SPOOF'},
            set(self.ccadmin_driver.user.get_filtered_queries))

        # An empty group does not need to fetch the clearance group members.
        self.groups['empty-grp'] = {
            'id': 'empty-grp', 'name': 'CCADMIN_EMPTY_GROUP'}
        self.members['empty-grp'] = set()
        self.ccadmin_driver.group.group_member_queries.clear()
        self.assertEqual([], self.ccadmin_driver.list_users_in_group(
            'empty-grp', driver_hints.Hints()))
        self.assertEqual(['empty-grp'],
                         self.ccadmin_driver.group.group_member_queries)

    def test_list_groups_for_user_with_limit_does_not_hide_clearance_or_allowlist(self):  # noqa: E501
        # Order groups so operational and wrong-case groups come before
        # clearance_group and allowlisted groups.
        ordered_groups = {
            'cloud-admins': {'id': 'cloud-admins',
                             'name': 'CCADMIN_CLOUD_ADMINS'},
            'wrong-case-grp': {'id': 'wrong-case-grp',
                               'name': CLEARANCE_GROUP.lower()},
            'wrong-case-registry': {'id': 'wrong-case-registry',
                                    'name': 'ccadmin_registry_users'},
            'clearance-grp': {'id': 'clearance-grp', 'name': CLEARANCE_GROUP},
            'registry-users': {'id': 'registry-users',
                               'name': 'CCADMIN_REGISTRY_USERS'},
        }
        ordered_members = {
            'cloud-admins': {
                'CN=I123456,OU=Identities',
                'CN=I999999,OU=Identities',
            },
            'wrong-case-grp': {'CN=I123456,OU=Identities'},
            'wrong-case-registry': {'CN=I999999,OU=Identities'},
            'clearance-grp': {'CN=I123456,OU=Identities'},
            'registry-users': {'CN=I999999,OU=Identities'},
        }
        driver = _make_driver(self.users, ordered_groups, ordered_members)
        self.domain_configs[CCADMIN] = {'driver': driver}

        # Cleared user with limit=1 still sees clearance even when the
        # clearance group sits after the limit.
        cleared_hints = driver_hints.Hints()
        cleared_hints.set_limit(1)
        cleared_groups = driver.list_groups_for_user('I123456', cleared_hints)
        self.assertEqual(1, len(cleared_groups))
        self.assertTrue(cleared_hints.limit['truncated'])

        # Filtered lookup for clearance_group with limit=1 finds exact match
        # even when a wrong-case group appears first.
        exact_hints = driver_hints.Hints()
        exact_hints.add_filter('name', CLEARANCE_GROUP, case_sensitive=False)
        exact_hints.set_limit(1)
        exact_groups = driver.list_groups_for_user('I123456', exact_hints)
        self.assertEqual([CLEARANCE_GROUP], [g['name'] for g in exact_groups])
        self.assertFalse(exact_hints.limit['truncated'])

        # Uncleared user with empty allowlist and limit=1 gets [] without
        # falsely reporting truncation.
        empty_hints = driver_hints.Hints()
        empty_hints.set_limit(1)
        self.assertEqual([], driver.list_groups_for_user('I999999',
                                                         empty_hints))
        self.assertFalse(empty_hints.limit['truncated'])

        # Uncleared user with allowlist and limit=1 still gets allowlisted
        # group when it sits after non-allowlisted groups.
        self.conf.set_override(
            'uncleared_group_allowlist', ['CCADMIN_REGISTRY_USERS'],
            group='cc_clearance')
        self.addCleanup(self.conf.clear_override, 'uncleared_group_allowlist',
                        group='cc_clearance')

        allow_unfiltered = driver_hints.Hints()
        allow_unfiltered.set_limit(1)
        self.assertEqual(
            ['CCADMIN_REGISTRY_USERS'],
            [g['name'] for g in driver.list_groups_for_user(
                'I999999', allow_unfiltered)])
        self.assertFalse(allow_unfiltered.limit['truncated'])

        # Filtered lookup for allowlisted group with limit=1 finds exact match
        # even when a wrong-case group appears first.
        allow_filtered = driver_hints.Hints()
        allow_filtered.add_filter(
            'name', 'CCADMIN_REGISTRY_USERS', case_sensitive=False)
        allow_filtered.set_limit(1)
        self.assertEqual(
            ['CCADMIN_REGISTRY_USERS'],
            [g['name'] for g in driver.list_groups_for_user(
                'I999999', allow_filtered)])
        self.assertFalse(allow_filtered.limit['truncated'])

        # Unsatisfied filter (case_sensitive=True) leaves truncation to the
        # caller, matching Keystone's driver_hints.truncated contract.
        unsatisfied = driver_hints.Hints()
        unsatisfied.add_filter(
            'name', 'CCADMIN_REGISTRY_USERS', case_sensitive=True)
        unsatisfied.set_limit(1)
        res = driver.list_groups_for_user('I999999', unsatisfied)
        self.assertEqual(['CCADMIN_REGISTRY_USERS'], [g['name'] for g in res])
        self.assertEqual(1, len(unsatisfied.filters))
        self.assertFalse(unsatisfied.limit['truncated'])


if __name__ == '__main__':
    unittest.main()
