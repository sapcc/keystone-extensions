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

import argparse
import contextlib
import datetime
import io
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

from oslo_config import cfg


# The kubernetes client is a runtime dependency of the module under test but
# is not required for exercising the logic covered here, so provide a light
# stub that satisfies ``from kubernetes import client, config`` at import time.
def _install_kubernetes_stub():
    if 'kubernetes' in sys.modules:
        return
    k8s = types.ModuleType('kubernetes')
    k8s.client = types.ModuleType('kubernetes.client')
    k8s.config = types.ModuleType('kubernetes.config')
    sys.modules['kubernetes'] = k8s
    sys.modules['kubernetes.client'] = k8s.client
    sys.modules['kubernetes.config'] = k8s.config


_install_kubernetes_stub()

from cc.keystone.cmd import cli  # noqa: E402
from keystone.common import provider_api  # noqa: E402
from keystone import exception  # noqa: E402


class TestRepairAssignmentsMessage(unittest.TestCase):
    """RepairAssignments must log the actual error text for orphans."""

    def setUp(self):
        super().setUp()
        self.identity_api = mock.Mock()
        resource_api = mock.Mock()
        self.assignment_api = mock.Mock()

        resource_api.list_domains.return_value = []
        self.assignment_api.list_role_assignments.return_value = [
            {'user_id': 'u1'}]
        self.identity_api.get_user.side_effect = exception.UserNotFound(
            user_id='u1')

        backends = {
            'identity_api': self.identity_api,
            'resource_api': resource_api,
            'assignment_api': self.assignment_api,
        }

        self.conf = types.SimpleNamespace(command=types.SimpleNamespace(
            dry_run=True, user_tolerance_days=14))
        self.now = datetime.datetime(2026, 12, 2)
        self.store = mock.Mock(spec=cli.user_absence)
        self.store.get_or_create.return_value = self.now
        self.log = mock.Mock()
        for patcher in (
            mock.patch.object(cli.backends, 'load_backends',
                              return_value=backends),
            mock.patch.object(cli, 'CONF', self.conf),
            mock.patch.object(cli, 'LOG', self.log),
            mock.patch.object(cli, 'user_absence', self.store),
            mock.patch.object(cli.timeutils, 'utcnow', return_value=self.now),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_orphaned_user_logs_exception_text(self):
        cli.RepairAssignments.main()

        self.assertTrue(self.log.warning.called)
        logged = self.log.warning.call_args[0][0]
        # The real exception text must be present; the previous code logged
        # the always-None ``message`` attribute instead.
        self.assertIn('Could not find user', logged)
        self.assertNotIn('None ->', logged)

    def test_new_orphan_starts_grace_period(self):
        self.conf.command.dry_run = False
        cli.RepairAssignments.main()
        self.store.ensure_table.assert_called_once_with()
        self.store.get_or_create.assert_called_once_with(
            'u1', self.now, dry_run=False)
        self.store.clear.assert_not_called()
        self.assignment_api.driver.delete_user_assignments.assert_not_called()

    def test_new_orphan_dry_run_does_not_write_or_delete(self):
        cli.RepairAssignments.main()
        self.store.get_or_create.assert_called_once_with(
            'u1', self.now, dry_run=True)
        self.store.clear.assert_not_called()
        self.assignment_api.driver.delete_user_assignments.assert_not_called()

    def test_existing_orphan_within_grace_period_is_tolerated(self):
        self.conf.command.dry_run = False
        self.store.get_or_create.return_value = (
            self.now - datetime.timedelta(days=7))
        cli.RepairAssignments.main()
        self.store.clear.assert_not_called()
        self.assignment_api.driver.delete_user_assignments.assert_not_called()
        self.assertIn('is tolerated for 7 days',
                      self.log.warning.call_args[0][0])

    def test_expired_orphan_respects_dry_run(self):
        self.store.get_or_create.return_value = (
            self.now - datetime.timedelta(days=15))
        delete = self.assignment_api.driver.delete_user_assignments
        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run):
                self.conf.command.dry_run = dry_run
                cli.RepairAssignments.main()
                if dry_run:
                    message = 'found orphaned role-assignments'
                    delete.assert_not_called()
                    self.store.clear.assert_not_called()
                else:
                    message = 'deleting role-assignments'
                    delete.assert_called_once_with('u1')
                    self.store.clear.assert_called_once_with('u1')
                logged = self.log.warning.call_args[0][0]
                self.assertIn(message, logged)
                self.assertIn('Could not find user', logged)

    def test_reappearing_user_resets_grace_period(self):
        self.conf.command.dry_run = False
        self.identity_api.get_user.side_effect = None
        self.identity_api.get_user.return_value = {'name': 'user-one'}
        cli.RepairAssignments.main()
        self.store.clear.assert_called_once_with('u1')
        self.store.get_or_create.assert_not_called()

    def test_reappearing_user_dry_run_preserves_tracking(self):
        self.identity_api.get_user.side_effect = None
        self.identity_api.get_user.return_value = {'name': 'user-one'}
        cli.RepairAssignments.main()
        self.store.clear.assert_not_called()

    def test_duplicate_assignments_process_missing_user_once(self):
        self.conf.command.dry_run = False
        self.store.get_or_create.return_value = (
            self.now - datetime.timedelta(days=15))
        self.assignment_api.list_role_assignments.return_value = [
            {'user_id': 'u1'}, {'user_id': 'u1'}]
        cli.RepairAssignments.main()
        self.store.get_or_create.assert_called_once_with(
            'u1', self.now, dry_run=False)
        self.assignment_api.driver.delete_user_assignments.assert_called_once_with(
            'u1')
        self.store.clear.assert_called_once_with('u1')

    def test_table_creation_failure_prevents_cleanup(self):
        self.store.ensure_table.side_effect = RuntimeError('permission denied')
        with self.assertRaises(RuntimeError):
            cli.RepairAssignments.main()
        self.assignment_api.list_role_assignments.assert_not_called()
        self.assignment_api.driver.delete_user_assignments.assert_not_called()

    def test_ldap_failure_does_not_start_grace_period(self):
        self.conf.command.dry_run = False
        self.identity_api.get_user.side_effect = RuntimeError('LDAP down')
        cli.RepairAssignments.main()
        self.store.get_or_create.assert_not_called()
        self.store.clear.assert_not_called()
        self.assignment_api.driver.delete_user_assignments.assert_not_called()

    def test_tolerance_argument_is_an_integer(self):
        parser = argparse.ArgumentParser()
        cli.RepairAssignments.add_argument_parser(parser.add_subparsers())
        args = parser.parse_args(['repair_assignments'])
        self.assertIsNone(args.user_tolerance_days)
        args = parser.parse_args(
            ['repair_assignments', '--user-tolerance-days', '7'])
        self.assertEqual(7, args.user_tolerance_days)

    def test_tolerance_configuration_controls_cleanup(self):
        cases = (
            ('default', '', [], 14),
            ('config', 'user_tolerance_days = 30', [], 30),
            ('cli', '', ['--user-tolerance-days', '7'], 7),
            ('cli_overrides_config', 'user_tolerance_days = 30',
             ['--user-tolerance-days', '7'], 7),
            ('zero_cli_overrides_config', 'user_tolerance_days = 30',
             ['--user-tolerance-days', '0'], 0),
            ('zero_config', 'user_tolerance_days = 0', [], 0),
        )
        delete = self.assignment_api.driver.delete_user_assignments
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(cli.keystone.conf, 'configure'), \
                mock.patch.object(cli.keystone.conf,
                                  'set_default_for_default_log_levels'), \
                mock.patch.object(cli.keystone.conf, 'setup_logging'), \
                mock.patch.object(cli.sql, 'initialize'):
            path = Path(directory) / 'keystone.conf'
            for name, config, arguments, tolerance in cases:
                path.write_text('[cc_repair_assignments]\n' + config + '\n',
                                encoding='utf-8')
                for elapsed in (tolerance, tolerance + 1):
                    with self.subTest(case=name, elapsed=elapsed), \
                            mock.patch.object(cli, 'CONF', cfg.ConfigOpts()):
                        delete.reset_mock()
                        self.store.clear.reset_mock()
                        self.store.get_or_create.return_value = (
                            self.now - datetime.timedelta(days=elapsed))
                        cli.main([
                            'keystone-manage-extension',
                            '--config-file', str(path), 'repair_assignments',
                        ] + arguments, config_files=[])
                        if elapsed > tolerance:
                            delete.assert_called_once_with('u1')
                            self.store.clear.assert_called_once_with('u1')
                        else:
                            delete.assert_not_called()
                            self.store.clear.assert_not_called()


class TestRotateSecretKeys(unittest.TestCase):
    """RotateSecretKeys must complete when annotations are present."""

    def _make_secret(self, annotations):
        secret = types.SimpleNamespace()
        secret.data = {'0': b'key-zero', '1': b'key-one'}
        secret.metadata = types.SimpleNamespace(
            name='keystone-fernet',
            namespace='monsoon3',
            annotations=annotations,
            resource_version='1',
        )
        return secret

    def test_rotation_completes_with_annotations(self):
        secret = self._make_secret({'max_active_keys': '3'})

        api_instance = mock.Mock()
        api_instance.read_namespaced_secret.return_value = secret
        api_instance.replace_namespaced_secret.return_value = secret

        client = mock.Mock()
        client.CoreV1Api.return_value = api_instance
        config = mock.Mock()

        conf = mock.Mock()
        conf.command.kubeconfig = '/dev/null'
        conf.command.secret_name = 'keystone-fernet'
        conf.command.secret_namespace = 'monsoon3'
        conf.command.dry_run = False

        with mock.patch.object(cli, 'client', client), \
                mock.patch.object(cli, 'config', config), \
                mock.patch.object(cli, 'CONF', conf):
            cli.RotateSecretKeys.main()

        # With the max_active_keys annotation present the command must run to
        # completion and persist the rotated secret. The previous code raised
        # AttributeError on dict.has_key, which the broad except swallowed, so
        # the secret was never written back.
        api_instance.replace_namespaced_secret.assert_called_once()


class TestBootstrapCommand(unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.conf = types.SimpleNamespace(
            debug=True, insecure_debug=False,
            command=types.SimpleNamespace(
                bootstrap_file='/etc/keystone/bootstrap.yaml'))
        self.resource_api = mock.Mock()
        self.resource_api.get_domain_by_name.return_value = {
            'id': 'existing-domain-id'}
        self.resource_api.get_project_by_name.return_value = {
            'id': 'existing-project-id'}
        self.output = io.StringIO()
        for patcher in (
            mock.patch.object(cli, 'CONF', self.conf),
            mock.patch.object(provider_api, 'ProviderAPIs',
                              types.SimpleNamespace(
                                  resource_api=self.resource_api)),
            mock.patch.object(sys, 'stdout', self.output),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_bootstrap_parser_uses_mounted_file_by_default(self):
        parser = argparse.ArgumentParser()
        cli.add_command_parsers(parser.add_subparsers())
        args = parser.parse_args(['bootstrap'])
        self.assertIs(cli.Bootstrap, args.cmd_class)
        self.assertEqual('/etc/keystone/bootstrap.yaml', args.bootstrap_file)
        args = parser.parse_args(
            ['bootstrap', '--bootstrap-file', 'local.yaml'])
        self.assertEqual('local.yaml', args.bootstrap_file)

    def test_bootstrap_runs_consumer(self):
        with mock.patch.object(cli.bootstrap, 'run') as run:
            cli.Bootstrap.main()
        run.assert_called_once_with('/etc/keystone/bootstrap.yaml')
        self.assertEqual(
            'Project cloud_admin in domain ccadmin: existing-project-id\n',
            self.output.getvalue())
        self.resource_api.get_domain_by_name.assert_called_once_with('ccadmin')
        self.resource_api.get_project_by_name.assert_called_once_with(
            'cloud_admin', 'existing-domain-id')

    def test_bootstrap_failure_exits_nonzero(self):
        self.conf.command.bootstrap_file = 'missing.yaml'
        with mock.patch.object(
                cli.bootstrap, 'run',
                side_effect=cli.bootstrap.BootstrapError('missing file')):
            with self.assertRaises(SystemExit) as error:
                cli.Bootstrap.main()
        self.assertEqual(1, error.exception.code)
        self.assertEqual(
            'Project cloud_admin in domain ccadmin: existing-project-id\n',
            self.output.getvalue())

    def test_missing_cloud_admin_project_is_reported_after_any_result(self):
        for lookup, error in (
            ('get_domain_by_name', exception.DomainNotFound(
                domain_id='ccadmin')),
            ('get_project_by_name', exception.ProjectNotFound(
                project_id='cloud_admin')),
        ):
            for failed in (False, True):
                with self.subTest(lookup=lookup, failed=failed):
                    self.output.seek(0)
                    self.output.truncate()
                    failure = (cli.bootstrap.BootstrapError('failed')
                               if failed else None)
                    with mock.patch.object(self.resource_api, lookup,
                                           side_effect=error), \
                            mock.patch.object(cli.bootstrap, 'run',
                                              side_effect=failure):
                        if failed:
                            with self.assertRaises(SystemExit) as result:
                                cli.Bootstrap.main()
                            self.assertEqual(1, result.exception.code)
                        else:
                            cli.Bootstrap.main()
                    self.assertEqual(
                        'Project cloud_admin in domain ccadmin '
                        'was not found\n',
                        self.output.getvalue())

    def test_project_lookup_error_preserves_result_and_hides_secrets(self):
        for lookup in ('get_domain_by_name', 'get_project_by_name'):
            for failed in (False, True):
                with self.subTest(lookup=lookup, failed=failed):
                    self.output.seek(0)
                    self.output.truncate()
                    failure = (cli.bootstrap.BootstrapError('failed')
                               if failed else None)
                    with mock.patch.object(
                            self.resource_api, lookup,
                            side_effect=RuntimeError('secret-password')), \
                            mock.patch.object(cli.bootstrap, 'run',
                                              side_effect=failure):
                        if failed:
                            with self.assertRaises(SystemExit) as result:
                                cli.Bootstrap.main()
                            self.assertEqual(1, result.exception.code)
                        else:
                            cli.Bootstrap.main()
                    self.assertEqual(
                        'Cannot look up project cloud_admin in domain ccadmin '
                        '(RuntimeError)\n', self.output.getvalue())

    def test_bootstrap_errors_hide_passwords_without_insecure_debug(self):
        password = 'bootstrap-password-must-not-be-logged'
        domain = 'domains:\n- name: ccadmin\n  config:\n    ldap:\n'
        cases = (
            ('domains: [\n  password: ' + password,
             'Invalid bootstrap YAML'),
            (domain + '      password: {invalid: ' + password + '}\n',
             'Invalid bootstrap configuration'),
            (domain + '      password: ' + password + '\n',
             'Cannot load Keystone backends (RuntimeError)'),
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'bootstrap.yaml'
            self.conf.command.bootstrap_file = str(path)
            for text, message in cases:
                with self.subTest(message=message):
                    path.write_text(text, encoding='utf-8')
                    self.output.seek(0)
                    self.output.truncate()
                    stderr = io.StringIO()
                    with mock.patch.object(cli.bootstrap, 'CONF', self.conf), \
                            mock.patch.object(
                                cli.bootstrap.backends, 'load_backends',
                                side_effect=RuntimeError(password)), \
                            self.assertLogs('cc.keystone',
                                            level='DEBUG') as captured, \
                            contextlib.redirect_stderr(stderr):
                        with self.assertRaises(SystemExit) as error:
                            cli.Bootstrap.main()
                    self.assertEqual(1, error.exception.code)
                    output = '\n'.join(captured.output + [
                        self.output.getvalue(), stderr.getvalue()])
                    self.assertNotIn(password, output)
                    self.assertIn('Keystone bootstrap failed: ' + message,
                                  output)
                    self.assertIn(
                        'Project cloud_admin in domain ccadmin: '
                        'existing-project-id\n', output)

    def test_unexpected_bootstrap_error_still_reports_project_id(self):
        failure = RuntimeError('unexpected bootstrap error')
        with mock.patch.object(cli.bootstrap, 'run', side_effect=failure):
            with self.assertRaises(RuntimeError) as error:
                cli.Bootstrap.main()
        self.assertIs(failure, error.exception)
        self.assertEqual(
            'Project cloud_admin in domain ccadmin: existing-project-id\n',
            self.output.getvalue())


if __name__ == '__main__':
    unittest.main()
