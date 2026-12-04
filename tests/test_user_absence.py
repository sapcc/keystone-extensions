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

import contextlib
import datetime
import unittest
from unittest import mock

import sqlalchemy as sa
from sqlalchemy import orm

from cc.keystone.cmd import user_absence


class TestUserAbsence(unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.engine = sa.create_engine('sqlite://')
        self.addCleanup(self.engine.dispose)
        self.sessions = orm.sessionmaker(bind=self.engine)
        patcher = mock.patch.object(user_absence.sql, 'session_for_write',
                                    self.session_for_write)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.now = datetime.datetime(2026, 12, 2)

    @contextlib.contextmanager
    def session_for_write(self):
        with self.sessions() as session:
            with session.begin():
                yield session

    def records(self):
        with self.session_for_write() as session:
            return session.execute(sa.select(
                user_absence.USER_ABSENCE)).all()

    def test_missing_table_is_created_without_other_keystone_tables(self):
        user_absence.ensure_table()
        self.assertEqual(['cc_ldap_user_absence'],
                         sa.inspect(self.engine).get_table_names())

    def test_existing_table_and_records_are_preserved(self):
        user_absence.ensure_table()
        user_absence.get_or_create('u1', self.now)
        user_absence.ensure_table()
        self.assertEqual([('u1', self.now)], self.records())

    def test_timestamp_persists_across_sessions(self):
        user_absence.ensure_table()
        self.assertEqual(self.now,
                         user_absence.get_or_create('u1', self.now))
        later = self.now + datetime.timedelta(days=7)
        self.assertEqual(self.now, user_absence.get_or_create('u1', later))
        self.assertEqual([('u1', self.now)], self.records())

    def test_dry_run_does_not_insert(self):
        user_absence.ensure_table()
        self.assertEqual(self.now, user_absence.get_or_create(
            'u1', self.now, dry_run=True))
        self.assertEqual([], self.records())

    def test_dry_run_reads_existing_timestamp_without_changing_it(self):
        user_absence.ensure_table()
        user_absence.get_or_create('u1', self.now)
        later = self.now + datetime.timedelta(days=7)
        self.assertEqual(self.now, user_absence.get_or_create(
            'u1', later, dry_run=True))
        self.assertEqual([('u1', self.now)], self.records())

    def test_clear_removes_only_the_requested_user(self):
        user_absence.ensure_table()
        user_absence.get_or_create('u1', self.now)
        user_absence.get_or_create('u2', self.now)
        user_absence.clear('u1')
        user_absence.clear('u1')
        self.assertEqual([('u2', self.now)], self.records())

    def test_reappearance_allows_a_new_grace_period(self):
        user_absence.ensure_table()
        user_absence.get_or_create('u1', self.now)
        user_absence.clear('u1')
        later = self.now + datetime.timedelta(days=7)
        self.assertEqual(later, user_absence.get_or_create('u1', later))

    def test_concurrent_insert_keeps_the_winning_timestamp(self):
        user_absence.ensure_table()
        user_absence.get_or_create('u1', self.now)
        later = self.now + datetime.timedelta(days=7)
        # Simulate a lookup just before another run inserts u1. Our real
        # INSERT then fails on the primary key and must roll back before read.
        with mock.patch.object(user_absence, '_get_timestamp',
                               side_effect=[None, self.now]):
            self.assertEqual(self.now,
                             user_absence.get_or_create('u1', later))
        self.assertEqual([('u1', self.now)], self.records())

    def test_database_errors_are_not_treated_as_missing_records(self):
        user_absence.ensure_table()
        with mock.patch.object(user_absence, '_get_timestamp',
                               side_effect=RuntimeError('database down')):
            with self.assertRaises(RuntimeError):
                user_absence.get_or_create('u1', self.now)
        self.assertEqual([], self.records())

    def test_duplicate_error_without_a_winning_record_is_not_swallowed(self):
        user_absence.ensure_table()
        error = sa.exc.IntegrityError('INSERT', {}, RuntimeError('invalid row'))
        with mock.patch.object(user_absence, '_get_timestamp',
                               side_effect=[error, None]):
            with self.assertRaises(sa.exc.IntegrityError):
                user_absence.get_or_create('u1', self.now)


if __name__ == '__main__':
    unittest.main()
