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

"""Persist repair-assignment grace periods in Keystone's database."""

import sqlalchemy as sa
from sqlalchemy.schema import CreateTable

from keystone.common import sql


# Separate metadata keeps this table out of Keystone's upstream schema.
USER_ABSENCE = sa.Table(
    'cc_ldap_user_absence', sa.MetaData(),
    sa.Column('user_id', sa.String(64), primary_key=True),
    sa.Column('first_missing_at', sa.DateTime(), nullable=False),
)


def ensure_table():
    with sql.session_for_write() as session:
        if not sa.inspect(session.connection()).has_table(USER_ABSENCE.name):
            # IF NOT EXISTS also handles concurrent first runs of the command.
            session.execute(CreateTable(USER_ABSENCE, if_not_exists=True))


def _get_timestamp(session, user_id):
    query = sa.select(USER_ABSENCE.c.first_missing_at).where(
        USER_ABSENCE.c.user_id == user_id)
    return session.execute(query).scalar()


def get_or_create(user_id, now, dry_run=False):
    """Return the first observed absence, preserving it across runs.

    ``now`` must be a naive UTC datetime. Even reads use the writer connection
    so a lagging database replica cannot supply an obsolete grace period.
    """
    try:
        with sql.session_for_write() as session:
            timestamp = _get_timestamp(session, user_id)
            if timestamp is not None:
                return timestamp
            if not dry_run:
                session.execute(USER_ABSENCE.insert().values(
                    user_id=user_id, first_missing_at=now))
            return now
    except (sql.DBDuplicateEntry, sql.IntegrityError):
        # Another run recorded this user first. Read its timestamp after our
        # failed transaction has rolled back instead of resetting the clock.
        with sql.session_for_write() as session:
            timestamp = _get_timestamp(session, user_id)
            if timestamp is None:
                raise
            return timestamp


def clear(user_id):
    with sql.session_for_write() as session:
        session.execute(USER_ABSENCE.delete().where(
            USER_ABSENCE.c.user_id == user_id))
