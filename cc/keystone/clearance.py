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

"""Check AD clearance before assigning roles in the restricted domain."""

import re

from oslo_config import cfg
from oslo_log import log
from oslo_policy import policy

from keystone.common import driver_hints
from keystone.common import provider_api
import keystone.conf
from keystone import exception


CONF = keystone.conf.CONF
PROVIDERS = provider_api.ProviderAPIs
LOG = log.getLogger(__name__)

# Technical users in ccadmin start with TCC_. Other prefixes such as TM3_
# stay blocked unless cleared.
TECHNICAL_USER_REGEX = re.compile(r'^TCC_.+')


def is_technical_user(user_name):
    """Return True when user_name matches a ccadmin TCC_ technical user."""
    return isinstance(user_name, str) and bool(
        TECHNICAL_USER_REGEX.match(user_name))


def register_opts(conf=None):
    """Register [cc_clearance] options on a Keystone config object."""
    if conf is None:
        conf = CONF
    group = cfg.OptGroup(
        name='cc_clearance',
        title='Clearance policy check options',
    )
    opts = [
        cfg.StrOpt(
            'restricted_domain_id',
            default='',
            help='Domain ID where recipients need AD clearance for roles '
                 'outside the policy allowlist.',
        ),
        cfg.StrOpt(
            'clearance_group',
            default='',
            help='AD group name that grants clearance in the restricted '
                 'domain.',
        ),
    ]
    conf.register_group(group)
    conf.register_opts(opts, group=group)


register_opts()


class ClearanceCheck(policy.Check):
    """Check whether a role recipient passes AD clearance."""

    def __init__(self, kind, match):
        """Initialize the check and ensure config options are registered."""
        super().__init__(kind, match)
        register_opts(CONF)

    def __call__(self, target, creds, enforcer, current_rule=None):
        """Return True if the recipient passes the clearance check."""
        if self.match != 'recipient':
            return False

        try:
            return self._unrestricted_recipient(target)
        except exception.NotFound:
            # The user or group does not exist in Keystone.
            return False
        except Exception as error:
            # Log only the check name and error type; messages may hold
            # secrets.
            LOG.error('Could not check cc_clearance:%s (%s)',
                      self.match, type(error).__name__)
            return False

    def _config(self):
        restricted_domain_id = (
            CONF.cc_clearance.restricted_domain_id or ''
        ).strip()
        clearance_group = (
            CONF.cc_clearance.clearance_group or ''
        ).strip()
        if not restricted_domain_id or not clearance_group:
            LOG.error(
                'Missing [cc_clearance] configuration for cc_clearance:%s',
                self.match,
            )
            return None, None
        return restricted_domain_id, clearance_group

    def _recipient(self, target):
        # Keystone grant APIs supply one user or one group in the target.
        user_id = target.get('target.user.id')
        group_id = target.get('target.group.id')
        if bool(user_id) == bool(group_id):
            return None, None, None

        recipient_type = 'user' if user_id else 'group'
        recipient_id = user_id or group_id
        domain_id = target.get('target.%s.domain_id' % recipient_type)
        if not self._non_empty_str(recipient_id):
            return None, None, None
        if not self._non_empty_str(domain_id):
            return None, None, None
        return recipient_type, recipient_id, domain_id

    @staticmethod
    def _non_empty_str(value):
        return isinstance(value, str) and bool(value.strip())

    def _unrestricted_recipient(self, target):
        restricted_domain_id, clearance_group = self._config()
        if not restricted_domain_id:
            return False

        recipient_type, recipient_id, domain_id = self._recipient(target)
        if not recipient_id:
            return False
        if domain_id != restricted_domain_id:
            return True

        identity = PROVIDERS.identity_api
        if recipient_type == 'user':
            user = identity.get_user(recipient_id)
            if user.get('domain_id') != restricted_domain_id:
                return False
            if is_technical_user(user.get('name')):
                return True

            hints = driver_hints.Hints()
            hints.add_filter('name', clearance_group, case_sensitive=False)
            groups = identity.list_groups_for_user(recipient_id, hints=hints)
            for group in groups:
                if (group.get('name') == clearance_group and
                        group.get('domain_id') == restricted_domain_id):
                    return True
            return False

        # cc_ldap hides ccadmin group membership from uncleared users, so any
        # existing ccadmin group can receive roles safely through the API.
        group = identity.get_group(recipient_id)
        return group.get('domain_id') == restricted_domain_id
