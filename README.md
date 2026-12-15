# Converged Cloud Keystone Extensions

This package adds a custom identity driver, authentication plugins, policy checks,
lifesaver middleware, and management commands to Keystone.

The identity driver supports:

- usage of Microsoft Active Directory as identity provider
- optional authentication fallback against a outlook exchange web service
- optional outlook exchange web service password mirroring on AD auth failure
- merging of several user account status flags (IDM/HR, CAM) into one
 keystone user.enabled attribute

The keystone-manage-extension cli provides

- a extended bootstrap command that takes care of giving the bootstrap user domain admin permissions
- a repair_assignments command to do a emergency role assignment cleanup after AD objects have been deleted that still have references to them
- a doctor command with repeatable `--ignore` support for deployment checks

The auth plugins provide:

 - Radius / SecurID authentication
 - Password authentication with optional password validation against EWS and mirroring the externally validated password to LDAP

The lifesaver middleware protects against abusive requests and rejects requests from users that have depleted their credit.

## Installation

Install the python package into the keystone (virtual) environment

    pip install git+https://github.com/sapcc/keystone-extensions.git


### The repair_assignments command

Missing users receive a grace period (default: 14 days), configurable in
`keystone.conf`:

```ini
[cc_repair_assignments]
user_tolerance_days = 14
```

The `--user-tolerance-days` command line argument overrides this setting:

```sh
keystone-manage-extension --config-file /etc/keystone/keystone.conf \
  repair_assignments --user-tolerance-days 7
```

The first observed absence is stored in the
`cc_ldap_user_absence` SQL table using Keystone's configured database connection;
Redis is not required. The command creates this table automatically if missing,
so its database user needs `CREATE` permission for the first run, plus normal
read/write permissions afterwards. No separate migration command is needed.

Tracking is cleared when a user is found again or their assignments are
successfully deleted. `--dry-run` can be used to simulate the action without making any modifications.


### The doctor command

Run the installed Keystone deployment checks with support for ignoring selected
symptoms when determining the exit status, ahead of upstream availability:

```sh
keystone-manage-extension --config-file /etc/keystone/keystone.conf doctor \
  --ignore symptom_caching_disabled \
  --ignore symptom_debug_mode_is_enabled
```

Each `--ignore` takes an exact check function name, including the `symptom_`
prefix. Ignored checks still run and print their warnings, followed by a notice
that they are ignored for the exit condition. The command exits with status 1 if
any non-ignored symptom is found, or 0 otherwise. Without `--ignore`, it behaves
like `keystone-manage doctor`.


### Identity Driver

Enable keystone's [domain specific drivers](http://docs.openstack.org/developer/keystone/configuration.html#domain-specific-drivers)
and configure one or more domains to use the **cc_ldap** driver (instead of the usual sql or ldap).

The driver extends the standard keystone LDAP driver, so all [configuration
options of the LDAP driver](http://docs.openstack.org/developer/keystone/configuration.html#configuring-the-ldap-identity-provider) also apply to the CC_AD driver.


### The cc_clearance policy check and cc_ldap group gating

This package combines two parts configured by `[cc_clearance]` in
`keystone.conf`, together with admin-domain rules in `policy.yaml`:

1. `cc_ldap` hides AD group memberships in the restricted domain (`ccadmin`)
   from uncleared users, except for groups explicitly listed in
   `uncleared_group_allowlist`.
2. `cc_clearance:recipient` checks role grants in `policy.yaml` so uncleared
   `ccadmin` users and groups in `uncleared_group_allowlist` only receive roles
   from a short policy allowlist.

#### Configure clearance

Add a `[cc_clearance]` section to `keystone.conf` and restart Keystone:

```ini
[cc_clearance]
restricted_domain_id = <ccadmin-domain-id>
clearance_group = SCI_OPENSTACK_EU-DE-1_CCADMIN-DOMAIN_USER
# Optional comma-separated list of AD groups uncleared users may keep:
uncleared_group_allowlist =
```

- `restricted_domain_id` is the immutable domain ID of `ccadmin` in the region.
- `clearance_group` is the AD group name that grants clearance in that domain.
- `uncleared_group_allowlist` is an optional comma-separated list of exact AD
  group names in `restricted_domain_id` that uncleared users may keep in
  `cc_ldap`. Defaults to empty.

In regions where `[cc_clearance]` is not configured (all three settings empty),
`cc_ldap` leaves group membership completely unchanged. If the configuration is
partial, if `clearance_group` also appears in `uncleared_group_allowlist`, or
if `cc_clearance:recipient` is enabled without `restricted_domain_id` and
`clearance_group`, both `cc_ldap` and `cc_clearance:recipient` log an error and
fail closed.

#### Gate ccadmin AD groups in cc_ldap

Global operational AD groups such as `CCADMIN_CLOUD_ADMINS` and
`CCADMIN_*_SUPPORT` are shared across regions and include admins who are not
cleared for a restricted region like `eu-de-1`. When `[cc_clearance]` is set:

- In `ccadmin`, `cc_ldap` (`list_groups_for_user`, `check_user_in_group`, and
  `list_users_in_group`) exposes all AD group memberships to users who belong
  to `clearance_group` and to `TCC_*` technical users.
- Uncleared users in `ccadmin` (including global admins in
  `CCADMIN_CLOUD_ADMINS` and non-`TCC_` technical users such as `TM3_*`) see
  only the exact AD groups listed in `uncleared_group_allowlist` (or zero
  `ccadmin` groups when `uncleared_group_allowlist` is empty). They never
  inherit roles from operational groups such as `CCADMIN_CLOUD_ADMINS` or
  `CCADMIN_*_SUPPORT`.
- Cleared admins keep all existing `CCADMIN_CLOUD_ADMINS` and
  `CCADMIN_*_SUPPORT` roles with no CAM changes. If a user later loses
  `clearance_group` membership in AD, they automatically lose non-allowlisted
  group roles once caches expire while keeping any groups in
  `uncleared_group_allowlist`.
- Other LDAP domains in the same region and regions without `[cc_clearance]`
  are unaffected.

#### Limit role grants for uncleared ccadmin recipients

`cc_clearance:recipient` checks who is getting a role:

- Users in the configured AD clearance group pass and can receive any role
  allowed by the usual Keystone rules.
- Technical users in the restricted domain whose username starts with `TCC_`
  pass without an AD clearance check. Other technical-user prefixes (such as
  `TM3_`) still need AD clearance.
- Other users in the restricted domain can receive only the roles listed in
  policy (directly, or through a group in `uncleared_group_allowlist`).
- Groups in `uncleared_group_allowlist` fail `cc_clearance:recipient` and can
  receive only the narrow roles listed in policy, because uncleared users can
  inherit roles from them through `cc_ldap`.
- Other existing groups in the restricted domain (including operational groups
  such as `CCADMIN_CLOUD_ADMINS` and `CCADMIN_*_SUPPORT`) pass because
  `cc_ldap` prevents uncleared users from ever inheriting roles from them.
- Users and groups outside the restricted domain pass `cc_clearance:recipient`.
  They must still pass the admin-domain boundary rules below.

The check uses Keystone's existing AD connection and queries only the user's
membership for `clearance_group` instead of listing every member of the group.
If recipient details are missing or ambiguous, or if a directory lookup fails,
the check returns `false`.

The clearance check follows the recipient's domain. A role given to a `ccadmin`
user or group is checked even if the target project is in another domain. The
caller must still have permission to grant the role.

#### Keep admin access in admin domains via policy.yaml

Keep the admin-domain boundary in `policy.yaml`, built from the same
`adminDomainIds` list already used by the region (for example `default` and
`<ccadmin-domain-id>`).

Reuse the existing `admin_domain_recipient` rule built from `adminDomainIds`
(do not define a duplicate `admin_domain_recipient` key). Add these rules using
the same domain IDs:

```yaml
admin_domain_user: >-
  'default':%(target.user.domain_id)s or
  '<ccadmin-domain-id>':%(target.user.domain_id)s
admin_domain_group: >-
  'default':%(target.group.domain_id)s or
  '<ccadmin-domain-id>':%(target.group.domain_id)s
admin_domain_target: >-
  'default':%(target.project.domain_id)s or
  '<ccadmin-domain-id>':%(target.project.domain_id)s or
  'default':%(target.project.id)s or
  '<ccadmin-domain-id>':%(target.project.id)s or
  'default':%(target.domain.id)s or
  '<ccadmin-domain-id>':%(target.domain.id)s
admin_domain_grant_ok: "not rule:admin_domain_target or rule:admin_domain_recipient"
admin_domain_group_membership_ok: "not rule:admin_domain_group or rule:admin_domain_user"
```

Matching `target.project.id` as well as `target.project.domain_id` catches
requests that pass an admin domain ID as `project_id` (where Keystone returns a
domain row with `is_domain=True` and `domain_id=None`).

Choose the global roles that uncleared `ccadmin` users and groups in
`uncleared_group_allowlist` may receive on ordinary projects. Require
`None:%(target.role.domain_id)s` so domain-specific roles with the same name do
not match, and block narrow roles on `blocklist_projects` (`cloud_admin`),
`Default`, and domain-level `ccadmin` targets:

```yaml
ccadmin_narrow_role_names: >-
  None:%(target.role.domain_id)s and (
    'registry_viewer':%(target.role.name)s or
    'registry_pusher':%(target.role.name)s or
    'objectstore_viewer':%(target.role.name)s or
    'objectstore_admin':%(target.role.name)s
  )
ccadmin_narrow_role_blocked_target: >-
  rule:blocklist_projects or
  'default':%(target.project.domain_id)s or
  'default':%(target.project.id)s or
  'default':%(target.domain.id)s or
  '<ccadmin-domain-id>':%(target.project.id)s or
  '<ccadmin-domain-id>':%(target.domain.id)s
ccadmin_narrow_roles: >-
  rule:ccadmin_narrow_role_names and
  not rule:ccadmin_narrow_role_blocked_target
ccadmin_recipient_ok: "rule:ccadmin_narrow_roles or cc_clearance:recipient"
```

#### Enable the rules

Install the updated package, add `[cc_clearance]` to `keystone.conf`, update
the region's policy file as below, and restart the Keystone workers. Keystone
loads the plugin automatically; no Keystone code changes are needed.

For `identity:create_grant` (which covers ordinary and inherited project and
domain grants):

```text
(<current rule>)
and rule:admin_domain_grant_ok
and rule:ccadmin_recipient_ok
```

For `identity:create_system_grant_for_user` and
`identity:create_system_grant_for_group` (do not allow `ccadmin_narrow_roles`
on system grants):

```text
(<current rule>)
and rule:admin_domain_recipient
and cc_clearance:recipient
```

For `identity:add_user_to_group` (`PUT /v3/groups/{group_id}/users/{user_id}`),
stop non-admin SQL users from being added to admin-domain SQL groups:

```text
(<current rule>)
and rule:admin_domain_group_membership_ok
```

Keep the whole current rule inside the parentheses, including the existing
`adminDomainIds` rules. `admin_domain_grant_ok` covers
`restricted_project_grant_ok` for `cloud_admin`, while
`blocklisted_role_grant_ok` is still needed so `cloud_*` roles cannot be
granted to tenant users on tenant projects. Keep `rule:admin_domain_grant_ok`
and `rule:admin_domain_recipient` outside `rule:ccadmin_recipient_ok` so a
narrow role cannot bypass the admin-domain boundary.

#### What this checks

These checks run when roles or SQL group memberships are changed through the
Keystone HTTP API, and when `cc_ldap` resolves `ccadmin` AD group memberships:

- Losing `clearance_group` membership in AD automatically drops group-based
  roles in `ccadmin` once Keystone caches expire. Direct user grants still need
  separate monitoring when AD membership changes later.
- They do not remove old direct assignments, change implied roles, or revoke
  existing tokens.
- Bootstrap (`keystone-manage bootstrap`, `keystone-manage-extension bootstrap`)
  and other direct calls to Keystone's internal managers skip API policy
  checks.


### The cc_password, cc_radius and cc_x509 auth plugins

The Converged Cloud authentication specific implementations are contained in keystone authentication plugins.

To replace the default keystone password-, external- and totp auth plugins with the cc versions, you need to override the plugin implementation in keystone.conf.

To enable the plugins, specify in keystone.conf:

    [auth]
    password = cc_password
    totp = cc_radius
    external = cc_x509

    methods = password,token,totp

The cc_password plugin offers the cc specific password mirroring logic from GLOBAL AD, via a password verification hack against the Outlook External Web Service (EWS).
If the password validation against AD fails, it will try to verify the same password against EWS.
If that succeeds, it is assumed that a GLOBAL password update has taken place and the cc AD password of the user is updated with the new password.

The plugin offers the following configuration settings:

    [cc_password]
    url = <your outlook exchange external web service url>
    secure = <a boolean that indicates if the certificate of above URL should be verified>


To use the SecurID plugin, the Radius server details need to be configures in keystone.conf as well:

    [cc_radius]
    host = <your radius host>
    port = <the port number of the radius service on the host>    
    secret = <the shared secret>

Single sign on support for Converged Cloud keystone consumers via SSO certificate is supported by the cc_x509 authentication plugin.
It supports authentication by evaluating the x509 client certificate headers (HTTP_SSL_CLIENT_VERIFY and HTTP_SSL_CLIENT_CERT)in a request and validating its content.
The request should also contain an additional HTTP_X_USER_DOMAIN_ID or HTTP_X_USER_DOMAIN_ID header to indicate what Openstack domain should be used for the user validation.    
To use the cc_x509 plugin, it needs to be configured in keystone.conf:

    [cc_x509]
    user_domain_id_header = HTTP_X_USER_DOMAIN_ID
    user_domain_name_header = HTTP_X_USER_DOMAIN_NAME
    trusted_issuer = CN=some common name,O=any corporate,C=CountryCode


### The lifesaver middleware

Introduces a concept of user punishment for requests that caused an error.

The cost of each error type (identified by a response status >= 400) can be configured.

A user starts with a configurable initial credit, that is refilled by a configurable amount in a configurable interval.

Once a subject has consumed its credit, new requests receive HTTP 429 until
credit has been refilled. Requests already admitted keep their original response.
`Retry-After` remains the configured refill interval.

`token_cost` applies to token and S3/EC2 credential failures. Missing access
keys cost 10 credits by default; ordinary API 404s still use `status_cost` and
are free by default. S3/EC2 credit is tracked by access key, not by the caller's
token or username.

The middleware is configured in keystone.conf:

    [lifesaver]
    enabled = true
    # the memcached host to use
    memcached = localhost
    # a csv list of allowlisted domains
    domain_allowlist = Default, tempest
    # a csv list of allowlisted users
    user_allowlist = admin, keystone, nova, neutron, cinder, glance, designate, barbican, dashboard, manila, swift
    # a csv list of blocklisted users
    #user_blocklist =
    # initial user credit
    initial_credit = 100
    # how often do we refill credit
    refill_seconds = 60
    # and with what amount
    refill_amount = 5
    # cost of each status
    status_cost = default:1,401:10,403:5,404:0,429:0
    # cost of token and S3/EC2 credential validation failures
    token_cost = default:1,401:10,403:5,404:10,429:0

The middleware is enabled by adding it to paste.ini:

    [filter:lifesaver]
    use = egg:keystone-extensions#lifesaver


    [pipeline:api_v3]
    # The last item in this pipeline must be service_v3 or an equivalent
    # application. It cannot be a filter.
    pipeline = healthcheck cors sizelimit http_proxy_to_wsgi osprofiler url_normalize request_id lifesaver build_auth_context token_auth json_body ec2_extension_v3 s3_extension service_v3

or via flask [ugly hardcoding](https://github.com/sapcc/keystone/blob/0cedc509def82d28737f9f7dfd105ec528060f18/keystone/server/flask/core.py#L76-L80)

The updated Keystone Flask loader adds a `pre_auth` filter after URL
normalization and before AuthContext. It handles POST `/v3/s3tokens` and
`/v3/ec2tokens` requests with an access key, checking credit before caller-token
validation and accounting for the response once. Other requests retain their
authenticated filtering. Older Keystone loaders use the default `post_auth`
filter, including S3/EC2 handling. Early rejection requires both updates;
either repository can be upgraded first.

Credit deductions use bounded Memcached CAS updates to preserve concurrent
charges. Cache failures admit requests and preserve downstream responses.
Early rejections bypass Watcher and are not included in its metrics.
