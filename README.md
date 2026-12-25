# SCIM Provisioning for Home Assistant

A small custom integration accepting inbound SCIM 2.0 provisioning at `/scim/v2`. It delegates the protocol to `scim2-server` and uses Home Assistant's auth manager for user state. It complements [hass-oidc-auth](https://github.com/christiaangoossens/hass-oidc-auth), not an authentication replacement. No sidecar, external database, or container is required.

## Install

Copy `custom_components/hass_scim` into the Home Assistant configuration directory (`/config/custom_components/hass_scim` on HAOS), or add this repository as a HACS custom integration. Restart Home Assistant. Open **Settings → Devices & services → Add integration → SCIM Provisioning**. Enter the HTTPS endpoint, the exact OIDC issuer URL from the discovery document (including its trailing slash if present), a strong randomly generated bearer token, and distinct owner and administrator group names. Reconfigure the integration to rotate the token. Use the same URL and token in your SCIM provider. Restrict connectivity to your trusted IdP/network.

## Authentik

Configure `hass-oidc-auth` with a single OIDC provider first. Authentik's hashed user ID subject (`sub`) matches its default SCIM `externalId`. Do not change the OIDC subject mode or use email/username as an identifier. Keep OIDC `require_existing_user` enabled and automatic linking disabled. The integration computes the same issuer-scoped SHA-256 credential as hass-oidc-auth 1.4.0, using the supplied issuer and SCIM externalId. SCIM creates a matching OIDC credential, so a newly provisioned account can sign in without JIT registration. Existing OIDC accounts are adopted only by an exact issuer-scoped stable subject match. The issuer is fixed at creation; changing the IdP requires a deliberate migration. This trusts the SCIM bearer token to provision the configured OIDC issuer; never share it.

Create an Authentik SCIM provider with the endpoint, token and default user/group mappings, and add it as a backchannel provider to the same application. Default group names: `haos-owner` (exactly one active member) and `haos-admins` (administrators). Every other provisioned user has ordinary user permissions. HA itself supports only a single owner: transfer using one replacement membership operation before deprovisioning the owner. The first owner group may be empty until initial provisioning finishes. No additional recovery account is created. An owner transfer relies on Home Assistant's internal owner property; test compatibility before a HA upgrade.

SCIM DELETE deactivates the HA user and revokes refresh/API tokens, preserving person/entity associations and the OIDC identity for future re-provisioning. Role changes revoke sessions. System-generated users and unlinked local users are never matched. No password provisioning, bulk or nested groups. HTTP requests require the dedicated bearer token; normal HA login is unchanged. State is persisted in HA's private storage and included in its backups. The initial implementation is targeted at HA 2026.12 and should be tested on a disposable installation before production use.

## Development

`python -m pip install -r requirements-test.txt && python -m pytest -q`

Native auth-manager smoke test (requires an existing Home Assistant runtime image): run `PYTHONPATH=. python tests/native_smoke.py` inside a disposable HA environment with the manifest requirement installed. It exercises genuine HA users, credential linking, ownership transfer, role changes, session revocation and reactivation.

### Optional unattended setup

For automation, the integration also imports a one-time YAML block into an ordinary HA config entry. Once the entry is loaded, remove the YAML block (and its temporary secret, if used); later changes use the Reconfigure UI. Example:

```yaml
hass_scim:
  base_url: https://home-assistant.example/scim/v2
  oidc_issuer: https://idp.example/application/o/home-assistant/
  token: !secret scim_token
  owner_group: haos-owner
  admin_group: haos-admins
```
