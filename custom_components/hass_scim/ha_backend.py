"""Apply SCIM's desired state using the Home Assistant authentication manager."""
from __future__ import annotations

import hashlib

from homeassistant.auth.const import GROUP_ID_ADMIN, GROUP_ID_USER
from scim2_models import ConflictException

from .provisioning import Plan


def credential_subject(issuer: str, subject: str) -> str:
    """Use exactly the issuer-scoped identity format of hass-oidc-auth >= 1.4.0."""
    return hashlib.sha256(f"{issuer}.{subject}".encode()).hexdigest()


class HomeAssistantBackend:
    def __init__(self, hass, issuer):
        self.hass = hass
        self.issuer = issuer

    def provider(self):
        provider = next((p for p in self.hass.auth.auth_providers if p.type == "auth_oidc" and p.id == "default"), None)
        if provider is None:
            raise ConflictException(detail="Configure hass-oidc-auth before provisioning")
        return provider

    async def users_by_subject(self, subjects):
        self.provider()
        expected = {credential_subject(self.issuer, subject): subject for subject in subjects}
        records = {}
        for user in await self.hass.auth.async_get_users():
            if user.system_generated:
                continue
            for cred in user.credentials:
                if cred.auth_provider_type == "auth_oidc" and cred.auth_provider_id == "default":
                    subject = expected.get(cred.data.get("sub"))
                    if not subject:
                        continue
                    if subject in records and records[subject] is not user:
                        raise ConflictException(detail="Duplicate OIDC subject in Home Assistant")
                    records[subject] = user
        return records

    async def validate(self, plan: Plan):
        records = await self.users_by_subject(plan.users.keys() | plan.removed)
        # Ownership is a native invariant: only an explicit successor can replace the owner.
        current = await self.hass.auth.async_get_owner()
        if current is None:
            raise ConflictException(detail="Home Assistant must be onboarded first")
        if plan.owner is None:
            for subject, user in records.items():
                if user.is_owner and (subject in plan.removed or (subject in plan.users and not plan.users[subject].active)):
                    raise ConflictException(detail="Transfer ownership before deprovisioning its owner")

    async def apply(self, plan: Plan):
        await self.validate(plan)
        auth = self.hass.auth
        provider = self.provider()
        users = await self.users_by_subject(plan.users.keys() | plan.removed)
        # Never match by username/email. The trusted SCIM client supplies the same stable OIDC sub.
        for subject, desired in plan.users.items():
            if subject not in users:
                user = await auth.async_create_user(desired.name, group_ids=[GROUP_ID_USER])
                credential = provider.async_create_credentials({"sub": credential_subject(self.issuer, subject)})
                await auth.async_link_user(user, credential)
                users[subject] = user
        # The owner flag is intentionally a singular HA property, not an ordinary group.
        # HA has no owner-transfer API. Change both in the same event-loop turn, then
        # use its auth manager to persist and publish the changes.
        if plan.owner is not None:
            successor = users[plan.owner]
            current = await auth.async_get_owner()
            if current is not successor:
                if not successor.is_active:
                    await auth.async_activate_user(successor)
                successor.is_owner = True
                current.is_owner = False
                await auth.async_update_user(current)
                await auth.async_update_user(successor)
                for token in list(current.refresh_tokens.values()):
                    auth.async_remove_refresh_token(token)
        for subject, desired in plan.users.items():
            user = users[subject]
            group = GROUP_ID_ADMIN if desired.admin or user.is_owner else GROUP_ID_USER
            roles_changed = {g.id for g in user.groups} != {group}
            if user.name != desired.name or user.is_active != desired.active or roles_changed:
                await auth.async_update_user(user, name=desired.name, is_active=desired.active, group_ids=[group])
            if roles_changed:
                # Existing WebSockets must not retain old privileges after a role change.
                for token in list(user.refresh_tokens.values()):
                    auth.async_remove_refresh_token(token)
        for subject in plan.removed:
            if (user := users.get(subject)) is not None and user.is_active:
                # Retain identity and linked persons/entities, revoke all sessions and API tokens.
                await auth.async_deactivate_user(user)
