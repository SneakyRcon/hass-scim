"""SCIM protocol handling and deterministic identity/role reconciliation."""
from __future__ import annotations

import asyncio
import hmac
import uuid
from dataclasses import dataclass
from typing import Any

from scim2_models import ConflictException, Group, InvalidValueException, SCIMException, ScimProvider, User
from scim2_server.handler import AsyncScimHandler
from scim2_server.memory import AsyncInMemoryStorage, InMemoryStorage
from scim2_server.requests import ScimRequest
from scim2_server.service import ScimService
from scim2_server.utils import load_default_provider

USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
MUTATIONS = {"POST", "PUT", "PATCH", "DELETE"}


class Storage(InMemoryStorage):
    """Use ETags which do not repeat after a restart."""

    def next_version(self) -> str:
        return f'W/"{uuid.uuid4().hex}"'


@dataclass(frozen=True)
class DesiredUser:
    subject: str
    name: str
    active: bool
    admin: bool


@dataclass(frozen=True)
class Plan:
    users: dict[str, DesiredUser]
    removed: set[str]
    owner: str | None
    owner_managed: bool


def make_plan(before: list, after: list, owner_group: str, admin_group: str, owner_managed: bool) -> Plan:
    """Validate relationships before any Home Assistant account is changed."""
    old = {r.id: r for r in before if isinstance(r, User)}
    users = {r.id: r for r in after if isinstance(r, User)}
    subjects = set()
    for key, user in users.items():
        subject = user.external_id
        if not isinstance(subject, str) or not subject or len(subject) > 1024:
            raise InvalidValueException(detail="externalId must be the immutable OIDC subject")
        if subject in subjects:
            raise ConflictException(detail="Duplicate externalId")
        if key in old and old[key].external_id != subject:
            raise InvalidValueException(detail="externalId is immutable")
        if user.password is not None:
            raise InvalidValueException(detail="Local passwords are not supported")
        subjects.add(subject)
    groups: dict[str, set[str]] = {}
    for group in after:
        if not isinstance(group, Group):
            continue
        # Duplicate group names would otherwise make role mappings ambiguous.
        name = group.display_name
        if name in groups:
            raise ConflictException(detail="Duplicate group displayName")
        members = set()
        for member in group.members or []:
            if member.value not in users or (member.type is not None and str(getattr(member.type, "value", member.type)).lower() != "user"):
                raise InvalidValueException(detail="Only provisioned user members are supported")
            members.add(member.value)
        groups[name] = members
    owners = groups.get(owner_group, set())
    if len(owners) > 1:
        raise ConflictException(detail="Home Assistant supports exactly one owner; replace the membership in one request")
    if owners:
        owner_id = next(iter(owners))
        if users[owner_id].active is False:
            raise ConflictException(detail="Transfer ownership before deactivating its owner")
        owner = users[owner_id].external_id
    else:
        if owner_managed:
            raise ConflictException(detail="Transfer ownership before removing the last owner")
        owner = None
    admins = groups.get(admin_group, set())
    desired = {
        user.external_id: DesiredUser(
            subject=user.external_id,
            name=user.display_name or (user.name.formatted if user.name else None) or user.user_name,
            active=user.active is not False,
            admin=key in admins or key in owners,
        )
        for key, user in users.items()
    }
    removed = {user.external_id for key, user in old.items() if key not in users} - subjects
    return Plan(desired, removed, owner, owner_managed or owner is not None)


class Provisioning:
    """Serialize SCIM writes; use HA storage rather than another database."""

    def __init__(self, token, base_url, owner_group, admin_group, store, backend):
        self.token = token
        self.base_url = base_url.rstrip("/")
        self.owner_group = owner_group
        self.admin_group = admin_group
        self.store = store
        self.backend = backend
        self.lock = asyncio.Lock()
        self.memory = Storage()
        self.owner_managed = False
        self.pending_removed: set[str] = set()
        config = load_default_provider().config.model_copy(deep=True)
        config.bulk.supported = False
        config.change_password.supported = False
        provider = ScimProvider(models=[User, Group], config=config)
        self.service = ScimService(provider, secret=token)
        self.handler = AsyncScimHandler(self.service, AsyncInMemoryStorage(self.memory))

    def authorized(self, header: str) -> bool:
        return hmac.compare_digest(header.encode(), f"Bearer {self.token}".encode())

    def snapshot(self):
        return [r.model_copy(deep=True) for r in self.memory.resources]

    async def load(self):
        state = await self.store.async_load() or {}
        resources = []
        for data in state.get("resources", []):
            model = User if USER_SCHEMA in data.get("schemas", []) else Group
            resources.append(model.model_validate(data))
        self.memory.resources = resources
        self.owner_managed = state.get("owner_managed", False)
        self.pending_removed = set(state.get("pending_removed", []))
        if resources or self.pending_removed:
            plan = make_plan([], resources, self.owner_group, self.admin_group, self.owner_managed)
            plan = Plan(plan.users, self.pending_removed - plan.users.keys(), plan.owner, plan.owner_managed)
            await self.backend.apply(plan)
            self.pending_removed.clear()
            self.owner_managed = plan.owner_managed
            await self.save()

    async def save(self):
        await self.store.async_save({
            "resources": [r.model_dump(mode="json", by_alias=True, exclude_none=True) for r in self.memory.resources],
            "owner_managed": self.owner_managed,
            "pending_removed": sorted(self.pending_removed),
        })

    async def handle(self, method, path, query, headers, body):
        """Use the SCIM library for validation, filters, PATCH and response formatting."""
        async with self.lock:
            original = self.snapshot()
            owner_managed = self.owner_managed
            pending = set(self.pending_removed)
            committed = False
            try:
                request = ScimRequest(method, self.base_url, path, query, headers, body)
                result = await self.handler.handle(request)
                # POST .search is a read operation; comparison detects actual writes.
                if method in MUTATIONS and original != self.memory.resources:
                    # Remove references to deleted users from groups, as SCIM requires.
                    ids = {r.id for r in self.memory.resources if isinstance(r, User)}
                    deleted = {r.id for r in original if isinstance(r, User)} - ids
                    if deleted:
                        for group in self.memory.resources:
                            if isinstance(group, Group) and any(m.value in deleted for m in group.members or []):
                                group.members = [m for m in group.members or [] if m.value not in deleted]
                                if group.meta:
                                    group.meta.version = self.memory.next_version()
                                    group.meta.last_modified = self.memory.clock()
                        self.memory.resources = self.snapshot()
                    plan = make_plan(original, self.memory.resources, self.owner_group, self.admin_group, self.owner_managed)
                    await self.backend.validate(plan)
                    # Persist the desired state before applying it, so restart can finish it.
                    self.owner_managed = plan.owner_managed
                    self.pending_removed = plan.removed | pending
                    await self.save()
                    committed = True
                    await self.backend.apply(Plan(plan.users, self.pending_removed - plan.users.keys(), plan.owner, plan.owner_managed))
                    self.pending_removed.clear()
                    await self.save()
                return result
            except Exception as error:
                if not committed:
                    self.memory.resources = original
                    self.owner_managed = owner_managed
                    self.pending_removed = pending
                if isinstance(error, SCIMException) and not committed:
                    return self.service.error_response(error)
                raise
