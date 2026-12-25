"""Exercise the actual SCIM handler against a mock HA state adapter."""
import importlib.util
import json
from pathlib import Path
import sys

import pytest
from scim2_models import ConflictException

# Protocol layer is intentionally independent of HA runtime.
module_path = Path(__file__).parents[1] / "custom_components/hass_scim/provisioning.py"
spec = importlib.util.spec_from_file_location("provisioning", module_path)
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)

BASE = "https://ha.example/scim/v2"
USER = mod.USER_SCHEMA
GROUP = mod.GROUP_SCHEMA
PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"


class Store:
    data = None
    async def async_load(self):
        return self.data
    async def async_save(self, data):
        self.data = json.loads(json.dumps(data))


class Backend:
    def __init__(self):
        self.plans = []
    async def validate(self, plan):
        pass
    async def apply(self, plan):
        self.plans.append(plan)


@pytest.fixture
def setup():
    store, backend = Store(), Backend()
    return mod.Provisioning("x" * 48, BASE, "haos-owner", "haos-admins", store, backend), store, backend


async def request(p, method, path, data=None, query=None, headers=None):
    return await p.handle(method, path, query or {}, {"Content-Type":"application/scim+json", **(headers or {})}, json.dumps(data).encode() if data is not None else b"")


async def user(p, name, sub, active=True):
    return await request(p, "POST", "/Users", {"schemas":[USER],"userName":name,"externalId":sub,"active":active,"displayName":name})


async def group(p, name, ids):
    return await request(p,"POST","/Groups",{"schemas":[GROUP], "displayName":name,"members":[{"value":i,"type":"User"} for i in ids]})


async def patch(p, path, ops):
    return await request(p,"PATCH",path,{"schemas":[PATCH],"Operations":ops})


@pytest.mark.asyncio
async def test_user_lifecycle_restart_and_filters(setup):
    p, store, backend = setup
    created = await user(p,"alice@example.com","opaque-subject")
    assert created.status == 201
    uid=created.body["id"]
    assert backend.plans[-1].users["opaque-subject"].active
    found=await request(p,"GET","/Users",query={"filter":'userName eq "alice@example.com"'})
    assert found.body["totalResults"] == 1
    disabled=await patch(p,"/Users/"+uid,[{"op":"replace","path":"active","value":False}])
    assert disabled.status in (200,204)
    assert not backend.plans[-1].users["opaque-subject"].active
    p2=mod.Provisioning("x"*48,BASE,"haos-owner","haos-admins",store,backend)
    await p2.load()
    assert (await request(p2,"GET","/Users/"+uid)).body["active"] is False
    assert (await request(p2,"DELETE","/Users/"+uid)).status == 204
    assert backend.plans[-1].removed == {"opaque-subject"}
    assert (await request(p2,"GET","/Users/"+uid)).status == 404
    assert (await user(p2,"alice-renamed","opaque-subject")).status == 201


@pytest.mark.asyncio
async def test_owner_and_admin_group_mapping(setup):
    p, _, backend = setup
    a=(await user(p,"a","sub-a")).body["id"]
    b=(await user(p,"b","sub-b")).body["id"]
    owner=await group(p,"haos-owner",[a])
    assert owner.status == 201, owner.body
    assert backend.plans[-1].owner == "sub-a"
    admin=await group(p,"haos-admins",[b])
    assert admin.status == 201
    assert backend.plans[-1].users["sub-b"].admin
    owner_path="/Groups/"+owner.body["id"]
    assert (await patch(p,owner_path,[{"op":"add","path":"members","value":[{"value":b}]}])).status == 409
    assert (await patch(p,"/Users/"+a,[{"op":"replace","path":"active","value":False}])).status == 409
    assert (await patch(p,owner_path,[{"op":"replace","path":"members","value":[{"value":b}]}])).status in (200,204)
    assert backend.plans[-1].owner == "sub-b"
    assert not backend.plans[-1].users["sub-a"].admin
    assert (await request(p,"DELETE","/Users/"+a)).status == 204
    assert (await request(p,"DELETE",owner_path)).status == 409


@pytest.mark.asyncio
async def test_reject_subject_changes_and_duplicates(setup):
    p,_,backend=setup
    a=(await user(p,"a","sub-a")).body["id"]
    count=len(backend.plans)
    assert (await user(p,"b","sub-a")).status == 409
    assert (await patch(p,"/Users/"+a,[{"op":"replace","path":"externalId","value":"different"}])).status == 400
    assert len(backend.plans)==count
    assert (await request(p,"GET","/Users/"+a)).body["externalId"]=="sub-a"
    assert (await request(p,"POST","/Users",{"schemas":[USER],"userName":"bad"})).status==400


@pytest.mark.asyncio
async def test_untrusted_group_and_capabilities(setup):
    p,_,_=setup
    assert not p.authorized("Bearer wrong")
    assert p.authorized("Bearer "+"x"*48)
    assert (await group(p,"haos-admins",["nonexistent"])).status==400
    caps=(await request(p,"GET","/ServiceProviderConfig")).body
    assert not caps["bulk"]["supported"] and not caps["changePassword"]["supported"]
    assert caps["patch"]["supported"]


@pytest.mark.asyncio
async def test_deletion_removes_group_reference(setup):
    p,_,backend=setup
    a=(await user(p,"a","sub-a")).body["id"]
    g=(await group(p,"haos-admins",[a])).body["id"]
    assert (await request(p,"DELETE","/Users/"+a)).status==204
    assert not (await request(p,"GET","/Groups/"+g)).body.get("members")
    assert backend.plans[-1].removed=={"sub-a"}
