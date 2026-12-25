"""Run inside a disposable HA 2026.12 container with scim2-server installed."""
import asyncio
import tempfile
from pathlib import Path
from homeassistant.auth import auth_manager_from_config
from homeassistant.auth.models import Credentials
from homeassistant.auth.const import GROUP_ID_ADMIN, GROUP_ID_USER
from homeassistant.core import HomeAssistant
from homeassistant.config_entries import ConfigEntries
from homeassistant.helpers.storage import Store
from homeassistant.helpers import area_registry, device_registry, entity_registry, floor_registry, label_registry, category_registry, issue_registry
from custom_components.hass_scim.ha_backend import HomeAssistantBackend, credential_subject
from custom_components.hass_scim.provisioning import DesiredUser, Plan, Provisioning
from custom_components.hass_scim.config_flow import errors

class Provider:
    type = "auth_oidc"
    id = "default"
    def async_create_credentials(self,data):
        return Credentials(self.type,self.id,data)

async def test():
    with tempfile.TemporaryDirectory() as d:
        hass=HomeAssistant(d)
        hass.config_entries=ConfigEntries(hass,{})
        await hass.config_entries.async_initialize()
        device_registry.async_setup(hass)
        for registry in (area_registry, category_registry, device_registry, entity_registry, floor_registry, issue_registry, label_registry):
            await registry.async_load(hass, load_empty=True)
        hass.auth=await auth_manager_from_config(hass,[],[])
        issuer="https://idp.example/application/o/home-assistant/"
        provider=Provider()
        hass.auth._providers[(provider.type,provider.id)]=provider
        a=await hass.auth.async_create_user("Original owner",group_ids=[GROUP_ID_ADMIN])
        await hass.auth.async_link_user(a,provider.async_create_credentials({"sub":credential_subject(issuer,"a-sub")}))
        assert a.is_owner
        native=HomeAssistantBackend(hass,issuer)
        store=Store(hass,1,"hass_scim.resources",private=True)
        p=Provisioning("x"*48,"https://ha.example/scim/v2","haos-owner","haos-admins",store,native)
        await p.load()
        await native.apply(Plan({"a-sub":DesiredUser("a-sub","Renamed owner",True,True),"b-sub":DesiredUser("b-sub","Second user",True,False)},set(),"a-sub",True))
        users=await native.users_by_subject({"a-sub","b-sub"})
        assert users['a-sub'].id==a.id and users['a-sub'].is_owner and users['a-sub'].name=='Renamed owner'
        b=users['b-sub']; assert not b.is_admin
        token=await hass.auth.async_create_refresh_token(b,"https://ha.example/")
        assert token.id in b.refresh_tokens
        await native.apply(Plan({"a-sub":DesiredUser("a-sub","Renamed owner",True,False),"b-sub":DesiredUser("b-sub","Second user",True,True)},set(),"b-sub",True))
        assert b.is_owner and not a.is_owner and not a.is_admin and b.is_admin
        assert token.id not in b.refresh_tokens
        await native.apply(Plan({"b-sub":DesiredUser("b-sub","Second user",True,True)}, {"a-sub"},"b-sub",True))
        assert not a.is_active and not a.refresh_tokens
        await native.apply(Plan({"a-sub":DesiredUser("a-sub","Reactivated",True,False),"b-sub":DesiredUser("b-sub","Second user",True,True)},set(),"b-sub",True))
        assert a.is_active and (await native.users_by_subject({"a-sub","b-sub"}))['a-sub'].id==a.id
        assert not errors({'base_url':'https://ha.example/scim/v2','oidc_issuer':issuer,'token':'x'*48,'owner_group':'haos-owner','admin_group':'haos-admins'})
        print('Native HA create, link, owner transfer, permissions, session revocation and reactivation passed.')
        await hass.async_stop(force=True)

if __name__=='__main__':
    asyncio.run(test())
