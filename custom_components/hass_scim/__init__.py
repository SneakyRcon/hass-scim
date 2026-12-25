"""Inbound SCIM 2.0 for Home Assistant."""
from __future__ import annotations

import json
import voluptuous as vol
from aiohttp import web
from homeassistant.components.http import HomeAssistantView
from homeassistant.config_entries import ConfigEntry, SOURCE_IMPORT
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryNotReady
from homeassistant.helpers.storage import Store
from homeassistant.helpers import config_validation as cv

from .const import DOMAIN, ROOT, CONF_TOKEN, CONF_BASE_URL, CONF_ISSUER, CONF_OWNER_GROUP, CONF_ADMIN_GROUP
from .ha_backend import HomeAssistantBackend
from .provisioning import Provisioning

CONFIG_SCHEMA = vol.Schema({DOMAIN: vol.Schema({
    vol.Required(CONF_TOKEN): cv.string,
    vol.Required(CONF_BASE_URL): cv.string,
    vol.Required(CONF_ISSUER): cv.string,
    vol.Required(CONF_OWNER_GROUP): cv.string,
    vol.Required(CONF_ADMIN_GROUP): cv.string,
})}, extra=vol.ALLOW_EXTRA)


async def async_setup(hass, config):
    """Optionally import a one-time YAML setup into a native config entry."""
    if DOMAIN in config and not hass.config_entries.async_entries(DOMAIN):
        hass.async_create_task(hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_IMPORT}, data=config[DOMAIN]))
    return True


class SCIMView(HomeAssistantView):
    """SCIM authentication is separate from Home Assistant's browser auth."""
    url = ROOT + "/{path:.*}"
    name = "hass_scim:provisioning"
    requires_auth = False

    def __init__(self, hass):
        self.hass = hass

    async def serve(self, request, path):
        manager = self.hass.data.get(DOMAIN, {}).get("manager")
        if manager is None or not manager.authorized(request.headers.get("Authorization", "")):
            return web.json_response({"schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"], "status": "401", "detail": "Unauthorized"}, status=401, headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"}, content_type="application/scim+json")
        body = bytearray()
        async for chunk in request.content.iter_chunked(16384):
            body.extend(chunk)
            if len(body) > 256 * 1024:
                return web.json_response({"schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"], "status": "413", "detail": "Request too large"}, status=413, content_type="application/scim+json")
        response = await manager.handle(request.method, "/" + path, request.query, request.headers.items(), bytes(body))
        headers = dict(response.headers)
        headers["Cache-Control"] = "no-store"
        return web.Response(status=response.status, headers=headers, body=None if response.body is None else json.dumps(response.body).encode())

    get = post = put = patch = delete = serve


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    data = hass.data.setdefault(DOMAIN, {})
    manager = Provisioning(entry.data[CONF_TOKEN], entry.data[CONF_BASE_URL], entry.data[CONF_OWNER_GROUP], entry.data[CONF_ADMIN_GROUP], Store(hass, 1, DOMAIN + ".resources", private=True), HomeAssistantBackend(hass, entry.data[CONF_ISSUER]))
    try:
        await manager.load()
    except Exception as exc:
        raise ConfigEntryNotReady("Unable to load SCIM state; ensure OIDC is available") from exc
    if not data.get("view_registered"):
        hass.http.register_view(SCIMView(hass))
        data["view_registered"] = True
    data["manager"] = manager
    entry.async_on_unload(entry.add_update_listener(_reload))
    return True


async def _reload(hass, entry):
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass, entry):
    hass.data[DOMAIN].pop("manager", None)
    return True
