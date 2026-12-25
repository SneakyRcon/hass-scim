"""Configure SCIM using Home Assistant's native integration settings."""
from __future__ import annotations

import secrets
from urllib.parse import urlsplit

import voluptuous as vol
from homeassistant import config_entries
from homeassistant.helpers import selector

from .const import DOMAIN, CONF_TOKEN, CONF_BASE_URL, CONF_ISSUER, CONF_OWNER_GROUP, CONF_ADMIN_GROUP, DEFAULT_OWNER_GROUP, DEFAULT_ADMIN_GROUP


def schema(defaults, *, reconfigure=False):
    fields = {
        vol.Required(CONF_BASE_URL, default=defaults.get(CONF_BASE_URL, "https://home-assistant.example/scim/v2")): str,
        vol.Required(CONF_TOKEN, default=defaults.get(CONF_TOKEN, secrets.token_urlsafe(48))): selector.TextSelector(selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)),
        vol.Required(CONF_OWNER_GROUP, default=defaults.get(CONF_OWNER_GROUP, DEFAULT_OWNER_GROUP)): str,
        vol.Required(CONF_ADMIN_GROUP, default=defaults.get(CONF_ADMIN_GROUP, DEFAULT_ADMIN_GROUP)): str,
    }
    if not reconfigure:
        fields[vol.Required(CONF_ISSUER, default=defaults.get(CONF_ISSUER, "https://idp.example/application/o/home-assistant/"))] = str
    return vol.Schema(fields)


def errors(data):
    try:
        url = urlsplit(data[CONF_BASE_URL])
        _ = url.port
    except ValueError:
        return {CONF_BASE_URL: "invalid_url"}
    if url.scheme != "https" or not url.netloc or url.username or url.password or url.query or url.fragment or url.path.rstrip("/") != "/scim/v2":
        return {CONF_BASE_URL: "invalid_url"}
    try:
        issuer = urlsplit(data[CONF_ISSUER])
        _ = issuer.port
    except ValueError:
        return {CONF_ISSUER: "invalid_url"}
    if issuer.scheme != "https" or not issuer.netloc or issuer.username or issuer.password or issuer.query or issuer.fragment:
        return {CONF_ISSUER: "invalid_issuer"}
    if len(data[CONF_TOKEN]) < 32 or not data[CONF_TOKEN].isascii() or any(c.isspace() for c in data[CONF_TOKEN]):
        return {CONF_TOKEN: "invalid_token"}
    if not data[CONF_OWNER_GROUP] or not data[CONF_ADMIN_GROUP] or data[CONF_OWNER_GROUP] == data[CONF_ADMIN_GROUP]:
        return {"base": "invalid_groups"}
    return {}


class SCIMConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_user(self, user_input=None):
        await self.async_set_unique_id(DOMAIN)
        self._abort_if_unique_id_configured()
        if user_input is not None:
            result = errors(user_input)
            if not result:
                return self.async_create_entry(title="SCIM Provisioning", data=user_input)
            return self.async_show_form(step_id="user", data_schema=schema(user_input), errors=result)
        return self.async_show_form(step_id="user", data_schema=schema({CONF_BASE_URL: (self.hass.config.external_url or "https://home-assistant.example").rstrip("/") + "/scim/v2"}))

    async def async_step_import(self, user_input):
        """Import once; all subsequent settings are managed by the UI."""
        await self.async_set_unique_id(DOMAIN)
        self._abort_if_unique_id_configured()
        if errors(user_input):
            return self.async_abort(reason="invalid_import")
        return self.async_create_entry(title="SCIM Provisioning", data=user_input)

    async def async_step_reconfigure(self, user_input=None):
        entry = self._get_reconfigure_entry()
        if user_input is not None:
            result = errors({**user_input, CONF_ISSUER: entry.data[CONF_ISSUER]})
            if not result:
                return self.async_update_reload_and_abort(entry, data_updates=user_input)
            return self.async_show_form(step_id="reconfigure", data_schema=schema(user_input, reconfigure=True), errors=result)
        return self.async_show_form(step_id="reconfigure", data_schema=schema(entry.data, reconfigure=True))
