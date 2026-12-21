from copy import deepcopy

import jsonschema
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.utils.translation import gettext_lazy as _

from .extensions import (
    EXTENDED_KEY_USAGE_VALUES,
    NS_CERT_TYPE_CA_ORDER,
    NS_CERT_TYPE_CERT_ORDER,
)

# Mirror _parse_custom_extension_value: tokens are case-insensitive, may be
# surrounded by whitespace, and the payload may span multiple lines.
ASN1_VALUE_PATTERN = (
    r"^ASN1:\s*"
    r"(?:[Uu][Tt][Ff]8|[Ii][Aa]5|[Pp][Rr][Ii][Nn][Tt][Aa][Bb][Ll][Ee]|"
    r"[Oo][Cc][Tt][Ee][Tt])"
    r"\s*:\s*(?:[Ss][Tt][Rr][Ii][Nn][Gg]|[Hh][Ee][Xx])\s*:[\s\S]*$"
)
OID_PATTERN = r"^([0-2])(\.[0-9]+)+$"

_UNSET = object()


def _extension_schema(name, value_schema):
    return {
        "title": name,
        "type": "object",
        "additionalProperties": False,
        "required": ["name", "value"],
        "properties": {
            "name": {"const": name},
            "value": value_schema,
            "critical": {"type": "boolean", "default": False},
        },
    }


def _multi_value_schema(values, description):
    return {
        "type": "array",
        "minItems": 1,
        "uniqueItems": True,
        "items": {"enum": list(values)},
        "description": description,
    }


def _ns_comment_schema():
    return _extension_schema(
        "nsComment",
        {
            "type": "string",
            "minLength": 1,
            "maxLength": 255,
            "description": (
                "The model enforces a limit of 255 UTF-8 bytes. "
                "OID 2.16.840.1.113730.1.13."
            ),
        },
    )


def _extended_key_usage_schema():
    return _extension_schema(
        "extendedKeyUsage",
        _multi_value_schema(
            EXTENDED_KEY_USAGE_VALUES,
            "OID 2.5.29.37. Legacy comma-separated values are normalized.",
        ),
    )


def _ns_cert_type_schema(values, description):
    return _extension_schema(
        "nsCertType",
        _multi_value_schema(values, description),
    )


def _custom_extension_schema():
    return {
        "title": "Custom OID",
        "type": "object",
        "additionalProperties": False,
        "required": ["oid", "value"],
        "properties": {
            "oid": {"type": "string", "pattern": OID_PATTERN},
            "value": {"type": "string", "pattern": ASN1_VALUE_PATTERN},
            "critical": {"type": "boolean", "default": False},
        },
    }


def _extensions_schema(title, item_schemas):
    return {
        "$schema": "http://json-schema.org/draft-07/schema#",
        "title": title,
        "type": "array",
        "default": [],
        "items": {"oneOf": item_schemas},
    }


DJANGO_X509_CA_EXTENSIONS_SCHEMA = _extensions_schema(
    "CA x509 extensions",
    [
        _ns_comment_schema(),
        _extended_key_usage_schema(),
        _ns_cert_type_schema(
            NS_CERT_TYPE_CA_ORDER,
            "OID 2.16.840.1.113730.1.1. All legacy values are accepted; "
            "CA-oriented values are listed first.",
        ),
        _custom_extension_schema(),
    ],
)

DJANGO_X509_CERT_EXTENSIONS_SCHEMA = _extensions_schema(
    "Certificate x509 extensions",
    [
        _ns_comment_schema(),
        _extended_key_usage_schema(),
        _ns_cert_type_schema(
            NS_CERT_TYPE_CERT_ORDER,
            "OID 2.16.840.1.113730.1.1. All legacy values are accepted; "
            "end-entity values are listed first.",
        ),
        _custom_extension_schema(),
    ],
)


def _invalid_schema_error(setting_name, error):
    return ImproperlyConfigured(
        _("Invalid %(setting)s: %(error)s") % {"setting": setting_name, "error": error}
    )


def _get_extensions_schema(setting_name, default_schema):
    configured = getattr(settings, setting_name, _UNSET)
    schema = deepcopy(default_schema if configured is _UNSET else configured)
    try:
        validator_cls = jsonschema.validators.validator_for(schema)
        validator_cls.check_schema(schema)
    except jsonschema.SchemaError as error:
        raise _invalid_schema_error(setting_name, error.message) from error
    except (AttributeError, TypeError) as error:
        raise _invalid_schema_error(setting_name, error) from error
    return schema


def get_ca_extensions_schema():
    return _get_extensions_schema(
        "DJANGO_X509_CA_EXTENSIONS_SCHEMA",
        DJANGO_X509_CA_EXTENSIONS_SCHEMA,
    )


def get_cert_extensions_schema():
    return _get_extensions_schema(
        "DJANGO_X509_CERT_EXTENSIONS_SCHEMA",
        DJANGO_X509_CERT_EXTENSIONS_SCHEMA,
    )
