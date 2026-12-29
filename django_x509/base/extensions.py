from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID

RESERVED_EXTENSION_OIDS = frozenset(
    {
        "2.16.840.1.113730.1.1",
        "2.16.840.1.113730.1.13",
        *[
            value.dotted_string
            for value in ExtensionOID.__dict__.values()
            if isinstance(value, x509.ObjectIdentifier)
        ],
    }
)

SUPPORTED_BUILTIN_NAMES = frozenset({"extendedKeyUsage", "nsCertType", "nsComment"})
MULTI_VALUE_BUILTIN_NAMES = frozenset({"extendedKeyUsage", "nsCertType"})

ASN1_TYPES = ("UTF8", "IA5", "PRINTABLE", "OCTET")
VALUE_KINDS = ("string", "hex")
MAX_CUSTOM_EXTENSION_PAYLOAD_LEN = 64 * 1024

EXTENDED_KEY_USAGE_VALUES = (
    "clientAuth",
    "serverAuth",
    "codeSigning",
    "emailProtection",
)
EXTENDED_KEY_USAGE_OIDS = {
    "clientauth": ExtendedKeyUsageOID.CLIENT_AUTH,
    "serverauth": ExtendedKeyUsageOID.SERVER_AUTH,
    "codesigning": ExtendedKeyUsageOID.CODE_SIGNING,
    "emailprotection": ExtendedKeyUsageOID.EMAIL_PROTECTION,
}

NS_CERT_TYPE_BITS = {
    "client": 0x80,
    "server": 0x40,
    "email": 0x20,
    "objsign": 0x10,
    "sslca": 0x04,
    "emailca": 0x02,
    "objca": 0x01,
}

NS_CERT_TYPE_CA_VALUES = ("sslca", "emailca", "objca")
NS_CERT_TYPE_CERT_VALUES = ("client", "server", "email", "objsign")
NS_CERT_TYPE_VALUES = tuple(NS_CERT_TYPE_BITS)
NS_CERT_TYPE_CA_ORDER = NS_CERT_TYPE_CA_VALUES + NS_CERT_TYPE_CERT_VALUES
NS_CERT_TYPE_CERT_ORDER = NS_CERT_TYPE_CERT_VALUES + NS_CERT_TYPE_CA_VALUES

_EXTENDED_KEY_USAGE_ALIASES = {
    value.lower(): value for value in EXTENDED_KEY_USAGE_VALUES
}
_NS_CERT_TYPE_ALIASES = {value.lower(): value for value in NS_CERT_TYPE_VALUES}


def get_extension_values(value):
    """Return comma-separated or list-based extension values as strings."""
    if isinstance(value, str):
        values = value.split(",")
    elif isinstance(value, (list, tuple)):
        values = value
    else:
        return []
    return [str(item).strip() for item in values if str(item).strip()]


def canonicalize_extension_values(name, value, value_type=None):
    """Normalize legacy case-insensitive values to their canonical form."""
    if name == "extendedKeyUsage":
        aliases = _EXTENDED_KEY_USAGE_ALIASES
    elif name == "nsCertType":
        aliases = _NS_CERT_TYPE_ALIASES
    else:
        return value
    canonical = list(
        dict.fromkeys(
            aliases.get(item.lower(), item) for item in get_extension_values(value)
        )
    )
    if value_type == "string" and isinstance(value, str):
        return ", ".join(canonical)
    return canonical


def get_builtin_value_type(schema, name):
    """Return the value type required for a builtin by the configured schema."""
    items = schema.get("items") if isinstance(schema, dict) else None
    if not isinstance(items, dict):
        return None
    branches = items.get("oneOf")
    if branches is None:
        branches = [items]
    elif not isinstance(branches, list):
        return None
    for branch in branches:
        properties = branch.get("properties") if isinstance(branch, dict) else None
        if not isinstance(properties, dict):
            continue
        name_schema = properties.get("name")
        value_schema = properties.get("value")
        if not isinstance(name_schema, dict) or not isinstance(value_schema, dict):
            continue
        if name_schema.get("const") != name:
            continue
        value_type = value_schema.get("type")
        if value_type in ("string", "array"):
            return value_type
    return None


def get_editor_config(schema):
    """
    Extract the metadata needed by the visual editor from a JSON schema.

    Returns ``None`` when the schema cannot be represented by the simplified
    editor, so callers can fall back to the raw JSON editor.
    """
    items = schema.get("items") if isinstance(schema, dict) else None
    branches = items.get("oneOf") if isinstance(items, dict) else None
    if not isinstance(branches, list):
        return None
    builtins = []
    custom = False
    for branch in branches:
        properties = branch.get("properties") if isinstance(branch, dict) else None
        if not isinstance(properties, dict):
            return None
        name_schema = properties.get("name", {})
        value_schema = properties.get("value", {})
        if not isinstance(name_schema, dict) or not isinstance(value_schema, dict):
            return None
        name = name_schema.get("const")
        if name:
            if name not in SUPPORTED_BUILTIN_NAMES:
                return None
            if value_schema.get("type") == "array":
                items_schema = value_schema.get("items") or {}
                if not isinstance(items_schema, dict):
                    return None
                enum = items_schema.get("enum")
                if not isinstance(enum, list) or not enum:
                    return None
                builtins.append(
                    {
                        "name": name,
                        "valueType": "array",
                        "enum": list(enum),
                        "default": [enum[0]],
                    }
                )
            elif value_schema.get("type") == "string":
                builtins.append(
                    {
                        "name": name,
                        "valueType": "string",
                        "maxLength": value_schema.get("maxLength"),
                        "default": "",
                    }
                )
            else:
                return None
        elif "oid" in properties and value_schema.get("type") == "string":
            custom = True
        else:
            return None
    if not builtins and not custom:
        return None
    return {"builtins": builtins, "custom": custom}
