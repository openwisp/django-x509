import json

from django import forms
from django.template.loader import render_to_string
from django.utils.safestring import mark_safe
from django.utils.translation import gettext_lazy as _

from .extensions import (
    ASN1_TYPES,
    MAX_CUSTOM_EXTENSION_PAYLOAD_LEN,
    RESERVED_EXTENSION_OIDS,
    VALUE_KINDS,
    get_editor_config,
)
from .schemas import get_cert_extensions_schema


class X509ExtensionsWidget(forms.Widget):
    """
    Schema-driven editor for x509 extensions.

    The widget receives a JSON schema and exposes it to the frontend through
    ``data-schema``. The simplified editor is rendered only when the schema can
    be represented; otherwise the raw JSON editor is shown.
    """

    template_name = "admin/django_x509/extensions-widget.html"
    default_schema = None

    labels = {
        "name": _("Name"),
        "value": _("Value"),
        "oid": _("OID"),
        "critical": _("Critical"),
        "criticalHelp": _("Mark this extension as critical"),
        "remove": _("Remove"),
        "moveUp": _("Move up"),
        "moveDown": _("Move down"),
        "builtinBadge": _("builtin"),
        "customBadge": _("custom"),
        "asn1Type": _("ASN.1 type"),
        "valueKind": _("Value kind"),
        "payload": _("Payload"),
        "encodedValue": _("Encoded value"),
        "invalidValue": _("Invalid value"),
        "unsupportedName": _("unsupported"),
        "multipleValuesHelp": _("Select one or more values"),
        "nsCommentPlaceholder": _("Comment"),
        "oidPlaceholder": _("e.g. 1.3.6.1.4.1.99999.1"),
        "rawFallback": _(
            "The configured schema cannot be rendered by the simplified "
            "editor. Use the raw JSON editor below."
        ),
        "rawDataFallback": _(
            "The current value cannot be rendered by the simplified editor. "
            "Fix it in the raw JSON editor below or clear the field."
        ),
    }

    messages = {
        "jsonNotList": _("The JSON value must be a list."),
        "invalidJson": _("Invalid JSON."),
        "invalidSchema": _("Invalid schema."),
        "fixErrors": _("Fix the following errors:"),
        "invalidExtension": _("Invalid extension."),
        "identifierRequired": _("Either 'name' or 'oid' is required."),
        "identifierBoth": _("Only one of 'name' or 'oid' is allowed."),
        "valueRequired": _("The 'value' field is required."),
        "criticalBoolean": _("The 'critical' field must be a boolean."),
        "invalidOid": _("Invalid OID: %s"),
        "reservedOid": _("Reserved OID: %s"),
        "duplicateOid": _("Duplicate OID: %s"),
        "duplicateExtension": _("Duplicate extension: %s"),
        "unsupportedExtension": _("Unsupported extension: %s"),
        "unsupportedValue": _("Unsupported %s value: %s"),
        "emptyMultiValue": _("%s requires at least one value."),
        "customValueString": _("Custom OID value must be a non-empty string."),
        "customValuePrefix": _("Custom OID value must start with 'ASN1:'."),
        "invalidAsn1Format": _(
            "Invalid ASN.1 format. Expected 'ASN1:<TYPE>:<KIND>:<VALUE>'."
        ),
        "unsupportedAsn1Type": _("Unsupported ASN.1 type: %s"),
        "hexOnlyOctet": _("Hex values are only allowed for OCTET."),
        "invalidHex": _("Invalid hex value."),
        "ia5Ascii": _("IA5String must contain only ASCII characters."),
        "printableInvalid": _("PrintableString contains invalid characters."),
        "unsupportedKind": _("Unsupported value kind: %s"),
        "payloadTooLarge": _("Payload too large (max %s bytes)."),
        "valueString": _("The value must be a string."),
        "valueList": _("The value must be a list of strings."),
        "nsCommentRequired": _("nsComment requires a value."),
        "nsCommentTooLong": _("nsComment exceeds 255 bytes."),
    }

    def __init__(self, schema=None, attrs=None):
        if schema is None:
            schema = self.default_schema or get_cert_extensions_schema()
        self.schema = schema
        super().__init__(attrs)

    def format_value(self, value):
        if value in (None, ""):
            return "[]"
        if isinstance(value, str):
            return value
        return json.dumps(value)

    def get_context(self, name, value, attrs):
        context = super().get_context(name, value, attrs)
        editor = get_editor_config(self.schema) or {
            "builtins": [],
            "custom": False,
        }
        editor["supported"] = bool(editor["builtins"] or editor["custom"])
        context["widget"]["schema_json"] = json.dumps(self.schema)
        context["widget"]["data_config"] = json.dumps(
            {
                "labels": {key: str(value) for key, value in self.labels.items()},
                "messages": {key: str(value) for key, value in self.messages.items()},
                "editor": editor,
                "asn1Types": list(ASN1_TYPES),
                "valueKinds": list(VALUE_KINDS),
                "maxPayloadLength": MAX_CUSTOM_EXTENSION_PAYLOAD_LEN,
                "reservedOids": sorted(RESERVED_EXTENSION_OIDS),
                "nsCommentMaxBytes": 255,
            }
        )
        return context

    def render(self, name, value, attrs=None, renderer=None):
        context = self.get_context(name, value, attrs)
        return mark_safe(render_to_string(self.template_name, context))

    @property
    def media(self):
        return forms.Media(
            css={"all": ("django-x509/css/extensions-widget.css",)},
            js=("django-x509/js/extensions-widget.js",),
        )
