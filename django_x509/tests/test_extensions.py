import json
from copy import deepcopy

from cryptography import x509
from django.contrib import admin
from django.contrib.admin.sites import AdminSite
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.http import HttpRequest
from django.test import TestCase

from ..base.extensions import get_editor_config
from ..base.schemas import (
    DJANGO_X509_CA_EXTENSIONS_SCHEMA,
    DJANGO_X509_CERT_EXTENSIONS_SCHEMA,
    get_ca_extensions_schema,
    get_cert_extensions_schema,
)
from ..base.widgets import X509ExtensionsWidget
from . import Ca, Cert, TestX509Mixin

request = HttpRequest()


class ExtensionsSchemaTests(TestX509Mixin, TestCase):
    ns_comment_oid = x509.ObjectIdentifier("2.16.840.1.113730.1.13")
    ns_cert_type_oid = x509.ObjectIdentifier("2.16.840.1.113730.1.1")

    def test_legacy_string_values_are_canonicalized(self):
        cert = self._create_cert(
            extensions=[
                {"name": "extendedKeyUsage", "value": "clientauth, serverauth"},
                {"name": "nsCertType", "value": "CLIENT, server"},
            ]
        )
        self.assertEqual(cert.extensions[0]["value"], ["clientAuth", "serverAuth"])
        self.assertEqual(cert.extensions[1]["value"], ["client", "server"])
        eku = cert.x509.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        self.assertIn(x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH, eku.value)
        self.assertIn(x509.oid.ExtendedKeyUsageOID.SERVER_AUTH, eku.value)
        ns_cert_type = cert.x509.extensions.get_extension_for_oid(self.ns_cert_type_oid)
        self.assertEqual(ns_cert_type.value.value, b"\x03\x02\x07\xc0")

    def test_legacy_ca_string_values_are_canonicalized(self):
        ca = self._create_ca(
            extensions=[
                {"name": "extendedKeyUsage", "value": "clientauth, serverauth"},
                {"name": "nsCertType", "value": "SSLCA, EMAILCA"},
            ]
        )
        self.assertEqual(ca.extensions[0]["value"], ["clientAuth", "serverAuth"])
        self.assertEqual(ca.extensions[1]["value"], ["sslca", "emailca"])
        ns_cert_type = ca.x509.extensions.get_extension_for_oid(self.ns_cert_type_oid)
        self.assertEqual(ns_cert_type.value.value, b"\x03\x02\x07\x06")

    def test_repeated_legacy_values_remain_valid_after_save(self):
        ca = Ca(
            name="Repeated legacy values CA",
            key_length="2048",
            digest="sha256",
            extensions=[{"name": "nsCertType", "value": "client, CLIENT"}],
        )
        ca.save()
        ns_cert_type = ca.x509.extensions.get_extension_for_oid(self.ns_cert_type_oid)
        self.assertEqual(ns_cert_type.value.value, b"\x03\x02\x07\x80")
        ca.full_clean()
        self.assertEqual(ca.extensions[0]["value"], ["client"])

    def test_arrays_are_accepted_and_preserved(self):
        cert = self._create_cert(
            extensions=[
                {
                    "name": "extendedKeyUsage",
                    "value": ["clientAuth", "serverAuth"],
                },
                {"name": "nsCertType", "value": ["client"]},
            ]
        )
        self.assertEqual(cert.extensions[0]["value"], ["clientAuth", "serverAuth"])
        self.assertEqual(cert.extensions[1]["value"], ["client"])
        ns_cert_type = cert.x509.extensions.get_extension_for_oid(self.ns_cert_type_oid)
        self.assertEqual(ns_cert_type.value.value, b"\x03\x02\x07\x80")

    def test_ca_schema_accepts_extended_key_usage(self):
        ca = self._create_ca(
            extensions=[
                {"name": "extendedKeyUsage", "value": ["serverAuth"]},
            ]
        )
        eku = ca.x509.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        self.assertIn(x509.oid.ExtendedKeyUsageOID.SERVER_AUTH, eku.value)

    def test_ca_schema_accepts_legacy_end_entity_values(self):
        scenarios = [
            (["client"], b"\x03\x02\x07\x80"),
            ("client, server", b"\x03\x02\x07\xc0"),
        ]
        for value, expected in scenarios:
            with self.subTest(value=value):
                ca = self._create_ca(
                    extensions=[{"name": "nsCertType", "value": value}]
                )
                ns_cert_type = ca.x509.extensions.get_extension_for_oid(
                    self.ns_cert_type_oid
                )
                self.assertEqual(ns_cert_type.value.value, expected)

    def test_cert_schema_accepts_legacy_ca_values(self):
        scenarios = [
            (["sslca"], b"\x03\x02\x07\x04"),
            ("emailca, objca", b"\x03\x02\x07\x03"),
        ]
        for value, expected in scenarios:
            with self.subTest(value=value):
                cert = self._create_cert(
                    extensions=[{"name": "nsCertType", "value": value}]
                )
                ns_cert_type = cert.x509.extensions.get_extension_for_oid(
                    self.ns_cert_type_oid
                )
                self.assertEqual(ns_cert_type.value.value, expected)

    def test_duplicate_builtin_extensions_raise_field_errors(self):
        with self.assertRaises(ValidationError) as context:
            self._create_cert(
                extensions=[
                    {"name": "nsComment", "value": "first"},
                    {"name": "nsComment", "value": "second"},
                ]
            )
        self.assertIn("extensions", context.exception.message_dict)
        self.assertIn(
            "Duplicate extension is not allowed: nsComment",
            str(context.exception.message_dict["extensions"][0]),
        )

    def test_nscomment_rejects_values_over_255_utf8_bytes(self):
        with self.assertRaises(ValidationError) as context:
            self._create_ca(extensions=[{"name": "nsComment", "value": "è" * 128}])
        self.assertIn("extensions", context.exception.message_dict)
        self.assertIn(
            "exceeds maximum length",
            str(context.exception.message_dict["extensions"]),
        )

    def test_nscomment_uses_long_form_der_length(self):
        ca = self._create_ca(extensions=[{"name": "nsComment", "value": "a" * 128}])
        extension = ca.x509.extensions.get_extension_for_oid(self.ns_comment_oid)
        self.assertEqual(extension.value.value[:3], b"\x16\x81\x80")

    def test_nscomment_rejects_invalid_unicode(self):
        ca = Ca(
            name="Invalid unicode nsComment CA",
            key_length="2048",
            digest="sha256",
            extensions=[{"name": "nsComment", "value": "\ud800"}],
        )
        with self.assertRaises(ValidationError) as context:
            ca.full_clean()
        self.assertIn("extensions", context.exception.message_dict)
        self.assertIn(
            "nsComment value must be valid UTF-8 text.",
            str(context.exception.message_dict["extensions"]),
        )

    def test_custom_oid_is_preserved_with_permissive_schema(self):
        schema = {"type": "array", "items": {"type": "object"}}
        with self.settings(DJANGO_X509_CERT_EXTENSIONS_SCHEMA=schema):
            cert = self._create_cert(
                extensions=[
                    {
                        "oid": "1.3.6.1.4.1.55555.42",
                        "value": "ASN1:UTF8:string:custom",
                    }
                ]
            )
        extension = cert.x509.extensions.get_extension_for_oid(
            x509.ObjectIdentifier("1.3.6.1.4.1.55555.42")
        )
        self.assertEqual(extension.value.value, b"\x0c\x06custom")

    def test_permissive_custom_schema_still_validates_builtin_values(self):
        schema = {"type": "array", "items": {"type": "object"}}
        scenarios = [
            (
                {"name": "extendedKeyUsage", "value": []},
                "requires at least one valid value",
            ),
            (
                {"name": "extendedKeyUsage", "value": ["notSupported"]},
                "Unsupported extendedKeyUsage value: notSupported",
            ),
            (
                {"name": "nsCertType", "value": []},
                "requires at least one valid type",
            ),
            (
                {"name": "nsCertType", "value": ["notSupported"]},
                "Unsupported nsCertType value: notSupported",
            ),
            (
                {"name": "nsComment", "value": ""},
                "nsComment extension requires a value.",
            ),
            (
                {"name": "nsComment", "value": 7},
                "nsComment extension requires a string value.",
            ),
        ]
        with self.settings(DJANGO_X509_CERT_EXTENSIONS_SCHEMA=schema):
            for extension, expected in scenarios:
                with self.subTest(extension=extension):
                    with self.assertRaises(ValidationError) as context:
                        self._create_cert(extensions=[extension])
                    self.assertIn(expected, str(context.exception))

    def test_non_object_item_with_permissive_custom_schema(self):
        schema = {"type": "array", "items": {}}
        with self.settings(DJANGO_X509_CA_EXTENSIONS_SCHEMA=schema):
            with self.assertRaises(ValidationError) as context:
                self._create_ca(extensions=["not-an-extension"])
        self.assertIn("extensions", context.exception.message_dict)
        self.assertIn(
            "Extension format invalid",
            str(context.exception.message_dict["extensions"]),
        )

    def test_non_string_extension_name_is_a_field_error(self):
        with self.assertRaises(ValidationError) as context:
            self._create_ca(extensions=[{"name": [], "value": "valid"}])
        self.assertIn("extensions", context.exception.message_dict)
        self.assertIn(
            "Unsupported extension: []",
            str(context.exception.message_dict["extensions"]),
        )

    def test_boolean_items_schema(self):
        schema = {"type": "array", "items": True}
        with self.settings(DJANGO_X509_CA_EXTENSIONS_SCHEMA=schema):
            ca = self._create_ca(extensions=[{"name": "nsComment", "value": "valid"}])
        extension = ca.x509.extensions.get_extension_for_oid(self.ns_comment_oid)
        self.assertEqual(extension.value.value, b"\x16\x05valid")

    def test_clean_fields_honors_extensions_exclusion(self):
        ca = Ca(
            name="Test CA",
            key_length="2048",
            digest="sha256",
            extensions=[{"wrong": "wrong"}],
        )
        ca._state.adding = False
        ca.full_clean(exclude={"extensions"})
        with self.assertRaises(ValidationError):
            ca.full_clean()

    def test_string_valued_builtin_schema_preserves_string_value(self):
        schema = deepcopy(DJANGO_X509_CA_EXTENSIONS_SCHEMA)
        for branch in schema["items"]["oneOf"]:
            name_schema = branch["properties"].get("name", {})
            if name_schema.get("const") == "extendedKeyUsage":
                branch["properties"]["value"] = {
                    "type": "string",
                    "enum": ["clientAuth"],
                }
        with self.settings(DJANGO_X509_CA_EXTENSIONS_SCHEMA=schema):
            for value in ("clientAuth", "clientauth"):
                with self.subTest(value=value):
                    ca = self._create_ca(
                        extensions=[
                            {"name": "extendedKeyUsage", "value": value},
                        ]
                    )
                    self.assertEqual(ca.extensions[0]["value"], "clientAuth")
                    eku = ca.x509.extensions.get_extension_for_class(
                        x509.ExtendedKeyUsage
                    )
                    self.assertIn(x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH, eku.value)

    def test_direct_item_string_schema_preserves_string_value(self):
        schema = {
            "type": "array",
            "items": {
                "properties": {
                    "name": {"const": "extendedKeyUsage"},
                    "value": {"type": "string"},
                }
            },
        }
        with self.settings(DJANGO_X509_CA_EXTENSIONS_SCHEMA=schema):
            for value in ("clientAuth", "clientauth"):
                with self.subTest(value=value):
                    ca = self._create_ca(
                        extensions=[
                            {"name": "extendedKeyUsage", "value": value},
                        ]
                    )
                    self.assertEqual(ca.extensions[0]["value"], "clientAuth")
                    eku = ca.x509.extensions.get_extension_for_class(
                        x509.ExtendedKeyUsage
                    )
                    self.assertIn(x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH, eku.value)

    def test_invalid_schema_override_raises_improperly_configured(self):
        with self.settings(DJANGO_X509_CA_EXTENSIONS_SCHEMA={"type": "invalid"}):
            with self.assertRaises(ImproperlyConfigured):
                get_ca_extensions_schema()

    def test_valid_custom_draft_schema_is_supported(self):
        schema = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "array",
            "items": {"type": "object"},
        }
        with self.settings(DJANGO_X509_CA_EXTENSIONS_SCHEMA=schema):
            self.assertEqual(get_ca_extensions_schema(), schema)

    def test_empty_override_is_not_silently_replaced(self):
        with self.settings(DJANGO_X509_CA_EXTENSIONS_SCHEMA={}):
            self.assertEqual(get_ca_extensions_schema(), {})

    def test_schema_override_is_not_mutated(self):
        schema = deepcopy(DJANGO_X509_CA_EXTENSIONS_SCHEMA)
        schema["title"] = "Custom CA schema"
        with self.settings(DJANGO_X509_CA_EXTENSIONS_SCHEMA=schema):
            resolved = get_ca_extensions_schema()
        self.assertEqual(resolved["title"], "Custom CA schema")
        self.assertNotEqual(
            DJANGO_X509_CA_EXTENSIONS_SCHEMA["title"], "Custom CA schema"
        )

    def test_default_schema_getter_returns_copies(self):
        schema = get_cert_extensions_schema()
        schema["title"] = "mutated"
        self.assertNotEqual(get_cert_extensions_schema()["title"], "mutated")
        self.assertEqual(
            get_cert_extensions_schema()["title"],
            DJANGO_X509_CERT_EXTENSIONS_SCHEMA["title"],
        )

    def test_editor_config_for_default_schemas(self):
        ca_config = get_editor_config(DJANGO_X509_CA_EXTENSIONS_SCHEMA)
        cert_config = get_editor_config(DJANGO_X509_CERT_EXTENSIONS_SCHEMA)
        self.assertTrue(ca_config["custom"])
        self.assertTrue(cert_config["custom"])
        ca_names = [option["name"] for option in ca_config["builtins"]]
        cert_names = [option["name"] for option in cert_config["builtins"]]
        self.assertIn("extendedKeyUsage", ca_names)
        self.assertIn("extendedKeyUsage", cert_names)
        eku = next(
            option
            for option in ca_config["builtins"]
            if option["name"] == "extendedKeyUsage"
        )
        self.assertEqual(eku["valueType"], "array")
        self.assertEqual(eku["default"], ["clientAuth"])
        ca_ns_cert_type = next(
            option for option in ca_config["builtins"] if option["name"] == "nsCertType"
        )
        cert_ns_cert_type = next(
            option
            for option in cert_config["builtins"]
            if option["name"] == "nsCertType"
        )
        self.assertEqual(ca_ns_cert_type["default"], ["sslca"])
        self.assertEqual(cert_ns_cert_type["default"], ["client"])

    def test_editor_config_rejects_unsupported_schema(self):
        schemas = {
            "boolean_items": {"type": "array", "items": True},
            "missing_items": {"type": "array"},
            "boolean_name": {
                "type": "array",
                "items": {
                    "oneOf": [
                        {"properties": {"name": True, "value": {"type": "string"}}}
                    ]
                },
            },
            "boolean_value": {
                "type": "array",
                "items": {
                    "oneOf": [
                        {
                            "properties": {
                                "name": {"const": "extendedKeyUsage"},
                                "value": True,
                            }
                        }
                    ]
                },
            },
            "boolean_value_items": {
                "type": "array",
                "items": {
                    "oneOf": [
                        {
                            "properties": {
                                "name": {"const": "extendedKeyUsage"},
                                "value": {"type": "array", "items": True},
                            }
                        }
                    ]
                },
            },
        }
        for case, schema in schemas.items():
            with self.subTest(case=case):
                self.assertIsNone(get_editor_config(schema))

    def test_empty_eku_is_rejected_on_save(self):
        cases = [
            Ca(
                name="test-ca-empty-list",
                extensions=[{"name": "extendedKeyUsage", "value": []}],
            ),
            Ca(
                name="test-ca-empty-string",
                extensions=[{"name": "extendedKeyUsage", "value": ""}],
            ),
            Ca(
                name="test-ca-blank-string",
                extensions=[{"name": "extendedKeyUsage", "value": " "}],
            ),
        ]

        for ca in cases:
            with self.assertRaises(ValidationError):
                ca.save()


class ExtensionsWidgetTests(TestCase):
    def test_widget_uses_ca_schema_and_cert_schema(self):
        site = AdminSite()
        ca_admin = admin.site._registry[Ca].__class__
        cert_admin = admin.site._registry[Cert].__class__
        ca_widget = (
            ca_admin(Ca, site).get_form(request).base_fields["extensions"].widget
        )
        cert_widget = (
            cert_admin(Cert, site).get_form(request).base_fields["extensions"].widget
        )
        self.assertIsInstance(ca_widget, X509ExtensionsWidget)
        self.assertIsInstance(cert_widget, X509ExtensionsWidget)
        self.assertEqual(ca_widget.schema["title"], "CA x509 extensions")
        self.assertEqual(cert_widget.schema["title"], "Certificate x509 extensions")

    def test_widget_uses_schema_setting(self):
        schema = {"type": "array", "items": True}
        site = AdminSite()
        cert_admin = admin.site._registry[Cert].__class__
        with self.settings(DJANGO_X509_CERT_EXTENSIONS_SCHEMA=schema):
            widget = (
                cert_admin(Cert, site)
                .get_form(request)
                .base_fields["extensions"]
                .widget
            )
        self.assertEqual(widget.schema, schema)

    def test_widget_media(self):
        media = str(X509ExtensionsWidget().media)
        self.assertIn("django-x509/css/extensions-widget.css", media)
        self.assertIn("django-x509/js/extensions-widget.js", media)

    def test_widget_renders_array_values_as_json(self):
        widget = X509ExtensionsWidget()
        html = widget.render(
            "extensions",
            [{"name": "extendedKeyUsage", "value": ["clientAuth"]}],
            attrs={"id": "id_extensions"},
        )
        self.assertIn('name="extensions"', html)
        self.assertIn('id="id_extensions"', html)
        self.assertIn("clientAuth", html)
        self.assertIn('data-role="fallback"', html)

    def test_widget_context_exposes_editor_config(self):
        widget = X509ExtensionsWidget()
        context = widget.get_context("extensions", [], {"id": "id_extensions"})
        config = json.loads(context["widget"]["data_config"])
        self.assertTrue(config["editor"]["supported"])
        self.assertTrue(config["editor"]["custom"])
        self.assertIn("extendedKeyUsage", config["editor"]["builtins"][1]["name"])

    def test_widget_falls_back_to_raw_json_for_unsupported_schema(self):
        widget = X509ExtensionsWidget(schema={"type": "array", "items": True})
        context = widget.get_context("extensions", [], {"id": "id_extensions"})
        config = json.loads(context["widget"]["data_config"])
        self.assertFalse(config["editor"]["supported"])
        html = widget.render("extensions", [], attrs={"id": "id_extensions"})
        self.assertIn('data-role="fallback"', html)
        self.assertIn("Advanced: edit raw JSON", html)

    def test_widget_falls_back_to_raw_json_for_boolean_subschema(self):
        schema = {
            "type": "array",
            "items": {
                "oneOf": [{"properties": {"name": True, "value": {"type": "string"}}}]
            },
        }
        widget = X509ExtensionsWidget(schema=schema)
        context = widget.get_context("extensions", [], {"id": "id_extensions"})
        config = json.loads(context["widget"]["data_config"])
        self.assertFalse(config["editor"]["supported"])
