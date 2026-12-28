const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const { JSDOM } = require("jsdom");

const WIDGET_SCRIPT = fs.readFileSync(
  path.join(__dirname, "../../django_x509/static/django-x509/js/extensions-widget.js"),
  "utf8",
);

const WIDGET_HTML = `
  <div class="x509-ext-widget">
    <div class="x509-ext-toolbar">
      <div class="x509-ext-toolbar-text">
        <span class="x509-ext-title">x509 extensions</span>
        <p class="help x509-ext-hint">
          Add the x509 extensions to the certificate or CA.
        </p>
      </div>
      <div class="x509-ext-actions">
        <button type="button" class="x509-ext-button" data-role="add-builtin">
          Add built-in
        </button>
        <button type="button" class="x509-ext-button" data-role="add-custom">
          Add custom
        </button>
      </div>
    </div>
    <p class="help x509-ext-fallback" data-role="fallback" hidden></p>
    <div class="x509-ext-list" data-role="list"></div>
    <div class="x509-ext-empty" data-role="empty">
      No extensions configured.
    </div>
    <div class="x509-ext-errors" data-role="errors" hidden></div>
    <details class="x509-ext-json" data-role="raw">
      <summary>Advanced: edit raw JSON</summary>
      <div class="x509-ext-json-body">
        <textarea name="extensions" id="id_extensions" rows="6"></textarea>
      </div>
    </details>
  </div>
`;

const CONFIG = {
  labels: {
    name: "Name",
    value: "Value",
    oid: "OID",
    critical: "Critical",
    criticalHelp: "Mark this extension as critical",
    remove: "Remove",
    moveUp: "Move up",
    moveDown: "Move down",
    builtinBadge: "builtin",
    customBadge: "custom",
    asn1Type: "ASN.1 type",
    valueKind: "Value kind",
    payload: "Payload",
    encodedValue: "Encoded value",
    invalidValue: "Invalid value",
    unsupportedName: "unsupported",
    multipleValuesHelp: "Select one or more values",
    nsCommentPlaceholder: "Comment",
    oidPlaceholder: "e.g. 1.3.6.1.4.1.99999.1",
    rawFallback:
      "The configured schema cannot be rendered by the simplified editor. Use the raw JSON editor below.",
    rawDataFallback:
      "The current value cannot be rendered by the simplified editor. Fix it in the raw JSON editor below or clear the field.",
  },
  messages: {
    jsonNotList: "The JSON value must be a list.",
    invalidJson: "Invalid JSON.",
    invalidSchema: "Invalid schema.",
    fixErrors: "Fix the following errors:",
    invalidExtension: "Invalid extension.",
    identifierRequired: "Either 'name' or 'oid' is required.",
    identifierBoth: "Only one of 'name' or 'oid' is allowed.",
    valueRequired: "The 'value' field is required.",
    criticalBoolean: "The 'critical' field must be a boolean.",
    invalidOid: "Invalid OID: %s",
    reservedOid: "Reserved OID: %s",
    duplicateOid: "Duplicate OID: %s",
    duplicateExtension: "Duplicate extension: %s",
    unsupportedExtension: "Unsupported extension: %s",
    unsupportedValue: "Unsupported %s value: %s",
    emptyMultiValue: "%s requires at least one value.",
    customValueString: "Custom OID value must be a non-empty string.",
    customValuePrefix: "Custom OID value must start with 'ASN1:'.",
    invalidAsn1Format: "Invalid ASN.1 format. Expected 'ASN1:<TYPE>:<KIND>:<VALUE>'.",
    unsupportedAsn1Type: "Unsupported ASN.1 type: %s",
    hexOnlyOctet: "Hex values are only allowed for OCTET.",
    invalidHex: "Invalid hex value.",
    ia5Ascii: "IA5String must contain only ASCII characters.",
    printableInvalid: "PrintableString contains invalid characters.",
    unsupportedKind: "Unsupported value kind: %s",
    payloadTooLarge: "Payload too large (max %s bytes).",
    valueString: "The value must be a string.",
    valueList: "The value must be a list of strings.",
    nsCommentRequired: "nsComment requires a value.",
    nsCommentTooLong: "nsComment exceeds 255 bytes.",
  },
  editor: {
    supported: true,
    builtins: [
      {
        name: "nsComment",
        valueType: "string",
        maxLength: 255,
        default: "",
      },
      {
        name: "extendedKeyUsage",
        valueType: "array",
        enum: ["clientAuth", "serverAuth", "codeSigning", "emailProtection"],
        default: ["clientAuth"],
      },
      {
        name: "nsCertType",
        valueType: "array",
        enum: ["sslca", "emailca", "objca", "client", "server", "email", "objsign"],
        default: ["sslca"],
      },
    ],
    custom: true,
  },
  asn1Types: ["UTF8", "IA5", "PRINTABLE", "OCTET"],
  valueKinds: ["string", "hex"],
  maxPayloadLength: 64 * 1024,
  reservedOids: ["2.5.29.37", "2.16.840.1.113730.1.1", "2.16.840.1.113730.1.13"],
  nsCommentMaxBytes: 255,
};

function waitForDomReady(document) {
  if (document.readyState !== "loading") {
    return Promise.resolve();
  }
  return new Promise((resolve) =>
    document.addEventListener("DOMContentLoaded", resolve, { once: true }),
  );
}

async function createWidget(t, value) {
  const dom = new JSDOM("<!doctype html><html><body></body></html>", {
    runScripts: "outside-only",
    url: "http://localhost/",
  });
  t.after(() => dom.window.close());
  const { document } = dom.window;
  document.body.innerHTML = WIDGET_HTML;
  const root = document.querySelector(".x509-ext-widget");
  root.setAttribute("data-config", JSON.stringify(CONFIG));
  const textarea = root.querySelector("textarea");
  textarea.value = typeof value === "string" ? value : JSON.stringify(value);
  await waitForDomReady(document);
  dom.window.eval(WIDGET_SCRIPT);
  return { dom, document, root, textarea };
}

function fire(element, type) {
  element.dispatchEvent(
    new element.ownerDocument.defaultView.Event(type, { bubbles: true }),
  );
}

test("distinct large OIDs are accepted without false duplicates", async (t) => {
  const first = "1.3.6.1.4.1.55555.9007199254740992";
  const second = "1.3.6.1.4.1.55555.9007199254740993";
  const widget = await createWidget(t, [
    { oid: first, value: "ASN1:UTF8:string:first" },
    { oid: second, value: "ASN1:UTF8:string:second" },
  ]);
  const errors = widget.root.querySelector('[data-role="errors"]');
  const cards = widget.root.querySelectorAll(".x509-ext-card");

  assert.equal(cards.length, 2);
  assert.equal(errors.hidden, true);
  assert.doesNotMatch(errors.textContent, /Duplicate OID/);
  const stored = JSON.parse(widget.textarea.value);
  assert.deepEqual(
    stored.map((extension) => extension.oid),
    [first, second],
  );
  cards.forEach((card) =>
    assert.equal(card.classList.contains("x509-ext-card-invalid"), false),
  );
});

test("invalid raw JSON draft is preserved while visual controls are disabled", async (t) => {
  const widget = await createWidget(t, [{ name: "nsComment", value: "initial" }]);
  const errors = widget.root.querySelector('[data-role="errors"]');
  const visualInput = widget.root.querySelector(".x509-ext-card input.vTextField");
  const addBuiltin = widget.root.querySelector('[data-role="add-builtin"]');
  const addCustom = widget.root.querySelector('[data-role="add-custom"]');
  const rawDraft = '[{"name": "nsComment", "value": "draft"';

  widget.textarea.value = rawDraft;
  fire(widget.textarea, "input");

  assert.equal(errors.hidden, false);
  assert.match(errors.textContent, /Invalid JSON\./);
  assert.equal(visualInput.disabled, true);
  assert.equal(addBuiltin.disabled, true);
  assert.equal(addCustom.disabled, true);

  visualInput.value = "edited while raw JSON is invalid";
  fire(visualInput, "input");

  assert.equal(widget.textarea.value, rawDraft);
  assert.equal(errors.hidden, false);
  assert.match(errors.textContent, /Invalid JSON\./);
  assert.equal(visualInput.disabled, true);
});

test("recovery from initial raw fallback restores editing and boundary buttons", async (t) => {
  const widget = await createWidget(t, [
    { name: "unsupportedExtension", value: "draft" },
  ]);
  const fallback = widget.root.querySelector('[data-role="fallback"]');
  const toolbar = widget.root.querySelector(".x509-ext-toolbar");
  const list = widget.root.querySelector('[data-role="list"]');
  const empty = widget.root.querySelector('[data-role="empty"]');

  assert.equal(fallback.hidden, false);
  assert.match(fallback.textContent, /cannot be rendered/);
  assert.equal(toolbar.hidden, true);
  assert.equal(list.hidden, true);
  assert.equal(empty.hidden, true);

  widget.textarea.value = JSON.stringify([
    { name: "extendedKeyUsage", value: ["clientAuth"] },
    { name: "nsComment", value: "recovered" },
  ]);
  fire(widget.textarea, "input");

  assert.equal(fallback.hidden, true);
  assert.equal(fallback.textContent, "");
  assert.equal(toolbar.hidden, false);
  assert.equal(list.hidden, false);
  assert.equal(empty.hidden, true);
  const cards = list.querySelectorAll(".x509-ext-card");
  assert.equal(cards.length, 2);
  const firstUp = cards[0].querySelector('button[data-action="up"]');
  const firstDown = cards[0].querySelector('button[data-action="down"]');
  const secondUp = cards[1].querySelector('button[data-action="up"]');
  const secondDown = cards[1].querySelector('button[data-action="down"]');
  assert.equal(firstUp.disabled, true);
  assert.equal(firstDown.disabled, false);
  assert.equal(secondUp.disabled, false);
  assert.equal(secondDown.disabled, true);

  const commentInput = cards[1].querySelector("input.vTextField");
  assert.equal(commentInput.disabled, false);
  assert.equal(widget.root.querySelector('[data-role="add-builtin"]').disabled, false);
  commentInput.value = "edited";
  fire(commentInput, "input");
  const stored = JSON.parse(widget.textarea.value);
  assert.equal(stored[1].value, "edited");
  assert.equal(firstUp.disabled, true);
  assert.equal(secondDown.disabled, true);
});

test("selecting an nsCertType checkbox preserves unsupported raw values", async (t) => {
  const widget = await createWidget(t, [{ name: "nsCertType", value: ["client"] }]);
  const errors = widget.root.querySelector('[data-role="errors"]');

  widget.textarea.value = JSON.stringify([
    { name: "nsCertType", value: ["client", "bogus"] },
  ]);
  fire(widget.textarea, "input");

  assert.equal(errors.hidden, false);
  let card = widget.root.querySelector(".x509-ext-card");
  let cardErrors = card.querySelector(".x509-ext-card-error");
  assert.equal(cardErrors.hidden, false);
  assert.match(cardErrors.textContent, /Unsupported nsCertType value: bogus/);
  const client = card.querySelector(
    '.x509-ext-checkgrid input[type="checkbox"][value="client"]',
  );
  const server = card.querySelector(
    '.x509-ext-checkgrid input[type="checkbox"][value="server"]',
  );
  assert.equal(client.checked, true);
  assert.equal(server.checked, false);

  server.checked = true;
  fire(server, "change");

  const stored = JSON.parse(widget.textarea.value);
  assert.deepEqual(stored[0].value, ["client", "server", "bogus"]);
  card = widget.root.querySelector(".x509-ext-card");
  cardErrors = card.querySelector(".x509-ext-card-error");
  assert.equal(cardErrors.hidden, false);
  assert.match(cardErrors.textContent, /Unsupported nsCertType value: bogus/);
});
