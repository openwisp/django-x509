(function () {
  "use strict";

  var controlId = 0;

  function hasOwn(object, key) {
    return Object.prototype.hasOwnProperty.call(object, key);
  }

  function isPlainObject(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
  }

  function createElement(tagName, className, text) {
    var element = document.createElement(tagName);
    if (className) {
      element.className = className;
    }
    if (text !== undefined) {
      element.textContent = text;
    }
    return element;
  }

  function formatMessage(template) {
    var values = Array.prototype.slice.call(arguments, 1);
    var index = 0;
    return String(template).replace(/%s/g, function () {
      var value = values[index];
      index += 1;
      return value === undefined ? "" : String(value);
    });
  }

  function readJsonAttribute(element, attribute) {
    try {
      var parsed = JSON.parse(element.getAttribute(attribute) || "{}");
      return isPlainObject(parsed) ? parsed : {};
    } catch (error) {
      return {};
    }
  }

  function mergeConfig(base, override) {
    var result = Object.assign({}, base);
    if (!override || typeof override !== "object") {
      return result;
    }
    Object.keys(override).forEach(function (key) {
      if (key === "labels" || key === "messages" || key === "editor") {
        result[key] = Object.assign({}, base[key] || {}, override[key] || {});
      } else {
        result[key] = override[key];
      }
    });
    return result;
  }

  function defaultConfig() {
    return {
      labels: {},
      messages: {},
      editor: { supported: false, builtins: [], custom: false },
      asn1Types: [],
      valueKinds: [],
      maxPayloadLength: 0,
      reservedOids: [],
      nsCommentMaxBytes: 255,
    };
  }

  function splitValueString(value) {
    return value
      .split(",")
      .map(function (item) {
        return item.trim();
      })
      .filter(Boolean);
  }

  function utf8Length(value) {
    if (typeof TextEncoder !== "undefined") {
      return new TextEncoder().encode(value).length;
    }
    return unescape(encodeURIComponent(value)).length;
  }

  function parseAsn1Value(value) {
    if (typeof value !== "string" || !value.startsWith("ASN1:")) {
      return { ok: false };
    }
    var match = value.match(/^ASN1:([^:]*):([^:]*):([\s\S]*)$/);
    if (!match) {
      return { ok: false };
    }
    return {
      ok: true,
      type: match[1].trim().toUpperCase(),
      kind: match[2].trim().toLowerCase(),
      payload: match[3],
    };
  }

  function isPrintable(value) {
    var allowed =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZ" +
      "abcdefghijklmnopqrstuvwxyz" +
      "0123456789 '()+,-./:=?";
    return Array.from(value).every(function (character) {
      return allowed.includes(character);
    });
  }

  function isAscii(value) {
    return Array.from(value).every(function (character) {
      return character.codePointAt(0) <= 127;
    });
  }

  function arcExceeds(value, max) {
    var maxText = String(max);
    return (
      value.length > maxText.length ||
      (value.length === maxText.length && value > maxText)
    );
  }

  function normalizeOid(oid) {
    if (typeof oid !== "string" || !/^\d+(\.\d+)+$/.test(oid)) {
      return null;
    }
    var parts = oid.split(".").map(function (part) {
      return part.replace(/^0+(?=\d)/, "");
    });
    var first = parts[0];
    var second = parts[1];
    if (arcExceeds(first, 2)) {
      return null;
    }
    if (first < "2" && arcExceeds(second, 39)) {
      return null;
    }
    return parts.join(".");
  }

  function findOption(config, name) {
    var builtins = (config.editor && config.editor.builtins) || [];
    for (var index = 0; index < builtins.length; index += 1) {
      if (builtins[index].name === name) {
        return builtins[index];
      }
    }
    return null;
  }

  function cloneDefault(option) {
    if (Array.isArray(option.default)) {
      return option.default.slice();
    }
    return option.default === undefined ? "" : option.default;
  }

  function validateCustomValue(value, config) {
    var messages = config.messages;
    var errors = [];
    if (typeof value !== "string" || !value) {
      return [messages.customValueString];
    }
    if (!value.startsWith("ASN1:")) {
      return [messages.customValuePrefix];
    }
    var parsed = parseAsn1Value(value);
    if (!parsed.ok) {
      return [messages.invalidAsn1Format];
    }
    if (config.asn1Types.indexOf(parsed.type) === -1) {
      return [formatMessage(messages.unsupportedAsn1Type, parsed.type)];
    }
    var payloadLength;
    if (parsed.kind === "hex") {
      if (parsed.type !== "OCTET") {
        errors.push(messages.hexOnlyOctet);
      } else {
        var separators = [" ", ":", "-"];
        var hexCharacters = "0123456789abcdefABCDEF";
        var invalidCharacter = Array.from(parsed.payload).some(function (character) {
          return (
            !hexCharacters.includes(character) && separators.indexOf(character) === -1
          );
        });
        if (invalidCharacter) {
          errors.push(messages.invalidHex);
        } else {
          var cleaned = parsed.payload.replace(/[ :\-]/g, "");
          if (cleaned.length % 2 !== 0) {
            errors.push(messages.invalidHex);
          } else {
            payloadLength = cleaned.length / 2;
          }
        }
      }
    } else if (parsed.kind === "string") {
      if (parsed.type === "IA5" && !isAscii(parsed.payload)) {
        errors.push(messages.ia5Ascii);
      } else if (parsed.type === "PRINTABLE" && !isPrintable(parsed.payload)) {
        errors.push(messages.printableInvalid);
      } else {
        payloadLength = utf8Length(parsed.payload);
      }
    } else {
      errors.push(formatMessage(messages.unsupportedKind, parsed.kind));
    }
    if (payloadLength !== undefined && payloadLength > config.maxPayloadLength) {
      errors.push(formatMessage(messages.payloadTooLarge, config.maxPayloadLength));
    }
    return errors;
  }

  function validateBuiltinValue(extension, option, config) {
    var messages = config.messages;
    var value = extension.value;
    if (option.valueType === "array") {
      var values;
      if (Array.isArray(value)) {
        values = value;
      } else if (typeof value === "string") {
        values = splitValueString(value);
      } else {
        return [messages.valueList];
      }
      var errors = [];
      if (!values.length) {
        errors.push(formatMessage(messages.emptyMultiValue, extension.name));
      }
      var allowed = option.enum.map(function (item) {
        return String(item).toLowerCase();
      });
      var seen = {};
      values.forEach(function (item) {
        var normalized = String(item).trim();
        var key = normalized.toLowerCase();
        if (allowed.indexOf(key) === -1) {
          errors.push(
            formatMessage(messages.unsupportedValue, extension.name, normalized),
          );
        } else if (hasOwn(seen, key)) {
          errors.push(formatMessage(messages.duplicateExtension, extension.name));
        } else {
          seen[key] = true;
        }
      });
      return errors;
    }
    if (typeof value !== "string") {
      return [messages.valueString];
    }
    if (extension.name === "nsComment") {
      if (!value) {
        return [messages.nsCommentRequired];
      }
      if (utf8Length(value) > config.nsCommentMaxBytes) {
        return [messages.nsCommentTooLong];
      }
    }
    return [];
  }

  function validateExtension(extension, seenNames, seenOids, config) {
    var messages = config.messages;
    var errors = [];
    if (!isPlainObject(extension)) {
      return [messages.invalidExtension];
    }
    var hasName = hasOwn(extension, "name");
    var hasOid = hasOwn(extension, "oid");
    if (!hasName && !hasOid) {
      errors.push(messages.identifierRequired);
    }
    if (hasName && hasOid) {
      errors.push(messages.identifierBoth);
    }
    if (!hasOwn(extension, "value")) {
      errors.push(messages.valueRequired);
    }
    if (hasOwn(extension, "critical") && typeof extension.critical !== "boolean") {
      errors.push(messages.criticalBoolean);
    }
    if (hasOid) {
      var oid = normalizeOid(extension.oid);
      if (!oid) {
        errors.push(formatMessage(messages.invalidOid, extension.oid));
      } else if (config.reservedOids.indexOf(oid) !== -1) {
        errors.push(formatMessage(messages.reservedOid, oid));
      } else if (seenOids[oid]) {
        errors.push(formatMessage(messages.duplicateOid, oid));
      } else {
        seenOids[oid] = true;
      }
      if (hasOwn(extension, "value")) {
        errors = errors.concat(validateCustomValue(extension.value, config));
      }
    } else if (hasName) {
      var option = findOption(config, extension.name);
      if (!option) {
        errors.push(formatMessage(messages.unsupportedExtension, extension.name));
      } else {
        if (seenNames[extension.name]) {
          errors.push(formatMessage(messages.duplicateExtension, extension.name));
        } else {
          seenNames[extension.name] = true;
        }
        if (hasOwn(extension, "value")) {
          errors = errors.concat(validateBuiltinValue(extension, option, config));
        }
      }
    }
    return errors;
  }

  function validateExtensions(extensions, config) {
    if (!Array.isArray(extensions)) {
      return {
        globalErrors: [config.messages.jsonNotList],
        cardErrors: [],
      };
    }
    var seenNames = {};
    var seenOids = {};
    var cardErrors = extensions.map(function (extension) {
      return validateExtension(extension, seenNames, seenOids, config);
    });
    return {
      globalErrors: [],
      cardErrors: cardErrors,
    };
  }

  function normalizeExtension(extension, config) {
    if (!isPlainObject(extension)) {
      return extension;
    }
    var copy = Object.assign({}, extension);
    if (typeof copy.name === "string") {
      var option = findOption(config, copy.name);
      if (option && option.valueType === "array") {
        if (Array.isArray(copy.value)) {
          copy.value = copy.value
            .map(function (item) {
              return String(item).trim();
            })
            .filter(Boolean);
        } else if (typeof copy.value === "string") {
          copy.value = splitValueString(copy.value);
        }
      }
    }
    return copy;
  }

  function canRepresent(extension, config) {
    if (!isPlainObject(extension)) {
      return false;
    }
    if (hasOwn(extension, "oid")) {
      return (
        config.editor.custom &&
        typeof extension.oid === "string" &&
        typeof extension.value === "string"
      );
    }
    if (hasOwn(extension, "name")) {
      return Boolean(findOption(config, extension.name));
    }
    return false;
  }

  function setFallback(root, message) {
    var fallback = root.querySelector('[data-role="fallback"]');
    var raw = root.querySelector('[data-role="raw"]');
    var toolbar = root.querySelector(".x509-ext-toolbar");
    var list = root.querySelector('[data-role="list"]');
    var empty = root.querySelector('[data-role="empty"]');
    var errors = root.querySelector('[data-role="errors"]');
    if (fallback) {
      fallback.textContent = message || "";
      fallback.hidden = false;
    }
    if (raw) {
      raw.open = true;
    }
    [toolbar, list, empty, errors].forEach(function (element) {
      if (element) {
        element.hidden = true;
      }
    });
  }

  function buildField(labelText, control, helpText) {
    var wrapper = createElement("div", "x509-ext-field");
    var label = createElement("label", "x509-ext-label", labelText);
    if (control.id) {
      label.htmlFor = control.id;
    }
    wrapper.appendChild(label);
    wrapper.appendChild(control);
    if (helpText) {
      wrapper.appendChild(createElement("p", "help x509-ext-help", helpText));
    }
    return wrapper;
  }

  function buildCheckboxGroup(values, selected, onChange) {
    var group = createElement("div", "x509-ext-checkgrid");
    var knownValues = values.map(function (value) {
      return String(value).toLowerCase();
    });
    var selectedValues = selected.map(function (value) {
      return String(value).toLowerCase();
    });
    var unsupported = [];
    selected.forEach(function (value) {
      if (knownValues.indexOf(String(value).toLowerCase()) === -1) {
        unsupported.push(value);
      }
    });
    values.forEach(function (value) {
      var label = createElement("label", "x509-ext-check");
      var checkbox = createElement("input");
      checkbox.type = "checkbox";
      checkbox.value = value;
      checkbox.checked = selectedValues.indexOf(String(value).toLowerCase()) !== -1;
      checkbox.addEventListener("change", function () {
        var checked = [];
        Array.from(group.querySelectorAll('input[type="checkbox"]')).forEach(
          function (input) {
            if (input.checked) {
              checked.push(input.value);
            }
          },
        );
        onChange(checked.concat(unsupported));
      });
      label.appendChild(checkbox);
      label.appendChild(createElement("span", "", value));
      group.appendChild(label);
    });
    return group;
  }

  function buildCustomValueEditor(extension, body, config, labels, messages, sync) {
    var parsed = parseAsn1Value(extension.value);
    if (!parsed.ok) {
      var warning = createElement("p", "x509-ext-warning", labels.invalidValue);
      var rawValue = createElement("input", "vTextField");
      rawValue.type = "text";
      rawValue.id = "x509-ext-value-" + controlId;
      controlId += 1;
      if (typeof extension.value === "string") {
        rawValue.value = extension.value;
      }
      rawValue.addEventListener("input", function () {
        extension.value = rawValue.value;
        sync();
      });
      body.appendChild(warning);
      body.appendChild(buildField(labels.value, rawValue));
      return;
    }

    var typeSelect = createElement("select", "x509-ext-select");
    typeSelect.id = "x509-ext-type-" + controlId;
    controlId += 1;
    var types = config.asn1Types.slice();
    if (types.indexOf(parsed.type) === -1) {
      types.push(parsed.type);
    }
    types.forEach(function (type) {
      var option = createElement("option", "", type);
      option.value = type;
      typeSelect.appendChild(option);
    });
    typeSelect.value = parsed.type;

    var kindSelect = createElement("select", "x509-ext-select");
    kindSelect.id = "x509-ext-kind-" + controlId;
    controlId += 1;
    var kinds = config.valueKinds.slice();
    if (kinds.indexOf(parsed.kind) === -1) {
      kinds.push(parsed.kind);
    }
    kinds.forEach(function (kind) {
      var option = createElement("option", "", kind);
      option.value = kind;
      kindSelect.appendChild(option);
    });
    kindSelect.value = parsed.kind;

    var payload = createElement("textarea", "vLargeTextField");
    payload.rows = 2;
    payload.id = "x509-ext-payload-" + controlId;
    controlId += 1;
    payload.value = parsed.payload;

    var preview = createElement("code", "x509-ext-preview");
    preview.textContent = extension.value;

    function updateKindAvailability() {
      Array.from(kindSelect.options).forEach(function (option) {
        option.disabled = option.value === "hex" && typeSelect.value !== "OCTET";
      });
    }

    function updateValue() {
      extension.value =
        "ASN1:" + typeSelect.value + ":" + kindSelect.value + ":" + payload.value;
      preview.textContent = extension.value;
      sync();
    }

    typeSelect.addEventListener("change", function () {
      if (typeSelect.value !== "OCTET" && kindSelect.value === "hex") {
        kindSelect.value = "string";
      }
      updateKindAvailability();
      updateValue();
    });
    kindSelect.addEventListener("change", updateValue);
    payload.addEventListener("input", updateValue);
    updateKindAvailability();

    var fields = createElement("div", "x509-ext-grid");
    fields.appendChild(buildField(labels.asn1Type, typeSelect));
    fields.appendChild(buildField(labels.valueKind, kindSelect));
    body.appendChild(fields);
    body.appendChild(buildField(labels.payload, payload));
    var previewWrap = createElement("div", "x509-ext-field");
    previewWrap.appendChild(
      createElement("span", "x509-ext-label", labels.encodedValue),
    );
    previewWrap.appendChild(preview);
    body.appendChild(previewWrap);
  }

  function buildBuiltinValueEditor(
    extension,
    body,
    config,
    labels,
    messages,
    render,
    sync,
  ) {
    var nameSelect = createElement("select", "x509-ext-select");
    nameSelect.id = "x509-ext-name-" + controlId;
    controlId += 1;
    var builtinNames = config.editor.builtins.map(function (option) {
      return option.name;
    });
    var names = builtinNames.slice();
    if (typeof extension.name === "string" && names.indexOf(extension.name) === -1) {
      names.unshift(extension.name);
    }
    names.forEach(function (name) {
      var option = createElement(
        "option",
        "",
        builtinNames.indexOf(name) === -1
          ? name + " (" + labels.unsupportedName + ")"
          : name,
      );
      option.value = name;
      nameSelect.appendChild(option);
    });
    nameSelect.value = extension.name;
    nameSelect.addEventListener("change", function () {
      extension.name = nameSelect.value;
      var next = findOption(config, extension.name);
      extension.value = next ? cloneDefault(next) : "";
      render();
      sync();
    });
    body.appendChild(buildField(labels.name, nameSelect));

    var option = findOption(config, extension.name);
    var value = extension.value;
    if (option && option.valueType === "array") {
      var selected = Array.isArray(value)
        ? value
        : typeof value === "string"
          ? splitValueString(value)
          : [];
      body.appendChild(
        buildField(
          labels.value,
          buildCheckboxGroup(option.enum, selected, function (checked) {
            extension.value = checked;
            sync();
          }),
          labels.multipleValuesHelp,
        ),
      );
    } else {
      var valueInput = createElement("input", "vTextField");
      valueInput.type = "text";
      valueInput.id = "x509-ext-value-" + controlId;
      controlId += 1;
      valueInput.value = typeof value === "string" ? value : "";
      if (option && option.maxLength) {
        valueInput.maxLength = option.maxLength;
      }
      if (extension.name === "nsComment") {
        valueInput.placeholder = labels.nsCommentPlaceholder;
      }
      valueInput.addEventListener("input", function () {
        extension.value = valueInput.value;
        sync();
      });
      body.appendChild(buildField(labels.value, valueInput));
    }
  }

  function summaryFor(extension, labels) {
    if (!isPlainObject(extension)) {
      return labels.name;
    }
    if (hasOwn(extension, "oid")) {
      return extension.oid || labels.customBadge;
    }
    if (hasOwn(extension, "name")) {
      return extension.name || labels.name;
    }
    return labels.name;
  }

  function createActionButton(action, text, label) {
    var button = createElement("button", "x509-ext-action", text);
    button.type = "button";
    button.dataset.action = action;
    button.title = label;
    button.setAttribute("aria-label", label);
    return button;
  }

  function initWidget(root) {
    var config = mergeConfig(defaultConfig(), readJsonAttribute(root, "data-config"));
    var labels = config.labels;
    var messages = config.messages;
    var list = root.querySelector('[data-role="list"]');
    var empty = root.querySelector('[data-role="empty"]');
    var errorsBox = root.querySelector('[data-role="errors"]');
    var textarea = root.querySelector("textarea");
    if (!list || !empty || !errorsBox || !textarea) {
      return;
    }
    if (!config.editor || !config.editor.supported) {
      setFallback(root, labels.rawFallback);
      return;
    }

    var state = [];
    var rawJsonError = null;
    var hasErrors = false;

    function readInitialState() {
      var raw = textarea.value.trim();
      if (!raw) {
        return { ok: true, state: [] };
      }
      try {
        var parsed = JSON.parse(raw);
        if (!Array.isArray(parsed)) {
          return { ok: false, error: messages.jsonNotList };
        }
        return {
          ok: true,
          state: parsed.map(function (extension) {
            return normalizeExtension(extension, config);
          }),
        };
      } catch (error) {
        return { ok: false, error: messages.invalidJson };
      }
    }

    function sync() {
      if (rawJsonError) {
        return;
      }
      textarea.value = JSON.stringify(state, null, 2);
      refreshValidation();
    }

    function setVisualControlsDisabled(disabled) {
      if (disabled) {
        Array.from(list.querySelectorAll("input, select, textarea, button")).forEach(
          function (control) {
            control.disabled = true;
          },
        );
      }
      ["add-builtin", "add-custom"].forEach(function (role) {
        var button = root.querySelector('[data-role="' + role + '"]');
        if (button) {
          button.disabled = disabled;
        }
      });
    }

    function refreshValidation() {
      var result = validateExtensions(state, config);
      var globalErrors = result.globalErrors.slice();
      if (rawJsonError) {
        globalErrors.unshift(rawJsonError);
      }
      hasErrors =
        globalErrors.length > 0 ||
        result.cardErrors.some(function (errors) {
          return errors.length > 0;
        });
      errorsBox.innerHTML = "";
      if (hasErrors) {
        errorsBox.appendChild(
          createElement("p", "x509-ext-errors-title", messages.fixErrors),
        );
      }
      if (globalErrors.length) {
        var globalList = createElement("ul", "x509-ext-error-list");
        globalErrors.forEach(function (message) {
          globalList.appendChild(createElement("li", "", message));
        });
        errorsBox.appendChild(globalList);
      }
      errorsBox.hidden = !hasErrors;
      Array.from(list.children).forEach(function (card, index) {
        var cardErrors = result.cardErrors[index] || [];
        var cardErrorBox = card.querySelector(".x509-ext-card-error");
        card.classList.toggle("x509-ext-card-invalid", cardErrors.length > 0);
        cardErrorBox.innerHTML = "";
        if (cardErrors.length) {
          var cardErrorList = createElement("ul", "x509-ext-error-list");
          cardErrors.forEach(function (message) {
            cardErrorList.appendChild(createElement("li", "", message));
          });
          cardErrorBox.appendChild(cardErrorList);
        }
        cardErrorBox.hidden = cardErrors.length === 0;
      });
      setVisualControlsDisabled(rawJsonError !== null);
    }

    function buildCard(extension, index) {
      var card = createElement("div", "x509-ext-card");
      var header = createElement("div", "x509-ext-card-header");
      var title = createElement("div", "x509-ext-card-title");
      var isCustom = isPlainObject(extension) && hasOwn(extension, "oid");
      var badge = createElement(
        "span",
        "x509-ext-badge " +
          (isCustom ? "x509-ext-badge-custom" : "x509-ext-badge-builtin"),
        isCustom ? labels.customBadge : labels.builtinBadge,
      );
      var summary = createElement(
        "span",
        "x509-ext-summary",
        summaryFor(extension, labels),
      );
      title.appendChild(badge);
      title.appendChild(summary);
      var actions = createElement("div", "x509-ext-card-actions");
      var moveUp = createActionButton("up", "\u2191", labels.moveUp);
      var moveDown = createActionButton("down", "\u2193", labels.moveDown);
      var remove = createActionButton("remove", labels.remove, labels.remove);
      moveUp.disabled = index === 0;
      moveDown.disabled = index === state.length - 1;
      actions.appendChild(moveUp);
      actions.appendChild(moveDown);
      actions.appendChild(remove);
      header.appendChild(title);
      header.appendChild(actions);
      card.appendChild(header);

      var body = createElement("div", "x509-ext-card-body");
      if (!isPlainObject(extension)) {
        body.appendChild(
          createElement("p", "x509-ext-warning", messages.invalidExtension),
        );
      } else if (isCustom) {
        var oidInput = createElement("input", "vTextField");
        oidInput.type = "text";
        oidInput.id = "x509-ext-oid-" + controlId;
        controlId += 1;
        oidInput.placeholder = labels.oidPlaceholder;
        oidInput.autocomplete = "off";
        oidInput.spellcheck = false;
        if (typeof extension.oid === "string") {
          oidInput.value = extension.oid;
        }
        oidInput.addEventListener("input", function () {
          extension.oid = oidInput.value;
          summary.textContent = summaryFor(extension, labels);
          sync();
        });
        body.appendChild(buildField(labels.oid, oidInput));
        buildCustomValueEditor(extension, body, config, labels, messages, sync);
      } else if (hasOwn(extension, "name")) {
        buildBuiltinValueEditor(
          extension,
          body,
          config,
          labels,
          messages,
          render,
          sync,
        );
      } else {
        body.appendChild(
          createElement("p", "x509-ext-warning", messages.identifierRequired),
        );
      }

      if (isPlainObject(extension)) {
        var critical = createElement("div", "x509-ext-critical");
        var criticalInput = createElement("input");
        criticalInput.type = "checkbox";
        criticalInput.id = "x509-ext-critical-" + controlId;
        controlId += 1;
        criticalInput.checked = extension.critical === true;
        var criticalLabel = createElement("label", "x509-ext-check", labels.critical);
        criticalLabel.htmlFor = criticalInput.id;
        criticalInput.addEventListener("change", function () {
          if (criticalInput.checked) {
            extension.critical = true;
          } else {
            delete extension.critical;
          }
          sync();
        });
        critical.appendChild(criticalInput);
        critical.appendChild(criticalLabel);
        critical.appendChild(
          createElement("span", "help x509-ext-help", labels.criticalHelp),
        );
        body.appendChild(critical);
      }

      var errorBox = createElement("div", "x509-ext-card-error");
      errorBox.hidden = true;
      card.appendChild(body);
      card.appendChild(errorBox);
      return card;
    }

    function restoreEditor() {
      var toolbar = root.querySelector(".x509-ext-toolbar");
      var fallback = root.querySelector('[data-role="fallback"]');
      if (toolbar) {
        toolbar.hidden = false;
      }
      if (fallback) {
        fallback.hidden = true;
        fallback.textContent = "";
      }
      list.hidden = false;
    }

    function render() {
      restoreEditor();
      list.innerHTML = "";
      state.forEach(function (extension, index) {
        list.appendChild(buildCard(extension, index));
      });
      empty.hidden = state.length > 0;
      refreshValidation();
    }

    list.addEventListener("click", function (event) {
      var button = event.target.closest("button[data-action]");
      if (!button) {
        return;
      }
      var card = button.closest(".x509-ext-card");
      var index = Array.prototype.indexOf.call(list.children, card);
      if (index === -1) {
        return;
      }
      if (button.dataset.action === "remove") {
        state.splice(index, 1);
      } else if (button.dataset.action === "up" && index > 0) {
        var previous = state.splice(index, 1)[0];
        state.splice(index - 1, 0, previous);
      } else if (button.dataset.action === "down" && index < state.length - 1) {
        var next = state.splice(index, 1)[0];
        state.splice(index + 1, 0, next);
      }
      render();
      sync();
    });

    var addBuiltin = root.querySelector('[data-role="add-builtin"]');
    if (addBuiltin) {
      addBuiltin.addEventListener("click", function () {
        if (!config.editor.builtins.length) {
          return;
        }
        var option = config.editor.builtins[0];
        state.push({ name: option.name, value: cloneDefault(option) });
        render();
        sync();
      });
    }

    var addCustom = root.querySelector('[data-role="add-custom"]');
    if (addCustom) {
      if (!config.editor.custom) {
        addCustom.hidden = true;
      } else {
        addCustom.addEventListener("click", function () {
          state.push({ oid: "", value: "ASN1:UTF8:string:" });
          render();
          sync();
          var lastCard = list.lastElementChild;
          if (lastCard) {
            lastCard.querySelector("input").focus();
          }
        });
      }
    }

    textarea.addEventListener("input", function () {
      var raw = textarea.value.trim();
      if (!raw) {
        rawJsonError = null;
        state = [];
        render();
        return;
      }
      try {
        var parsed = JSON.parse(raw);
        if (!Array.isArray(parsed)) {
          rawJsonError = messages.jsonNotList;
          refreshValidation();
          return;
        }
        var normalized = parsed.map(function (extension) {
          return normalizeExtension(extension, config);
        });
        var representable = normalized.every(function (extension) {
          return canRepresent(extension, config);
        });
        if (!representable) {
          rawJsonError = labels.rawDataFallback;
          refreshValidation();
          return;
        }
        rawJsonError = null;
        state = normalized;
        render();
      } catch (error) {
        rawJsonError = messages.invalidJson;
        refreshValidation();
      }
    });

    var form = textarea.closest("form");
    if (form) {
      form.addEventListener("submit", function (event) {
        refreshValidation();
        if (hasErrors) {
          event.preventDefault();
          if (errorsBox.scrollIntoView) {
            errorsBox.scrollIntoView({ behavior: "smooth", block: "center" });
          }
        }
      });
    }

    var initial = readInitialState();
    if (!initial.ok) {
      setFallback(root, initial.error);
      return;
    }
    var representable = initial.state.every(function (extension) {
      return canRepresent(extension, config);
    });
    if (!representable) {
      setFallback(root, labels.rawDataFallback);
      return;
    }
    if (!textarea.value.trim()) {
      textarea.value = "[]";
    }
    state = initial.state;
    render();
  }

  function init() {
    document.querySelectorAll(".x509-ext-widget").forEach(initWidget);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
