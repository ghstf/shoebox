import {
  find_assertion_method,
  inspect_url,
  resolve,
} from "../../build/dev/javascript/shoebox_demo/shoebox_demo.mjs";
import {
  generate as generateCredential,
  validate as validateCredential,
} from "../../build/dev/javascript/shoebox_demo/credential_demo.mjs";

function setupDemoTabs() {
  const tabs = [...document.querySelectorAll(".demo-tabs [role=tab]")];

  function selectDemo(selected) {
    for (const tab of tabs) {
      const active = tab === selected;
      tab.setAttribute("aria-selected", String(active));
      tab.tabIndex = active ? 0 : -1;
      document.getElementById(tab.getAttribute("aria-controls")).hidden = !active;
    }
  }

  for (const [index, tab] of tabs.entries()) {
    tab.addEventListener("click", () => selectDemo(tab));

    tab.addEventListener("keydown", (event) => {
      const positions = {
        ArrowLeft: (index - 1 + tabs.length) % tabs.length,
        ArrowRight: (index + 1) % tabs.length,
        Home: 0,
        End: tabs.length - 1,
      };

      const next = tabs[positions[event.key]];
      if (!next || next.disabled) return;

      event.preventDefault();
      selectDemo(next);
      next.focus();
    });
  }
}

function setupDidDemo() {
  const input = document.querySelector("#did-input");
  const reference = document.querySelector("#did-reference");
  const referenceField = document.querySelector(".did-reference");
  const controls = document.querySelector(".did-actions");
  const buttons = controls.querySelectorAll("button");

  const output = document.querySelector("#did-output");
  const jsonPanel = document.querySelector("#did-json");
  const urlTable = document.querySelector("#did-url-components");
  const urlCells = urlTable.querySelectorAll("[data-component]");
  const label = document.querySelector("#did-output-label");
  const status = document.querySelector("#did-status");

  const views = {
    document: { label: "DID document" },
    assertion: { label: "Assertion method", run: find_assertion_method },
    url: { label: "DID URL components", run: inspect_url },
  };

  let activeView = "document";
  let didDocument;

  function renderDidView() {
    const view = views[activeView];

    label.textContent = view.label;
    referenceField.hidden = !view.run;
    reference.removeAttribute("aria-invalid");
    status.textContent = "";
    output.textContent = "";
    jsonPanel.hidden = activeView === "url";
    urlTable.hidden = true;

    if (!view.run) {
      renderJson(output, didDocument);
      return;
    }

    const result = view.run(didDocument.id, reference.value);
    if (!result.isOk()) {
      status.textContent = result[0];
      reference.setAttribute("aria-invalid", "true");
      return;
    }

    const value = JSON.parse(result[0]);
    if (activeView === "url") {
      for (const cell of urlCells) {
        cell.textContent = value[cell.dataset.component] ?? "—";
      }
      urlTable.hidden = false;
    } else {
      renderJson(output, value);
    }
  }

  function updateIdentifier() {
    const identifier = input.value.trim();
    const result = identifier ? resolve(identifier) : null;

    if (!result?.isOk()) {
      didDocument = undefined;
      controls.disabled = true;
      referenceField.hidden = true;
      reference.value = "";
      reference.removeAttribute("aria-invalid");
      output.textContent = "";
      urlTable.hidden = true;
      status.textContent = result ? result[0] : "Paste an Ed25519 did:key to resolve it.";

      if (result) {
        input.setAttribute("aria-invalid", "true");
      } else {
        input.removeAttribute("aria-invalid");
      }
      return;
    }

    didDocument = JSON.parse(result[0]);
    const [assertionId] = didDocument.assertionMethod;
    reference.value = assertionId.slice(didDocument.id.length);
    controls.disabled = false;
    input.removeAttribute("aria-invalid");
    renderDidView();
  }

  for (const button of buttons) {
    button.addEventListener("click", () => {
      activeView = button.dataset.action;

      for (const viewButton of buttons) {
        viewButton.setAttribute("aria-pressed", String(viewButton === button));
      }

      renderDidView();
    });
  }

  input.addEventListener("input", updateIdentifier);
  reference.addEventListener("input", () => {
    if (views[activeView].run) renderDidView();
  });

  updateIdentifier();
  input.disabled = false;
}

function setupCredentialDemo() {
  const credentialOutput = document.querySelector("#vc-output");
  const credentialStatus = document.querySelector("#vc-status");
  const credentialForm = document.querySelector("#vc-form");
  const credentialFields = document.querySelector("#vc-fields");

  const issuerField = document.querySelector("#vc-issuer");
  const subjectField = document.querySelector("#vc-subject");
  const membershipField = document.querySelector("#vc-membership");

  function renderCredential() {
    const result = generateCredential(
      issuerField.value,
      subjectField.value,
      membershipField.value,
    );

    if (!result.isOk()) {
      credentialOutput.textContent = "";
      credentialStatus.textContent = result[0];
      return;
    }

    const raw = result[0];
    renderJson(credentialOutput, JSON.parse(raw));
    const validation = validateCredential(raw);
    credentialStatus.textContent = validation.isOk() ? "" : validation[0];
  }

  credentialForm.addEventListener("submit", (event) => {
    event.preventDefault();
    renderCredential();
  });

  renderCredential();
  credentialFields.disabled = false;
  document.querySelector("#vc-tab").disabled = false;
}

function renderJson(target, value) {
  const json = JSON.stringify(value, null, 2);
  const tokens = /("(?:\\.|[^"\\])*")(?=\s*:)|"(?:\\.|[^"\\])*"|-?\d+(?:\.\d+)?(?:e[+-]?\d+)?|\b(?:true|false|null)\b/gi;
  const highlighted = document.createDocumentFragment();
  let offset = 0;

  for (const match of json.matchAll(tokens)) {
    const [text, key] = match;
    highlighted.append(json.slice(offset, match.index));
    const span = document.createElement("span");
    span.className = key ? "json-key" : text.startsWith('"') ? "json-string" : "json-literal";
    span.textContent = text;
    highlighted.append(span);
    offset = match.index + text.length;
  }
  highlighted.append(json.slice(offset));
  target.replaceChildren(highlighted);
}

setupDemoTabs();
setupDidDemo();
setupCredentialDemo();
