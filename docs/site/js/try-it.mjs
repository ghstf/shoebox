import {
  find_assertion_method,
  inspect_url,
  resolve,
} from "../../build/dev/javascript/shoebox_demo/shoebox_demo.mjs";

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

let active = "document";
let didDocument;

function render() {
  const view = views[active];
  label.textContent = view.label;
  referenceField.hidden = !view.run;
  reference.removeAttribute("aria-invalid");
  status.textContent = "";
  output.textContent = "";
  jsonPanel.hidden = active === "url";
  urlTable.hidden = true;

  if (!view.run) {
    output.textContent = JSON.stringify(didDocument, null, 2);
    return;
  }

  const result = view.run(didDocument.id, reference.value);
  if (result.isOk()) {
    const value = JSON.parse(result[0]);
    if (active === "url") {
      for (const cell of urlCells) {
        cell.textContent = value[cell.dataset.component] ?? "—";
      }
      urlTable.hidden = false;
    } else {
      output.textContent = JSON.stringify(value, null, 2);
    }
  } else {
    status.textContent = result[0];
    reference.setAttribute("aria-invalid", "true");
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
  render();
}

for (const button of buttons) {
  button.addEventListener("click", () => {
    active = button.dataset.action;
    for (const viewButton of buttons) {
      viewButton.setAttribute("aria-pressed", String(viewButton === button));
    }
    render();
  });
}

input.addEventListener("input", updateIdentifier);
reference.addEventListener("input", () => {
  if (views[active].run) render();
});
updateIdentifier();
input.disabled = false;
