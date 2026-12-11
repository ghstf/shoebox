const steps = [...document.querySelectorAll("#walkthrough-code [data-step]")];
const controls = document.querySelector("#walkthrough-controls");
const status = document.querySelector("#walkthrough-status");
const back = document.querySelector("#walkthrough-back");
const next = document.querySelector("#walkthrough-next");
const titles = ["Identify Alice", "Create the credential", "Sign and verify"];

let current = 0;

function render() {
  for (const [index, step] of steps.entries()) {
    step.hidden = index > current;
  }

  status.textContent = `Step ${current + 1} of ${steps.length} · ${titles[current]}`;
  back.setAttribute("aria-disabled", String(current === 0));
  next.setAttribute("aria-disabled", String(current === steps.length - 1));
}

function move(offset) {
  const destination = current + offset;
  if (destination < 0 || destination >= steps.length) return;

  current = destination;
  render();

  if (offset > 0) {
    const revealed = steps[current];
    revealed.firstElementChild.scrollIntoView({
      block: "nearest",
      inline: "nearest",
      behavior: "instant",
    });

    if (!window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      revealed.animate([{ opacity: 0 }, { opacity: 1 }], {
        duration: 450,
        easing: "ease-out",
      });
    }
  }
}

back.addEventListener("click", () => move(-1));
next.addEventListener("click", () => move(1));
render();
controls.hidden = false;
