document.addEventListener("click", (event) => {
  const button = event.target.closest("[data-copy]");
  if (!button) return;
  const text = button.getAttribute("data-copy");
  if (!text || !navigator.clipboard) return;
  navigator.clipboard.writeText(text).then(() => {
    const prev = button.textContent;
    button.textContent = "Copied";
    window.setTimeout(() => {
      button.textContent = prev;
    }, 1500);
  });
});
