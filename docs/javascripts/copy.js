document.addEventListener("click", ({target}) => {
  const control = target.closest("[data-copy]");
  const value = control?.getAttribute("data-copy");
  if (!value || !navigator.clipboard) return;

  navigator.clipboard.writeText(value).then(function confirmCopy() {
    const label = control.textContent;
    control.textContent = "Copied";
    window.setTimeout(() => control.textContent = label, 1500);
  });
});
