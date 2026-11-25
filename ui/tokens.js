document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-copy-token]");
  if (!button) return;
  const input = document.getElementById("fresh-token");
  if (!input) return;
  try {
    await navigator.clipboard.writeText(input.value);
    button.textContent = "已复制";
  } catch {
    input.focus();
    input.select();
    button.textContent = "已选中，请复制";
  }
});
