function render(req, el, show) {
  let value = "fixed";
  if (show) { value = req.query.message; }
  el.textContent = value;
}
