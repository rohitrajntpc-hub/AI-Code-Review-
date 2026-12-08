function render(req, el, show) {
  let value = "fixed";
  if (show) { value = req.query.message; }
  el.innerHTML = value; // EXPECT: JS-DOM-XSS
}
