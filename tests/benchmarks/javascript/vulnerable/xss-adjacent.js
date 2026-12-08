function render(req, el) { el.insertAdjacentHTML("beforeend", req.body.message); } // EXPECT: JS-DOM-XSS
