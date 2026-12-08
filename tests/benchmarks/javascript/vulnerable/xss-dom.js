const text = new URLSearchParams(location.search).get("name"); document.body.innerHTML = text; // EXPECT: JS-DOM-XSS
