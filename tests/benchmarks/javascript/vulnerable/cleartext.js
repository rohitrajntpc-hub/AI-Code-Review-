async function load() { return fetch("http://example.invalid/status"); } // EXPECT: JS-CLEARTEXT
