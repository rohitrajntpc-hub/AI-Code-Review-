function load(req) { return fetch(req.query.url); } // EXPECT: JS-SSRF
