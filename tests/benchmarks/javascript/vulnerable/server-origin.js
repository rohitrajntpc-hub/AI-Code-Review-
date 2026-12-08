function relay(req) { return fetch(req.query.destination); } // EXPECT: JS-SSRF
