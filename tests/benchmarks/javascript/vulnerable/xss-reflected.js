function respond(req, res) { res.send(req.query.message); } // EXPECT: JS-REFLECTED-XSS
