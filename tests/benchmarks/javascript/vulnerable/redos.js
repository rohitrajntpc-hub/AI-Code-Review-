function validate(req) { const pattern = /(a+)+$/; return pattern.test(req.query.name); } // EXPECT: JS-REDOS
