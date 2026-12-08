function authenticate(req, jwt) { return jwt.decode(req.headers.authorization); } // EXPECT: JS-JWT
