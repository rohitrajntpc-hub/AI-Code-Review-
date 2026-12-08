function authenticate(req, jwt, verificationKey) { return jwt.verify(req.headers.authorization, verificationKey, { algorithms: ["RS256"] }); }
