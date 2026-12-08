function put(req) { const entries = Object.create(null); entries[req.query.key] = 1; return entries; }
