function lookup(req, db) { db.query("SELECT name FROM sample WHERE name=$1", [req.query.name]); }
