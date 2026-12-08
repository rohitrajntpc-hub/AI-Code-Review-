function lookup(req, db) { const query = "SELECT name FROM sample WHERE name=" + req.query.name; db.query(query); } // EXPECT: JS-SQL
