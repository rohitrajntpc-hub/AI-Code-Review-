function lookup(req, collection) { collection.findOne({ name: req.body.name === "example" ? "example" : "guest" }); }
