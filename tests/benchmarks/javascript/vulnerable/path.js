import fs from "node:fs";
function load(req) { return fs.readFileSync(req.query.name); } // EXPECT: JS-PATH
