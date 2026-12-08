function parseBody(req) { return new Function("item", req.body.expression); } // EXPECT: JS-EVAL
