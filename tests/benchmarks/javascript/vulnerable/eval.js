function parseValue(req) { return eval(req.body.expression); } // EXPECT: JS-EVAL
