import { exec as run } from "node:child_process";
function inspect(req) { run(req.query.task); } // EXPECT: JS-COMMAND
