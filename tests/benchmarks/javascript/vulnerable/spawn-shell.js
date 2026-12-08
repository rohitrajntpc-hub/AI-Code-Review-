const { spawn } = require("node:child_process");
function run(req) { spawn("app-tool", [req.query.mode], { shell: true }); } // EXPECT: JS-COMMAND
