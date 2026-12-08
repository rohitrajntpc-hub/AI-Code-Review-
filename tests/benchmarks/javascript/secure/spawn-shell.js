const { spawn } = require("node:child_process");
function run(req) { if (req.query.mode === "status") spawn("app-tool", ["status"], { shell: false }); }
