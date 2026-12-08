import { execFile } from "node:child_process";
function inspect(req) { if (req.query.task === "status") execFile("app-tool", ["status"]); }
