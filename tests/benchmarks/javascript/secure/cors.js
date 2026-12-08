import cors from "cors";
const middleware = cors({ credentials: true, origin: ["https://example.invalid"] });
