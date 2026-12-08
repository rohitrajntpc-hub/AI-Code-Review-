import cors from "cors";
const middleware = cors({ credentials: true, origin: true }); // EXPECT: JS-CORS
