import helmet from "helmet";
const middleware = helmet({ contentSecurityPolicy: false }); // EXPECT: JS-HEADERS
