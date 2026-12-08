const allow = new Set(["example.invalid"]);
function load(req) {
  const target = new URL(req.query.url);
  if (target.protocol !== "https:" || !allow.has(target.hostname)) throw new Error("Invalid destination");
  const alias = target;
  alias.hostname = req.query.host;
  return fetch(target.href, { redirect: "error" }); // EXPECT: JS-SSRF
}
