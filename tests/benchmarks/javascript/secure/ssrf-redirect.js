const permitted = new Set(["api.example.invalid"]);
function load(req) {
  const target = new URL(req.query.url);
  if (target.protocol !== "https:" || !permitted.has(target.hostname)) throw new Error("Invalid destination");
  return fetch(target.href, { redirect: "manual" });
}
