const allow = new Set(["assets.example.invalid"]);
function load(req) {
  const target = new URL(req.query.url);
  if (target.protocol !== "https:" || !allow.has(target.hostname)) return;
  return fetch(target.href, { redirect: "error" });
}
