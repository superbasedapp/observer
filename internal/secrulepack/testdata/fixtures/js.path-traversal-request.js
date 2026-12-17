const fs = require("fs");
const path = require("path");

const BASE = "/srv/files";

function serve(req, res) {
  // ruleid: js.path-traversal-request
  const data = fs.readFileSync(path.join(BASE, req.query.file));
  // ruleid: js.path-traversal-request
  res.sendFile(BASE + "/" + req.params.name);
  // ruleid: js.path-traversal-request
  fs.unlink(req.body.path, () => {});
  // ok: js.path-traversal-request
  const safe = fs.readFileSync(path.join(BASE, path.basename(req.query.file)));
  // ok: js.path-traversal-request
  res.sendFile(req.params.name, { root: BASE });
  // ok: js.path-traversal-request
  const cfg = fs.readFileSync(path.join(BASE, "config.json"));
  return [data, safe, cfg];
}

// The false-positive shape of the 1.1.0 rule: a download confined by its
// root option.
function confined(req, res) {
  // ok: js.path-traversal-request
  res.download(req.params.file, { root: "/srv/files" });
}

// The check the message asks for: resolve the path, then test that it stays
// under the base before opening it.
function guarded(req, res) {
  const target = path.resolve(BASE, req.query.file);
  if (!target.startsWith(BASE + path.sep)) {
    return res.status(403).end();
  }
  // ok: js.path-traversal-request
  return fs.createReadStream(target).pipe(res);
}

function guardedInside(req, res) {
  const doc = path.join(BASE, "docs", req.params.page);
  if (doc.startsWith(BASE)) {
    // ok: js.path-traversal-request
    res.sendFile(doc);
  }
}

// A path joined by concatenation is not folded, so ../ passes the test.
function unfolded(req, res) {
  const target = BASE + "/" + req.query.file;
  if (!target.startsWith(BASE)) {
    return res.status(403).end();
  }
  // ruleid: js.path-traversal-request
  return fs.createReadStream(target).pipe(res);
}
