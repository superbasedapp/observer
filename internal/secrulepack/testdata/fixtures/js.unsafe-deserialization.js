const serialize = require("node-serialize");
const yaml = require("js-yaml");

function load(req) {
  // ruleid: js.unsafe-deserialization
  const a = serialize.unserialize(req.cookies.profile);
  // ruleid: js.unsafe-deserialization
  const b = yaml.load(req.body.doc, { schema: yaml.DEFAULT_FULL_SCHEMA });
  // ok: js.unsafe-deserialization
  const c = JSON.parse(req.cookies.profile);
  // ok: js.unsafe-deserialization
  const d = yaml.load(req.body.doc);
  // ok: js.unsafe-deserialization
  const e = serialize.serialize({ a: 1 });
  return [a, b, c, d, e];
}

// A method of the same name on the program's own object (here a query
// string splitter) is not the node-serialize loader.
const linkHelpers = {
  unserialize(query) {
    const out = {};
    for (const pair of query.split("?").pop().split("&")) {
      const [key, value] = pair.split("=");
      out[key] = value;
    }
    return out;
  },
};

function linkParams(link) {
  // ok: js.unsafe-deserialization
  return linkHelpers.unserialize(link.getAttribute("href"));
}

function direct(req) {
  // ruleid: js.unsafe-deserialization
  return require("node-serialize").unserialize(req.cookies.session);
}
