// codeQuery.ts - the web twins of the `observer codeintel` read verbs (T18.3).
// Each GET route runs the same function its verb runs
// (cmd/observer/cliparity_routes_codequery.go). A path must be absolute and
// name an indexed project (or a file inside one); a route answers 404 while
// code intelligence is not installed.

// ---- routes (spelled out: the parity test scans for these literals) ----

/** GET: `observer codeintel surfaces`. */
export const CODE_SURFACES_PATH = "/api/codeintel/surfaces";
/** GET ?q&path&all&limit: `observer codeintel search`. */
export const CODE_SEARCH_PATH = "/api/codeintel/search";
/** GET ?file&symbol&limit: `observer codeintel related`. */
export const CODE_RELATED_PATH = "/api/codeintel/related";
/** GET ?file&symbol&limit: `observer codeintel similar`. */
export const CODE_SIMILAR_PATH = "/api/codeintel/similar";
/** GET ?path: `observer codeintel architecture`. */
export const CODE_ARCHITECTURE_PATH = "/api/codeintel/architecture";
/** GET ?path&include_exported: `observer codeintel deadcode`. */
export const CODE_DEADCODE_PATH = "/api/codeintel/deadcode";
/** GET ?path&symbol (comma list): `observer codeintel impact`. */
export const CODE_IMPACT_PATH = "/api/codeintel/impact";
/** GET ?path&cypher: `observer codeintel query`. */
export const CODE_QUERY_PATH = "/api/codeintel/query";
/** GET ?file: `observer codeintel explain`. */
export const CODE_EXPLAIN_PATH = "/api/codeintel/explain";

// ---- shapes (symbol rows keep the Go field names, as the verbs print them) ----

export type CodeSurface = { name: string; description: string };
export type CodeSurfacesReply = { surfaces: CodeSurface[] };

export type CodeSymbol = {
  ID: number;
  Name: string;
  FQN: string;
  Kind: string;
  File: string;
  Language: string;
  StartLine: number;
  EndLine: number;
};
export type CodeSymbolsReply = { results: CodeSymbol[]; note?: string; found?: boolean };

export type CodeDeadSymbol = {
  ID: number;
  Name: string;
  FQN: string;
  Kind: string;
  File: string;
  StartLine: number;
  Reason: string;
};
export type CodeDeadReply = { project: string; results: CodeDeadSymbol[]; note?: string };

export type CodeArchitectureReply = {
  project: string;
  note?: string;
  architecture: {
    Project: string;
    TotalNodes: number;
    TotalEdges: number;
    Dirs: { Dir: string; Symbols: number; Internal: number; Outbound: number; Inbound: number }[] | null;
    Communities: { ID: number; Size: number }[] | null;
  };
};

export type CodeQueryReply = { project: string; columns: string[]; rows: string[][]; note?: string };

export type CodeExplainReply = {
  file: string;
  supported: boolean;
  language?: string;
  exact_spans: boolean;
  collapsible: boolean;
  symbols: { kind: string; name: string; lines: string; would_collapse: boolean }[];
};
