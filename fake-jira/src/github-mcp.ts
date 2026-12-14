// A THIN GitHub MCP server for the demo. It is not GitHub's own MCP server (that needs Copilot): it answers three tools by calling
// the REAL api.github.com with whatever bearer token the gateway put on the request. GitHub itself checks that token, so a good
// answer proves the token is the person's real GitHub token. The server keeps a record of what it was shown, by hash only.
//
//   GITHUB_MCP_PORT=8798 tsx src/github-mcp.ts
import { createHash } from 'node:crypto';
import { createServer, type IncomingMessage } from 'node:http';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';

const API = process.env.GITHUB_API_URL ?? 'https://api.github.com';
const PORT = Number(process.env.GITHUB_MCP_PORT ?? 8798);
const sha = (v: string) => createHash('sha256').update(v).digest('hex');
const seen: Array<{ at: string; tool: string; tokenSha256: string; tokenKind: string; githubSaid: number; login?: string }> = [];

/** What kind of token GitHub was shown, by its documented prefix (never the value). */
const kindOf = (t: string) => (t.startsWith('ghu_') ? 'GitHub App user token (ghu_)' : t.startsWith('gho_') ? 'OAuth App token (gho_)' : t.startsWith('ais-at-') ? 'an AIS access token (wrong: the agent\'s own)' : 'not a GitHub token');

async function gh(token: string, path: string) {
  const r = await fetch(`${API}${path}`, { headers: { authorization: `Bearer ${token}`, accept: 'application/vnd.github+json', 'user-agent': 'ais-poc-github-mcp', 'x-github-api-version': '2022-11-28' }, signal: AbortSignal.timeout(10000) });
  return { status: r.status, json: (await r.json().catch(() => null)) as Record<string, unknown> | Array<Record<string, unknown>> | null };
}

function build(token: string) {
  const server = new McpServer({ name: 'github (thin, POC)', version: '0.1.0' });
  const answer = (tool: string, r: { status: number; json: unknown }, body: unknown, login?: string) => {
    seen.push({ at: new Date().toISOString(), tool, tokenSha256: sha(token), tokenKind: kindOf(token), githubSaid: r.status, login });
    if (seen.length > 200) seen.shift();
    return { content: [{ type: 'text' as const, text: r.status === 200 ? JSON.stringify(body) : `GitHub answered ${r.status}: ${JSON.stringify(r.json).slice(0, 200)}` }], isError: r.status !== 200 };
  };
  server.registerTool('whoami', { description: 'Who GitHub says this token belongs to', inputSchema: {} }, async () => {
    const r = await gh(token, '/user');
    const u = r.json as Record<string, unknown> | null;
    return answer('whoami', r, { login: u?.login, name: u?.name, said_by: 'api.github.com/user' }, typeof u?.login === 'string' ? u.login : undefined);
  });
  server.registerTool('list_repos', { description: 'Repositories this token can see (most recent 10)', inputSchema: {} }, async () => {
    const r = await gh(token, '/user/repos?per_page=10&sort=updated');
    const list = Array.isArray(r.json) ? r.json.map((x) => ({ name: x.full_name, private: x.private })) : [];
    return answer('list_repos', r, list);
  });
  server.registerTool('get_issue', { description: 'Read one issue', inputSchema: { repo: z.string().describe('owner/name'), number: z.number() } }, async ({ repo, number }) => {
    const r = await gh(token, `/repos/${repo}/issues/${number}`);
    const i = r.json as Record<string, unknown> | null;
    return answer('get_issue', r, { title: i?.title, state: i?.state, url: i?.html_url });
  });
  return server;
}

const read = (req: IncomingMessage) => new Promise<string>((resolve) => { let b = ''; req.on('data', (c) => (b += c)); req.on('end', () => resolve(b)); });

createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', 'http://x');
  if (req.method === 'GET' && url.pathname === '/health') return res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}');
  // Evidence: which tokens GitHub was shown and what GitHub said, by hash and kind only.
  if (req.method === 'GET' && url.pathname === '/debug/seen') return res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ seen }));
  if (url.pathname !== '/mcp') return res.writeHead(404).end();
  const token = (req.headers.authorization ?? '').replace(/^Bearer\s+/i, '');
  if (!token) return res.writeHead(401, { 'content-type': 'application/json' }).end('{"error":"invalid_token"}');
  const body = req.method === 'POST' ? await read(req) : '';
  const server = build(token);
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  res.on('close', () => { void transport.close(); void server.close(); });
  await server.connect(transport);
  await transport.handleRequest(req, res, body ? JSON.parse(body) : undefined);
}).listen(PORT, '127.0.0.1', () => console.log(JSON.stringify({ event: 'listening', service: 'github-mcp (thin)', port: PORT })));
