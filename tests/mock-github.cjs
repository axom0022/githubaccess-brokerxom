const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn, spawnSync } = require('child_process');

function exec(command, args, options = {}) {
  const result = spawnSync(command, args, { encoding: 'utf8', ...options });
  if (result.status !== 0) throw new Error(command + ' ' + args.join(' ') + '\n' + result.stderr);
  return result.stdout;
}
function run(command, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { ...options, stdio: ['pipe', 'pipe', 'pipe'] });
    const out = [];
    const err = [];
    child.stdout.on('data', chunk => out.push(chunk));
    child.stderr.on('data', chunk => err.push(chunk));
    child.on('error', reject);
    child.on('close', code => code === 0 ? resolve(Buffer.concat(out)) : reject(new Error(command + ' failed: ' + Buffer.concat(err).toString('utf8'))));
    if (options.input) child.stdin.write(options.input);
    child.stdin.end();
  });
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', chunk => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}
function seedRepository(root, files) {
  const ownerDir = path.join(root, 'tester');
  fs.mkdirSync(ownerDir, { recursive: true });
  const bare = path.join(ownerDir, 'project.git');
  exec('git', ['init', '--bare', '--initial-branch=main', bare]);
  exec('git', ['--git-dir=' + bare, 'config', 'http.receivepack', 'true']);
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'keyroom-seed-'));
  exec('git', ['init', '--initial-branch=main', work]);
  exec('git', ['config', 'user.name', 'Test'], { cwd: work });
  exec('git', ['config', 'user.email', 'test@example.com'], { cwd: work });
  for (const [name, value] of Object.entries(files || {})) {
    const target = path.join(work, name);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    if (value && value.symlink) fs.symlinkSync(value.symlink, target);
    else fs.writeFileSync(target, value);
  }
  exec('git', ['add', '.'], { cwd: work });
  exec('git', ['commit', '-m', 'Initial'], { cwd: work });
  exec('git', ['remote', 'add', 'origin', bare], { cwd: work });
  exec('git', ['push', 'origin', 'HEAD:refs/heads/main'], { cwd: work });
  fs.rmSync(work, { recursive: true, force: true });
  return bare;
}
class MockGitHub {
  constructor(root, token = 'github_pat_real_personal_token') {
    this.root = root;
    this.bare = path.join(root, 'tester', 'project.git');
    this.token = token;
    this.oauthScopes = '';
    this.requireToken = false;
    this.alternateToken = '';
    this.requests = [];
    this.state = { profileName: 'Original', repos: [], uploads: [], graphql: [], blockedBlobs: false, releaseBlob: null, blobStarted: null };
    this.server = http.createServer((req, res) => this.handle(req, res));
  }
  async listen(port) {
    await new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(port, '127.0.0.1', resolve);
    });
  }
  async close() {
    await new Promise(resolve => this.server.close(resolve));
  }
  json(res, status, value, headers = {}) {
    const body = Buffer.from(JSON.stringify(value));
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': body.length, ...headers });
    res.end(body);
  }
  async git(args, options = {}) {
    const env = { ...process.env, GIT_AUTHOR_NAME: 'Test', GIT_AUTHOR_EMAIL: 'test@example.com', GIT_COMMITTER_NAME: 'Test', GIT_COMMITTER_EMAIL: 'test@example.com', ...(options.env || {}) };
    return run('git', ['--git-dir=' + this.bare, ...args], { ...options, env });
  }
  async tree(sha) {
    const output = await this.git(['ls-tree', '-r', '-z', sha]);
    const entries = [];
    for (const record of output.toString('utf8').split('\0')) {
      if (!record) continue;
      const tab = record.indexOf('\t');
      const meta = record.slice(0, tab).split(' ');
      const filePath = record.slice(tab + 1);
      entries.push({ path: filePath, mode: meta[0], type: meta[1], sha: meta[2], size: 0 });
    }
    return { sha, tree: entries, truncated: false };
  }
  async handle(req, res) {
    if (process.env.MOCK_DEBUG) console.error('handle start', req.method, req.url);
    const body = await readBody(req);
    if (process.env.MOCK_DEBUG) console.error('body read', body.length);
    const url = new URL(req.url, 'http://local');
    const upstream = String(req.headers['x-keyroom-test-upstream'] || '');
    this.requests.push({ method: req.method, path: url.pathname, query: url.search, body, upstream });
    try {
      if (url.pathname.includes('.git/')) return await this.gitHttp(req, res, url, body);
      if (upstream === 'uploads.github.com') {
        this.state.uploads.push({ path: url.pathname, method: req.method, body: Buffer.from(body), contentType: req.headers['content-type'] });
        return this.json(res, 201, { id: 1, name: 'asset.bin', size: body.length });
      }
      if (this.requireToken && req.headers.authorization !== 'Bearer ' + this.token && (!this.alternateToken || req.headers.authorization !== 'Bearer ' + this.alternateToken)) return this.json(res, 401, { message: 'Bad credentials' });
      if (url.pathname === '/user' && req.method === 'GET') return this.json(res, 200, { login: 'tester', name: this.state.profileName }, this.oauthScopes ? { 'x-oauth-scopes': this.oauthScopes } : {});
      if (url.pathname === '/user' && req.method === 'PATCH') {
        const data = JSON.parse(body.toString('utf8') || '{}');
        this.state.profileName = data.name;
        return this.json(res, 200, { name: data.name, private_email: 'must-not-be-returned' });
      }
      if (url.pathname === '/user/repos' && req.method === 'GET') return this.json(res, 200, this.state.repos);
      if (url.pathname === '/user/repos' && req.method === 'POST') {
        const data = JSON.parse(body.toString('utf8') || '{}');
        const repo = { name: data.name, full_name: 'tester/' + data.name, private: data.private, html_url: 'https://github.com/tester/' + data.name, secret: 'must-not-be-returned' };
        this.state.repos.push(repo);
        return this.json(res, 201, repo);
      }
      if (url.pathname === '/graphql') {
        const data = JSON.parse(body.toString('utf8') || '{}');
        this.state.graphql.push(data);
        return this.json(res, 200, { data: { viewer: { login: 'tester' } } });
      }
      const refMatch = url.pathname.match(/^\/repos\/tester\/project\/git\/ref\/heads\/(.+)$/);
      if (refMatch && req.method === 'GET') {
        const branch = decodeURIComponent(refMatch[1]);
        try {
          const sha = (await this.git(['rev-parse', 'refs/heads/' + branch])).toString('utf8').trim();
          return this.json(res, 200, { object: { sha } });
        } catch {
          return this.json(res, 404, { message: 'Not Found' });
        }
      }
      const commitMatch = url.pathname.match(/^\/repos\/tester\/project\/git\/commits\/([a-f0-9]{40})$/);
      if (commitMatch && req.method === 'GET') {
        const raw = (await this.git(['cat-file', '-p', commitMatch[1]])).toString('utf8');
        const tree = raw.match(/^tree ([a-f0-9]{40})/m)[1];
        const parents = [...raw.matchAll(/^parent ([a-f0-9]{40})/gm)].map(match => ({ sha: match[1] }));
        return this.json(res, 200, { sha: commitMatch[1], tree: { sha: tree }, parents });
      }
      const treeMatch = url.pathname.match(/^\/repos\/tester\/project\/git\/trees\/([a-f0-9]{40})$/);
      if (treeMatch && req.method === 'GET') return this.json(res, 200, await this.tree(treeMatch[1]));
      const blobMatch = url.pathname.match(/^\/repos\/tester\/project\/git\/blobs\/([a-f0-9]{40})$/);
      if (blobMatch && req.method === 'GET') {
        const content = await this.git(['cat-file', 'blob', blobMatch[1]]);
        return this.json(res, 200, { sha: blobMatch[1], encoding: 'base64', content: content.toString('base64') });
      }
      if (url.pathname === '/repos/tester/project/git/blobs' && req.method === 'POST') {
        if (this.state.blockedBlobs) {
          if (this.state.blobStarted) this.state.blobStarted();
          await new Promise(resolve => { this.state.releaseBlob = resolve; });
        }
        const data = JSON.parse(body.toString('utf8') || '{}');
        const sha = (await this.git(['hash-object', '-w', '--stdin'], { input: Buffer.from(data.content || '', 'base64') })).toString('utf8').trim();
        return this.json(res, 201, { sha });
      }
      if (url.pathname === '/repos/tester/project/git/trees' && req.method === 'POST') {
        const data = JSON.parse(body.toString('utf8') || '{}');
        const index = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'keyroom-index-')), 'index');
        const env = { ...process.env, GIT_INDEX_FILE: index };
        await this.git(['read-tree', data.base_tree], { env });
        for (const entry of data.tree || []) {
          if (entry.sha === null) await this.git(['update-index', '--index-info'], { env, input: Buffer.from('0 ' + '0'.repeat(40) + '\t' + entry.path + '\n') });
          else await this.git(['update-index', '--add', '--cacheinfo', entry.mode + ',' + entry.sha + ',' + entry.path], { env });
        }
        const sha = (await this.git(['write-tree'], { env })).toString('utf8').trim();
        fs.rmSync(path.dirname(index), { recursive: true, force: true });
        return this.json(res, 201, { sha });
      }
      if (url.pathname === '/repos/tester/project/git/commits' && req.method === 'POST') {
        const data = JSON.parse(body.toString('utf8') || '{}');
        const args = ['commit-tree', data.tree];
        for (const parent of data.parents || []) args.push('-p', parent);
        const sha = (await this.git(args, { input: Buffer.from(data.message || '') })).toString('utf8').trim();
        return this.json(res, 201, { sha });
      }
      if (refMatch && req.method === 'PATCH') {
        const data = JSON.parse(body.toString('utf8') || '{}');
        const branch = decodeURIComponent(refMatch[1]);
        await this.git(['update-ref', 'refs/heads/' + branch, data.sha]);
        return this.json(res, 200, { object: { sha: data.sha } });
      }
      if (url.pathname === '/repos/tester/project' && req.method === 'GET') return this.json(res, 200, { full_name: 'tester/project', default_branch: 'main' });
      if (url.pathname.startsWith('/repos/tester/project/issues') || url.pathname.startsWith('/repos/tester/project/pulls') || url.pathname === '/repos/tester/project') {
        let data = {};
        if (body.length) {
          try { data = JSON.parse(body.toString('utf8')); } catch { data = {}; }
        }
        this.state.lastWrite = { path: url.pathname, method: req.method, body: data };
        return this.json(res, req.method === 'GET' ? 200 : 201, { id: 42, number: 7, url: url.pathname, body: data, githubAuth: req.headers.authorization === 'Bearer ' + this.token });
      }
      if (url.pathname === '/user/repos') return this.json(res, 200, this.state.repos);
      return this.json(res, 200, { url: url.pathname, method: req.method, githubAuth: req.headers.authorization === 'Bearer ' + this.token, body: body.toString('utf8') });
    } catch (error) {
      return this.json(res, 500, { message: error.message });
    }
  }
  async gitHttp(req, res, url, body) {
    if (process.env.MOCK_DEBUG) console.error('git http start', url.pathname);
    const child = spawn('git', ['http-backend'], {
      env: {
        ...process.env,
        GIT_PROJECT_ROOT: this.root,
        GIT_HTTP_EXPORT_ALL: '1',
        PATH_INFO: url.pathname,
        QUERY_STRING: url.search.slice(1),
        REQUEST_METHOD: req.method,
        CONTENT_TYPE: req.headers['content-type'] || '',
        CONTENT_LENGTH: String(body.length),
        REMOTE_USER: 'test'
      },
      stdio: ['pipe', 'pipe', 'pipe']
    });
    const out = [];
    const err = [];
    child.stdout.on('data', chunk => out.push(chunk));
    child.stderr.on('data', chunk => err.push(chunk));
    child.on('close', (code) => {
      if (process.env.MOCK_DEBUG) console.error('git http close', code, Buffer.concat(err).toString());
      const buffer = Buffer.concat(out);
      const split = buffer.indexOf('\r\n\r\n');
      if (split < 0) return this.json(res, 500, { message: 'Invalid Git backend response', error: Buffer.concat(err).toString('utf8') });
      const lines = buffer.subarray(0, split).toString('utf8').split('\r\n');
      let status = 200;
      const headers = {};
      for (const line of lines) {
        const index = line.indexOf(':');
        if (index < 0) continue;
        const key = line.slice(0, index);
        const value = line.slice(index + 1).trim();
        if (key.toLowerCase() === 'status') status = parseInt(value) || status;
        else headers[key] = value;
      }
      res.writeHead(status, headers);
      res.end(buffer.subarray(split + 4));
    });
    child.stdin.on('error', () => {});
    try {
      child.stdin.end(body);
    } catch {}
    if (process.env.MOCK_DEBUG) console.error('git http stdin ended');
  }
}
module.exports = { MockGitHub, seedRepository, exec, run };