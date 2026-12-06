const fs = require('fs');
const os = require('os');
const crypto = require('crypto');
const path = require('path');
const { spawn } = require('child_process');
const { fail, zeroSha } = require('./util');
const { autoGitAllowed, checkBranch, checkPathScope, hardProtected, repoAllowed, scanText, sensitiveConfig, validBranch } = require('./policy');

const upstreamOrigin = (process.env.KEYROOM_GIT_UPSTREAM_ORIGIN || 'https://github.com').replace(/\/$/, '');
const gitBinary = process.env.GIT_BINARY || 'git';
let activeStagings = 0;
const maxStagings = 4;
const maxStagingBytes = 256 * 1024 * 1024;
function acquireStaging() {
  if (activeStagings >= maxStagings) fail(429, 'Too many Git pushes are being prepared. Try again shortly.');
  activeStagings++;
}
function releaseStaging(staging) {
  if (!staging || staging.released) return;
  staging.released = true;
  activeStagings = Math.max(0, activeStagings - 1);
}
function stagingStats() {
  return { active: activeStagings, limit: maxStagings, maxBytes: maxStagingBytes };
}
async function directoryBytes(directory) {
  let total = 0;
  const entries = await fs.promises.readdir(directory, { withFileTypes: true });
  for (const entry of entries) {
    const target = path.join(directory, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) total += await directoryBytes(target);
    else if (entry.isFile()) total += (await fs.promises.stat(target)).size;
    if (total > maxStagingBytes) return total;
  }
  return total;
}
async function checkStagingSize(staging) {
  if (await directoryBytes(staging.dir) > maxStagingBytes) fail(413, 'The staged repository exceeds the 256 MB inspection limit.');
}
function gitEnvironment(token, home) {
  return {
    ...process.env,
    HOME: home,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_TERMINAL_PROMPT: '0',
    GIT_CONFIG_COUNT: '2',
    GIT_CONFIG_KEY_0: 'http.extraHeader',
    GIT_CONFIG_VALUE_0: 'Authorization: Basic ' + Buffer.from('x-access-token:' + token).toString('base64'),
    GIT_CONFIG_KEY_1: 'http.followRedirects',
    GIT_CONFIG_VALUE_1: 'false',
    GIT_HTTP_LOW_SPEED_LIMIT: '1000',
    GIT_HTTP_LOW_SPEED_TIME: '30',
    GIT_NO_REPLACE_OBJECTS: '1',
    GIT_LITERAL_PATHSPECS: '1'
  };
}
function run(command, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      cwd: options.cwd,
      env: options.env || process.env,
      stdio: ['pipe', 'pipe', 'pipe']
    });
    const output = [];
    const errors = [];
    let size = 0;
    let settled = false;
    const limit = options.maxBuffer || 4 * 1024 * 1024;
    let abortListener = null;
    const finish = (callback, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (options.signal && abortListener) options.signal.removeEventListener('abort', abortListener);
      callback(value);
    };
    const stop = error => {
      if (settled) return;
      try {
        child.kill('SIGKILL');
      } catch {}
      finish(reject, error);
    };
    const timer = setTimeout(() => {
      stop(Object.assign(new Error('The Git operation timed out.'), { status: 504 }));
    }, options.timeout || 120000);
    if (options.signal) {
      if (options.signal.aborted) {
        stop(Object.assign(new Error('The operation stopped because access was revoked or expired.'), { status: 409, code: 'REVOKED' }));
      } else {
        abortListener = () => stop(Object.assign(new Error('The operation stopped because access was revoked or expired.'), { status: 409, code: 'REVOKED' }));
        options.signal.addEventListener('abort', abortListener, { once: true });
      }
    }
    child.stdout.on('data', chunk => {
      size += chunk.length;
      if (size > limit) {
        stop(Object.assign(new Error('The Git operation produced too much data.'), { status: 413 }));
        return;
      }
      output.push(chunk);
    });
    child.stderr.on('data', chunk => {
      if (Buffer.concat(errors).length < 65536) errors.push(chunk);
    });
    child.on('error', error => finish(reject, error));
    child.on('close', code => finish(resolve, { code, stdout: Buffer.concat(output), stderr: Buffer.concat(errors).toString('utf8') }));
    if (options.input) child.stdin.write(options.input);
    child.stdin.end();
  });
}
async function git(args, options = {}) {
  const result = await run(gitBinary, args, options);
  if (options.allowFailure) return result;
  if (result.code !== 0) {
    const error = new Error('Git operation failed: ' + result.stderr.slice(-400).replace(/Authorization:[^\n]*/gi, 'Authorization: [redacted]'));
    error.status = options.failureStatus || 409;
    error.gitCode = result.code;
    throw error;
  }
  return result;
}
function parseCommands(body, grant) {
  const commands = [];
  let offset = 0;
  while (offset + 4 <= body.length) {
    const lengthText = body.subarray(offset, offset + 4).toString('ascii');
    if (!/^[0-9a-fA-F]{4}$/.test(lengthText)) fail(400, 'Invalid Git push protocol.');
    const length = parseInt(lengthText, 16);
    offset += 4;
    if (length === 0) break;
    if (length < 4 || offset + length - 4 > body.length) fail(400, 'Invalid Git push packet.');
    const packet = body.subarray(offset, offset + length - 4);
    offset += length - 4;
    const nul = packet.indexOf(0);
    const line = packet.subarray(0, nul < 0 ? packet.length : nul).toString('utf8').replace(/\n$/, '');
    if (/^(?:shallow |push-cert)/.test(line)) fail(403, 'Signed or shallow pushes are not supported.');
    const match = line.match(/^([0-9a-f]{40}) ([0-9a-f]{40}) (refs\/[^\s]+)$/);
    if (!match) fail(400, 'Unsupported Git push command.');
    if (match[1] === match[2]) fail(400, 'A push must change a ref.');
    if (match[2] === zeroSha) fail(403, 'Branch deletion is blocked.');
    if (!match[3].startsWith('refs/heads/')) fail(403, 'Only branch updates are allowed. Tags and other refs are blocked.');
    const branch = match[3].slice('refs/heads/'.length);
    if (!validBranch(branch)) fail(400, 'The pushed branch name is invalid.');
    checkBranch(grant, branch);
    if (commands.some(command => command.ref === match[3])) fail(400, 'A push cannot update the same ref twice.');
    commands.push({ old: match[1], new: match[2], ref: match[3], branch });
    if (commands.length > 10) fail(413, 'Too many refs in one push.');
  }
  if (!commands.length) fail(400, 'No branch updates were provided.');
  if (offset >= body.length) fail(400, 'The push did not include a pack.');
  return commands;
}
async function createStaging(token, repo) {
  acquireStaging();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'keyroom-git-'));
  const repoDir = path.join(dir, 'staging.git');
  try {
    await git(['init', '--bare', '--initial-branch=main', repoDir], { timeout: 20000 });
    const config = [
      ['http.receivepack', 'true'],
      ['http.uploadpack', 'true'],
      ['receive.denyDeletes', 'true'],
      ['receive.denyNonFastForwards', 'true'],
      ['receive.denyDeleteCurrent', 'true'],
      ['core.logAllRefUpdates', 'false'],
      ['gc.auto', '0']
    ];
    for (const [key, value] of config) await git(['--git-dir=' + repoDir, 'config', key, value], { timeout: 10000 });
    await git(['--git-dir=' + repoDir, 'remote', 'add', 'origin', upstreamOrigin + '/' + repo + '.git'], { timeout: 10000 });
    return { dir, repoDir, repo, released: false };
  } catch (error) {
    fs.rmSync(dir, { recursive: true, force: true });
    releaseStaging({ released: false });
    throw error;
  }
}
async function fetchAndMirror(staging, token, signal) {
  const env = gitEnvironment(token, staging.dir);
  const args = ['--git-dir=' + staging.repoDir, 'fetch', '--no-tags', '--force', '--filter=blob:none', 'origin', '+refs/heads/*:refs/remotes/origin/*'];
  let result = await git(args, { env, timeout: 120000, allowFailure: true, signal });
  if (result.code !== 0 && /filter|upload-pack|fetch/i.test(result.stderr)) {
    result = await git(['--git-dir=' + staging.repoDir, 'fetch', '--no-tags', '--force', 'origin', '+refs/heads/*:refs/remotes/origin/*'], { env, timeout: 120000, allowFailure: true, signal });
  }
  if (result.code !== 0) fail(502, 'Could not read the current repository refs.');
  const refs = await git(['--git-dir=' + staging.repoDir, 'for-each-ref', '--format=%(refname) %(objectname)', 'refs/remotes/origin'], { env, timeout: 20000, signal });
  for (const line of refs.stdout.toString('utf8').split('\n')) {
    if (!line.trim()) continue;
    const [ref, sha] = line.trim().split(' ');
    if (!ref.startsWith('refs/remotes/origin/') || ref === 'refs/remotes/origin/HEAD') continue;
    const branch = ref.slice('refs/remotes/origin/'.length);
    await git(['--git-dir=' + staging.repoDir, 'update-ref', 'refs/heads/' + branch, sha], { env, timeout: 10000, signal });
  }
}
function runHttpBackend(staging, body, headers) {
  return new Promise((resolve, reject) => {
    const child = spawn(gitBinary, ['http-backend'], {
      env: {
        ...process.env,
        HOME: staging.dir,
        GIT_CONFIG_NOSYSTEM: '1',
        GIT_PROJECT_ROOT: staging.dir,
        GIT_HTTP_EXPORT_ALL: '1',
        PATH_INFO: '/staging.git/git-receive-pack',
        QUERY_STRING: '',
        REQUEST_METHOD: 'POST',
        CONTENT_TYPE: headers['content-type'] || 'application/x-git-receive-pack-request',
        CONTENT_LENGTH: String(body.length),
        REMOTE_USER: 'recipient',
        GIT_PROTOCOL: headers['git-protocol'] || ''
      },
      stdio: ['pipe', 'pipe', 'pipe']
    });
    const output = [];
    const errors = [];
    let size = 0;
    let done = false;
    const timer = setTimeout(() => {
      if (done) return;
      done = true;
      child.kill('SIGKILL');
      reject(Object.assign(new Error('The Git push timed out.'), { status: 504 }));
    }, 120000);
    child.stdout.on('data', chunk => {
      size += chunk.length;
      if (size > 2 * 1024 * 1024) {
        if (done) return;
        done = true;
        clearTimeout(timer);
        child.kill('SIGKILL');
        reject(Object.assign(new Error('Git push response exceeded the broker limit.'), { status: 413 }));
        return;
      }
      output.push(chunk);
    });
    child.stderr.on('data', chunk => {
      if (Buffer.concat(errors).length < 65536) errors.push(chunk);
    });
    child.on('error', error => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      reject(error);
    });
    child.on('close', () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      const buffer = Buffer.concat(output);
      const split = buffer.indexOf('\r\n\r\n');
      if (split < 0) return reject(new Error('Git returned an invalid response.'));
      const lines = buffer.subarray(0, split).toString('utf8').split('\r\n');
      let status = 200;
      const responseHeaders = {};
      for (const line of lines) {
        const index = line.indexOf(':');
        if (index < 0) continue;
        const key = line.slice(0, index).trim();
        const value = line.slice(index + 1).trim();
        if (key.toLowerCase() === 'status') status = parseInt(value) || status;
        else responseHeaders[key.toLowerCase()] = value;
      }
      resolve({ status, headers: responseHeaders, body: buffer.subarray(split + 4), stderr: Buffer.concat(errors).toString('utf8') });
    });
    child.stdin.end(body);
  });
}
async function findBase(staging, env, command, signal) {
  if (command.old !== zeroSha) return command.old;
  const refs = await git(['--git-dir=' + staging.repoDir, 'for-each-ref', '--format=%(refname)', 'refs/remotes/origin'], { env, timeout: 20000, signal });
  const candidates = refs.stdout.toString('utf8').split('\n').map(value => value.trim()).filter(value => value && !value.endsWith('/HEAD'));
  for (const ref of candidates.slice(0, 100)) {
    const result = await git(['--git-dir=' + staging.repoDir, 'merge-base', '--is-ancestor', ref, command.new], { env, timeout: 10000, allowFailure: true, signal });
    if (result.code === 0) {
      const merge = await git(['--git-dir=' + staging.repoDir, 'merge-base', ref, command.new], { env, timeout: 10000, signal });
      return merge.stdout.toString('utf8').trim();
    }
  }
  if (!candidates.length) return '';
  fail(403, 'A new branch must descend from an existing repository branch.');
}
function parseRaw(buffer) {
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(buffer);
  } catch {
    fail(400, 'Git paths must be valid UTF-8.');
  }
  const parts = text.split('\u0000');
  const changes = [];
  for (let index = 0; index < parts.length;) {
    const header = parts[index++];
    if (!header) continue;
    const match = header.replace(/^\n/, '').match(/^:(\d+) (\d+) ([0-9a-f]{40}) ([0-9a-f]{40}) ([A-Z])\d*$/);
    if (!match) continue;
    const filePath = parts[index++];
    if (!filePath) continue;
    changes.push({ oldMode: match[1], mode: match[2], oldSha: match[3], sha: match[4], status: match[5], path: filePath });
  }
  return changes;
}
async function scanChange(staging, env, change, signal, cache, grant) {
  checkPathScope(grant, change.path);
  if (hardProtected(change.path)) fail(403, 'Secret-like or Git metadata paths cannot be changed through this grant.');
  if (change.mode !== '000000' && ['120000', '160000'].includes(change.mode)) fail(403, 'Symlink and submodule updates are blocked.');
  if (change.oldMode !== '000000' && ['120000', '160000'].includes(change.oldMode) && change.status !== 'D') fail(403, 'Replacing links or submodules is blocked.');
  change.reviewRequired = sensitiveConfig(change.path) || change.status === 'D';
  change.findings = [];
  change.binary = false;
  change.unscanned = false;
  if (change.sha === zeroSha || change.status === 'D') return change;
  const key = change.sha;
  if (cache.has(key)) {
    const saved = cache.get(key);
    change.size = saved.size;
    change.binary = saved.binary;
    change.unscanned = saved.unscanned;
    change.findings = [...saved.findings];
    if (saved.hard) fail(403, 'A pushed file contains private key or credential material.');
    return change;
  }
  const sizeResult = await git(['--git-dir=' + staging.repoDir, 'cat-file', '-s', change.sha], { env, timeout: 10000, signal });
  change.size = Number(sizeResult.stdout.toString('utf8').trim()) || 0;
  if (change.size > 1024 * 1024) {
    change.unscanned = true;
  } else {
    const blob = await git(['--git-dir=' + staging.repoDir, 'cat-file', 'blob', change.sha], { env, timeout: 20000, maxBuffer: 2 * 1024 * 1024, signal });
    const buffer = blob.stdout;
    let text;
    try {
      text = new TextDecoder('utf-8', { fatal: true }).decode(buffer);
    } catch {
      text = null;
    }
    if (text === null || text.includes('\u0000')) {
      change.binary = true;
    } else {
      const scan = scanText(text);
      change.findings = scan.findings;
      if (scan.hard) {
        cache.set(key, { size: change.size, binary: false, unscanned: false, findings: change.findings, hard: true });
        fail(403, 'A pushed file contains private key or credential material.');
      }
    }
  }
  cache.set(key, { size: change.size, binary: change.binary, unscanned: change.unscanned, findings: [...change.findings], hard: false });
  return change;
}
function assertSignal(signal) {
  if (signal && signal.aborted) fail(409, 'The operation stopped because access was revoked or expired.');
}
async function inspect(staging, token, grant, repo, commands, signal) {
  const env = gitEnvironment(token, staging.dir);
  const result = [];
  for (const command of commands) {
    assertSignal(signal);
    const exists = await git(['--git-dir=' + staging.repoDir, 'cat-file', '-e', command.new + '^{commit}'], { env, timeout: 10000, allowFailure: true, signal });
    if (exists.code !== 0) fail(400, 'The pushed commit is missing from the pack.');
    const isNewBranch = command.old === zeroSha;
    const base = await findBase(staging, env, command, signal);
    if (base) {
      const fastForward = await git(['--git-dir=' + staging.repoDir, 'merge-base', '--is-ancestor', base, command.new], { env, timeout: 10000, allowFailure: true, signal });
      if (fastForward.code !== 0) fail(403, 'Only fast-forward branch updates are allowed.');
    }
    const range = base ? base + '..' + command.new : command.new;
    const countResult = await git(['--git-dir=' + staging.repoDir, 'rev-list', '--count', range], { env, timeout: 20000, signal });
    const commitCount = Number(countResult.stdout.toString('utf8').trim());
    if (!Number.isInteger(commitCount) || commitCount < 1 || commitCount > 300) fail(413, 'The push has too many commits or no changes.');
    const mergeCount = await git(['--git-dir=' + staging.repoDir, 'rev-list', '--min-parents=2', '--count', range], { env, timeout: 20000, signal });
    if (Number(mergeCount.stdout.toString('utf8').trim()) > 0) fail(403, 'Merge commits are not supported. Rebase to a linear branch before pushing.');
    const commitList = await git(['--git-dir=' + staging.repoDir, 'rev-list', '--reverse', '--topo-order', range], { env, timeout: 20000, maxBuffer: 1024 * 1024, signal });
    const shas = commitList.stdout.toString('utf8').split('\n').map(value => value.trim()).filter(Boolean);
    const cache = new Map();
    const history = [];
    const historyChanges = [];
    let historyChangeCount = 0;
    for (const sha of shas) {
      assertSignal(signal);
      const raw = await git(['--git-dir=' + staging.repoDir, 'diff-tree', '--root', '--no-commit-id', '--raw', '--no-abbrev', '--no-renames', '-r', '-z', sha], { env, timeout: 30000, maxBuffer: 2 * 1024 * 1024, signal });
      const commitChanges = parseRaw(raw.stdout);
      historyChangeCount += commitChanges.length;
      if (historyChangeCount > 2000) fail(413, 'The push touches too many file revisions to review safely.');
      for (const change of commitChanges) await scanChange(staging, env, change, signal, cache, grant);
      const message = await git(['--git-dir=' + staging.repoDir, 'show', '-s', '--format=%B', sha], { env, timeout: 10000, maxBuffer: 256 * 1024, signal });
      const messageText = message.stdout.toString('utf8').slice(0, 4000);
      const messageScan = scanText(messageText);
      if (messageScan.hard) fail(403, 'A commit message contains private key or credential material.');
      history.push({
        sha,
        message: messageText,
        findings: messageScan.findings,
        changes: commitChanges.map(change => ({
          path: change.path,
          status: change.status,
          mode: change.mode,
          oldMode: change.oldMode,
          sha: change.sha,
          oldSha: change.oldSha,
          size: change.size,
          binary: change.binary,
          unscanned: change.unscanned,
          findings: change.findings,
          reviewRequired: change.reviewRequired
        }))
      });
      historyChanges.push(...commitChanges);
    }
    const rawArgs = ['--git-dir=' + staging.repoDir, base ? 'diff' : 'diff-tree'];
    if (!base) rawArgs.push('--root');
    rawArgs.push('--raw', '--no-abbrev', '--no-renames', '-z');
    if (base) rawArgs.push(base, command.new);
    else rawArgs.push(command.new);
    const raw = await git(rawArgs, { env, timeout: 30000, maxBuffer: 4 * 1024 * 1024, signal });
    const changes = parseRaw(raw.stdout);
    if (!changes.length || changes.length > 500) fail(413, 'The push changes too many files or has no reviewable file changes.');
    for (const change of changes) await scanChange(staging, env, change, signal, cache, grant);
    const diffArgs = ['--git-dir=' + staging.repoDir, base ? 'diff' : 'diff-tree'];
    if (!base) diffArgs.push('--root');
    diffArgs.push('--no-ext-diff', '--unified=3', '--no-renames');
    if (base) diffArgs.push(base, command.new, '--');
    else diffArgs.push(command.new);
    const diff = await git(diffArgs, { env, timeout: 30000, maxBuffer: 3 * 1024 * 1024, signal });
    if (diff.stdout.length > 2 * 1024 * 1024) fail(413, 'The push diff is too large to review. Split it into smaller changes.');
    const commits = history.map(commit => ({ sha: commit.sha, message: commit.message }));
    result.push({
      ...command,
      base,
      isNewBranch,
      commitCount,
      commits,
      history,
      changes: changes.map(change => ({
        path: change.path,
        status: change.status,
        mode: change.mode,
        oldMode: change.oldMode,
        sha: change.sha,
        oldSha: change.oldSha,
        size: change.size,
        binary: change.binary,
        unscanned: change.unscanned,
        findings: change.findings,
        reviewRequired: change.reviewRequired
      })),
      historyChanges: historyChanges.map(change => ({
        path: change.path,
        status: change.status,
        mode: change.mode,
        oldMode: change.oldMode,
        sha: change.sha,
        oldSha: change.oldSha,
        size: change.size,
        binary: change.binary,
        unscanned: change.unscanned,
        findings: change.findings,
        reviewRequired: change.reviewRequired
      })),
      diff: diff.stdout.toString('utf8')
    });
  }
  return result;
}
function reviewDigest(commands) {
  const canonical = commands.map(command => ({
    ref: command.ref,
    old: command.old,
    new: command.new,
    base: command.base,
    isNewBranch: command.isNewBranch,
    commitCount: command.commitCount,
    commits: command.commits,
    history: command.history,
    changes: command.changes,
    diff: command.diff
  }));
  return crypto.createHash('sha256').update(JSON.stringify(canonical)).digest('hex');
}
function verifyReviewDigest(staged) {
  if (!staged || !/^[a-f0-9]{64}$/.test(staged.reviewSha256 || '') || reviewDigest(staged.commands) !== staged.reviewSha256) {
    fail(409, 'The staged Git review changed and is no longer valid.');
  }
}
async function stagePush({ grant, repo, token, body, headers, signal, assert }) {
  if (!repoAllowed(grant, repo)) fail(403, 'Repository is outside this grant.');
  if (!grant.gitWrite) fail(403, 'Git push is blocked for this grant.');
  if (typeof assert === 'function') assert();
  const commands = parseCommands(body, grant);
  const staging = await createStaging(token, repo);
  try {
    await fetchAndMirror(staging, token, signal);
    await checkStagingSize(staging);
    if (typeof assert === 'function') assert();
    const backend = await runHttpBackend(staging, body, headers);
    await checkStagingSize(staging);
    if (typeof assert === 'function') assert();
    for (const command of commands) {
      const ref = await git(['--git-dir=' + staging.repoDir, 'rev-parse', command.ref], { timeout: 10000, allowFailure: true, signal });
      if (ref.code !== 0 || ref.stdout.toString('utf8').trim() !== command.new) fail(409, 'The push could not be staged. Refresh the branch and try again.');
    }
    const inspected = await inspect(staging, token, grant, repo, commands, signal);
    const automatic = grant.gitApproval === false;
    if (automatic) {
      for (const command of inspected) {
        if (!autoGitAllowed(command.historyChanges, command.commitCount, command.isNewBranch) || command.history.some(commit => commit.findings && commit.findings.length)) {
          fail(403, 'Automatic approval allows only small, fast-forward documentation changes with clean messages. Enable manual Git approval for this push.');
        }
      }
    }
    if (typeof assert === 'function') assert();
    return { staging, commands: inspected, backend, automatic, repo, reviewSha256: reviewDigest(inspected) };
  } catch (error) {
    try {
      fs.rmSync(staging.dir, { recursive: true, force: true });
    } catch {}
    releaseStaging(staging);
    throw error;
  }
}
async function pushStaged(staged, token, github, signal) {
  verifyReviewDigest(staged);
  const env = gitEnvironment(token, staged.staging.dir);
  for (const command of staged.commands) {
    assertSignal(signal);
    let current = null;
    try {
      current = await github.json('/repos/' + staged.repo.split('/').map(encodeURIComponent).join('/') + '/git/ref/heads/' + command.branch.split('/').map(encodeURIComponent).join('/'), { signal });
    } catch (error) {
      if (error.status !== 404) throw error;
    }
    const currentSha = current && current.object && current.object.sha;
    if (command.old === zeroSha ? currentSha : currentSha !== command.old) fail(409, 'The remote branch changed after approval. Review a new push.');
  }
  const args = ['--git-dir=' + staged.staging.repoDir, 'push', '--atomic', '--porcelain'];
  for (const command of staged.commands) args.push('--force-with-lease=' + command.ref + ':' + (command.old === zeroSha ? '' : command.old));
  args.push('origin');
  for (const command of staged.commands) args.push(command.new + ':' + command.ref);
  assertSignal(signal);
  const result = await git(args, { env, timeout: 120000, allowFailure: true, signal });
  if (result.code !== 0) fail(409, 'GitHub rejected the exact push. The branch may have changed or the pack may be incomplete.');
  const refs = [];
  for (const command of staged.commands) {
    assertSignal(signal);
    const verified = await github.json('/repos/' + staged.repo.split('/').map(encodeURIComponent).join('/') + '/git/ref/heads/' + command.branch.split('/').map(encodeURIComponent).join('/'), { signal });
    if (!verified || !verified.object || verified.object.sha !== command.new) fail(502, 'The Git push could not be verified.');
    refs.push({ ref: command.ref, old: command.old, new: command.new });
  }
  return { repo: staged.repo, refs };
}
function cleanup(staged) {
  if (!staged || !staged.staging) return;
  try {
    if (staged.staging.dir) fs.rmSync(staged.staging.dir, { recursive: true, force: true });
  } catch {}
  releaseStaging(staged.staging);
}
module.exports = { cleanup, parseCommands, pushStaged, reviewDigest, stagePush, stagingStats, verifyReviewDigest };