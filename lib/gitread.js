const { fail, zeroSha } = require('./util');
const { checkBranch } = require('./policy');

const upstreamOrigin = (process.env.KEYROOM_GIT_UPSTREAM_ORIGIN || 'https://github.com').replace(/\/$/, '');
const maxAdvertisementBytes = 8 * 1024 * 1024;
const maxUploadBytes = 16 * 1024 * 1024;

function packet(payload) {
  const body = Buffer.isBuffer(payload) ? payload : Buffer.from(payload, 'utf8');
  return Buffer.concat([Buffer.from((body.length + 4).toString(16).padStart(4, '0'), 'ascii'), body]);
}
function packets(buffer) {
  const result = [];
  let offset = 0;
  while (offset < buffer.length) {
    if (offset + 4 > buffer.length) fail(502, 'Git returned a truncated packet.');
    const lengthText = buffer.subarray(offset, offset + 4).toString('ascii');
    if (!/^[0-9a-fA-F]{4}$/.test(lengthText)) fail(502, 'Git returned an invalid packet length.');
    if (lengthText === '0000') {
      result.push({ flush: true });
      offset += 4;
      continue;
    }
    if (lengthText === '0001' || lengthText === '0002') fail(502, 'Git protocol delimiters are not supported.');
    const length = parseInt(lengthText, 16);
    if (length < 4 || offset + length > buffer.length) fail(502, 'Git returned a truncated packet.');
    result.push({ data: buffer.subarray(offset + 4, offset + length) });
    offset += length;
  }
  return result;
}
async function fetchAdvertisement(repo, token, signal, service = 'git-upload-pack') {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error('timeout')), 30000);
  const abort = () => controller.abort(signal && signal.reason ? signal.reason : new Error('aborted'));
  if (signal) {
    if (signal.aborted) abort();
    else signal.addEventListener('abort', abort, { once: true });
  }
  try {
    const response = await fetch(upstreamOrigin + '/' + repo.split('/').map(encodeURIComponent).join('/') + '.git/info/refs?service=' + encodeURIComponent(service), {
      headers: {
        Authorization: 'Basic ' + Buffer.from('x-access-token:' + token).toString('base64'),
        'User-Agent': 'githubaccess-brokerxom'
      },
      redirect: 'manual',
      signal: controller.signal
    });
    if (response.status !== 200) {
      if (response.body) await response.body.cancel();
      fail(502, 'Could not read the repository refs.');
    }
    const reader = response.body ? response.body.getReader() : null;
    const chunks = [];
    let size = 0;
    if (reader) {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.length;
        if (size > maxAdvertisementBytes) {
          await reader.cancel();
          fail(413, 'The repository has too many refs to clone safely.');
        }
        chunks.push(Buffer.from(value));
      }
    }
    return parseAdvertisement(Buffer.concat(chunks, size), service);
  } catch (error) {
    if (error.status) throw error;
    if (signal && signal.aborted) fail(409, 'The operation stopped because access was revoked or expired.');
    fail(502, 'Could not read the repository refs.');
  } finally {
    clearTimeout(timer);
    if (signal) signal.removeEventListener('abort', abort);
  }
}
function parseAdvertisement(buffer, service = 'git-upload-pack') {
  const parsed = packets(buffer);
  if (!parsed.length || parsed[0].flush || !parsed[0].data || parsed[0].data.toString('utf8') !== '# service=' + service + '\n') fail(502, 'GitHub returned an invalid Git service advertisement.');
  const refs = new Map();
  let capabilities = [];
  let headTarget = '';
  for (let index = 1; index < parsed.length; index++) {
    const item = parsed[index];
    if (item.flush) continue;
    if (!item.data) continue;
    const nul = item.data.indexOf(0);
    const line = item.data.subarray(0, nul < 0 ? item.data.length : nul).toString('utf8').replace(/\n$/, '');
    const match = line.match(/^([0-9a-f]{40}) ([^\s]+)$/);
    if (!match) continue;
    if (nul >= 0) {
      const text = item.data.subarray(nul + 1).toString('utf8').replace(/\n$/, '');
      capabilities = text.split(' ').filter(Boolean);
      const symref = capabilities.find(value => value.startsWith('symref=HEAD:'));
      if (symref) headTarget = symref.slice('symref=HEAD:'.length);
    }
    refs.set(match[2], match[1]);
  }
  return { refs, capabilities, headTarget };
}
function branchAllowed(grant, branch) {
  try {
    checkBranch(grant, branch);
    return true;
  } catch {
    return false;
  }
}
function allowedRefs(grant, refs) {
  const result = new Map();
  for (const [ref, sha] of refs) {
    if (!ref.startsWith('refs/heads/')) continue;
    const branch = ref.slice('refs/heads/'.length);
    if (branchAllowed(grant, branch)) result.set(ref, sha);
  }
  return result;
}
function safeCapabilities(capabilities, service = 'git-upload-pack') {
  const result = [];
  const receive = service === 'git-receive-pack';
  const allowedReceive = new Set(['report-status', 'report-status-v2', 'side-band-64k', 'quiet', 'atomic', 'ofs-delta', 'object-format=sha1']);
  for (const capability of capabilities) {
    if (receive && !allowedReceive.has(capability) && !capability.startsWith('agent=')) continue;
    if (!receive && ['filter', 'shallow', 'deepen-since', 'deepen-not', 'deepen-relative', 'allow-tip-sha1-in-want', 'allow-reachable-sha1-in-want', 'include-tag'].includes(capability)) continue;
    if (capability.startsWith('symref=')) continue;
    if (capability.length > 200 || /[\x00-\x20\x7f]/.test(capability)) continue;
    result.push(capability);
  }
  return [...new Set(result)];
}
function buildAdvertisement(grant, advertisement, service = 'git-upload-pack') {
  if (service === 'git-upload-pack' && (grant.prefix || grant.blockedPaths.length)) fail(403, 'Git clone/fetch cannot enforce file path restrictions. Remove the prefix and blocked paths or use the simple file tool.');
  const allowed = allowedRefs(grant, advertisement.refs);
  if (service === 'git-upload-pack' && !allowed.size) fail(403, 'No repository branches are available to this Git grant.');
  let headBranch = '';
  if (service === 'git-upload-pack') {
    if (advertisement.headTarget.startsWith('refs/heads/')) {
      const candidate = advertisement.headTarget.slice('refs/heads/'.length);
      if (allowed.has('refs/heads/' + candidate)) headBranch = candidate;
    }
    if (!headBranch && allowed.has('refs/heads/' + grant.branch)) headBranch = grant.branch;
  }
  const lines = [];
  if (service === 'git-upload-pack' && headBranch) lines.push({ ref: 'HEAD', sha: allowed.get('refs/heads/' + headBranch) });
  for (const [ref, sha] of allowed) lines.push({ ref, sha });
  if (service === 'git-receive-pack' && !lines.length) lines.push({ ref: 'capabilities^{}', sha: zeroSha });
  const capabilities = safeCapabilities(advertisement.capabilities, service);
  if (service === 'git-upload-pack' && headBranch) capabilities.unshift('symref=HEAD:refs/heads/' + headBranch);
  if (!capabilities.some(capability => capability.startsWith('agent='))) capabilities.push('agent=githubaccess-brokerxom');
  const chunks = [packet('# service=' + service + '\n'), Buffer.from('0000', 'ascii')];
  lines.forEach((line, index) => {
    const suffix = index === 0 ? '\0' + capabilities.join(' ') : '';
    chunks.push(packet(line.sha + ' ' + line.ref + suffix + '\n'));
  });
  chunks.push(Buffer.from('0000', 'ascii'));
  return { body: Buffer.concat(chunks), allowed };
}
async function advertiseUploadPack(grant, repo, token, signal) {
  return buildAdvertisement(grant, await fetchAdvertisement(repo, token, signal, 'git-upload-pack'), 'git-upload-pack');
}
async function advertiseReceivePack(grant, repo, token, signal) {
  return buildAdvertisement(grant, await fetchAdvertisement(repo, token, signal, 'git-receive-pack'), 'git-receive-pack');
}
function parseWants(body) {
  if (!Buffer.isBuffer(body) || !body.length || body.length > maxUploadBytes) fail(413, 'The Git fetch request is too large.');
  const parsed = packets(body);
  const wants = [];
  let inWants = true;
  for (const item of parsed) {
    if (item.flush) {
      if (!wants.length) fail(400, 'The Git fetch did not request a branch.');
      break;
    }
    if (!item.data) continue;
    const line = item.data.toString('utf8').replace(/\n$/, '');
    if (inWants && line.startsWith('want ')) {
      if (wants.length >= 64) fail(413, 'The Git fetch requests too many objects.');
      if (!/^want [0-9a-f]{40}(?: [\x21-\x7e]+)*$/.test(line)) fail(400, 'The Git fetch has an invalid want line.');
      const sha = line.slice(5, 45);
      if (sha === zeroSha) fail(400, 'The Git fetch requests an invalid object.');
      wants.push(sha);
      continue;
    }
    inWants = false;
    if (line === 'done' || line.startsWith('have ') || line === 'deepen-relative' || line === 'deepen-not ' || line === '') continue;
    if (/^(?:filter|deepen|shallow|deepen-since|deepen-not)\b/.test(line)) fail(403, 'Shallow, filtered and partial Git fetches are not allowed.');
    if (line.startsWith('want ')) fail(400, 'The Git fetch has invalid command ordering.');
  }
  if (!wants.length) fail(400, 'The Git fetch did not request a branch.');
  return wants;
}
async function validateUploadPack(grant, repo, token, body, signal) {
  if (grant.prefix || grant.blockedPaths.length) fail(403, 'Git clone/fetch cannot enforce file path restrictions. Remove the prefix and blocked paths or use the simple file tool.');
  const wants = parseWants(body);
  const advertisement = await fetchAdvertisement(repo, token, signal);
  const allowed = allowedRefs(grant, advertisement.refs);
  if (!allowed.size) fail(403, 'No repository branches are available to this Git grant.');
  const tips = new Set(allowed.values());
  for (const want of wants) {
    if (!tips.has(want)) fail(403, 'Git fetch requested an object outside the currently allowed branches. Retry the fetch.');
  }
  return true;
}
module.exports = {
  advertiseReceivePack,
  advertiseUploadPack,
  allowedRefs,
  buildAdvertisement,
  fetchAdvertisement,
  maxUploadBytes,
  parseWants,
  validateUploadPack
};
