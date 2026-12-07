const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const http = require('http');
const { Readable } = require('stream');
const {
  RateLimiter,
  bearer,
  cleanText,
  clientAddress,
  configuredOrigin,
  configuredOriginList,
  configuredOrigins,
  digest,
  fail,
  isSecureRequest,
  now,
  parseBasic,
  parseCookies,
  random,
  readBuffer,
  readJson,
  requireCookieMutation,
  safeEqual,
  sameOrigin,
  securityHeaders,
  send,
  sendText,
  sha1,
  zeroSha
} = require('./lib/util');
const { AuditLog } = require('./lib/audit');
const { GitHub } = require('./lib/github');
const { FileService } = require('./lib/files');
const { cleanup: cleanupGit, pushStaged, stagePush } = require('./lib/gitpush');
const { TunnelManager, hostedBrokerOrigins } = require('./lib/tunnel');
const { TokenVault, wipe: wipeTokenVault } = require('./lib/token-vault');
const { advertiseReceivePack, advertiseUploadPack, maxUploadBytes, validateUploadPack } = require('./lib/gitread');
const { lineDiff } = require('./lib/textdiff');
const {
  autoApiAllowed,
  autoFileAllowed,
  canonicalApiPath,
  checkBranch,
  checkFileScope,
  checkPath,
  hardProtected,
  hardProtectedApi,
  isAccountApi,
  isGraphql,
  apiContentPath,
  apiRepo,
  matchingRules,
  parseRules,
  repoAllowed,
  scanText,
  sensitiveApi,
  sensitiveAccountApi,
  sensitiveConfig,
  validBranch,
  validRepo
} = require('./lib/policy');

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.KEYROOM_HOST || '0.0.0.0';
const BASE_PUBLIC_ORIGINS = configuredOrigins();
const OWNER_ORIGINS = configuredOriginList('KEYROOM_OWNER_ORIGIN');
const CONFIGURED_ACCESS_ORIGINS = configuredOriginList('KEYROOM_ACCESS_ORIGIN');
const GIT_ORIGIN = configuredOrigin('KEYROOM_GIT_ORIGIN') || configuredOrigin('RENDER_EXTERNAL_URL');
const ACCESS_ORIGINS = [...new Set([...CONFIGURED_ACCESS_ORIGINS, ...(GIT_ORIGIN ? [GIT_ORIGIN] : [])])];
const SEPARATED_PORTALS = OWNER_ORIGINS.length > 0 && CONFIGURED_ACCESS_ORIGINS.length > 0;
const PUBLIC_ORIGINS = [...new Set([...BASE_PUBLIC_ORIGINS, ...OWNER_ORIGINS, ...ACCESS_ORIGINS, ...(GIT_ORIGIN ? [GIT_ORIGIN] : [])])];
const PUBLIC_ORIGIN = PUBLIC_ORIGINS[0] || '';
let runtimeAccessOrigin = '';
let tunnelEverStarted = false;
let tunnelManager = null;
const staticPublicOriginValues = new Set(String(process.env.KEYROOM_PUBLIC_ORIGINS || '').split(',').map(value => value.trim()).filter(Boolean));
function updateRuntimeOrigin(origin) {
  runtimeAccessOrigin = origin;
  if (origin) tunnelEverStarted = true;
  const values = new Set(staticPublicOriginValues);
  if (origin) values.add(origin);
  process.env.KEYROOM_PUBLIC_ORIGINS = [...values].join(',');
}
const production = process.env.NODE_ENV === 'production' || process.env.KEYROOM_PRODUCTION === '1';
if (production) {
  if (!PUBLIC_ORIGIN.startsWith('https://') || PUBLIC_ORIGINS.some(origin => !origin.startsWith('https://'))) throw new Error('Production requires HTTPS public origins.');
  if (GIT_ORIGIN && !GIT_ORIGIN.startsWith('https://')) throw new Error('Production Git origin must use HTTPS.');
  if (!SEPARATED_PORTALS) throw new Error('Production requires separate owner and recipient portal origins.');
  if (OWNER_ORIGINS.some(origin => ACCESS_ORIGINS.includes(origin))) throw new Error('Owner and recipient portal origins must be different.');
  if (HOST !== '0.0.0.0' && HOST !== '127.0.0.1') throw new Error('Unsupported host binding.');
}
const OWNER_IDLE_MS = 30 * 60 * 1000;
const OWNER_LIFETIME_MS = 8 * 60 * 60 * 1000;
const PENDING_MS = 5 * 60 * 1000;
const RESULT_MS = 15 * 60 * 1000;
const RESULT_MEMORY_LIMIT = 64 * 1024 * 1024;
const RESULT_BODY_LIMIT = 512 * 1024;
const sessions = new Map();
const grants = new Map();
const credentialGrants = new Map();
const pending = new Map();
const pairedCredentials = new Map();
const nonces = new Map();
const limiter = new RateLimiter();
const audit = new AuditLog();
const uploadFiles = new Set();
const handoffs = new Map();
const startedAt = now();
const tokenVault = new TokenVault();
let activeGitBodies = 0;
const gitBodyBudget = 256 * 1024 * 1024;
let storedApiRules = 0;
const ownerApiRules = new Map();
function githubTokenKind(token) {
  if (/^github_pat_[A-Za-z0-9_]{10,255}$/.test(token)) return 'fine-grained';
  if (/^ghp_[A-Za-z0-9]{10,255}$/.test(token)) return 'classic';
  return '';
}
function tokenContext(id, login) {
  return 'githubaccess-brokerxom token vault\n' + id + '\n' + login;
}
function ownerClientHash(req) {
  const agent = String(req.headers['user-agent'] || '').slice(0, 400);
  const address = process.env.KEYROOM_BIND_OWNER_IP === '1' ? clientAddress(req) : '';
  return digest('githubaccess-brokerxom owner client\n' + agent + '\n' + address);
}
function revokeOwner(session, reason) {
  if (!session) return;
  for (const grant of grants.values()) if (grant.owner === session.id) revoke(grant, reason);
  sessions.delete(session.id);
  wipeTokenVault(session.tokenVault);
}
function tokenFor(session) {
  try {
    return tokenVault.open(session.tokenVault, tokenContext(session.id, session.login));
  } catch {
    revokeOwner(session, 'token_vault_failed');
    fail(401, 'The protected token vault could not be opened. Connect GitHub again.');
  }
}
function createOwnerSession(id, token, user, tokenKind, scopes, clientHash) {
  const hash = digest(id);
  const session = {
    id: hash,
    login: user.login,
    tokenKind,
    tokenScopes: scopes,
    tokenFingerprint: tokenVault.fingerprint(token),
    tokenVault: tokenVault.seal(token, tokenContext(hash, user.login)),
    clientHash,
    expires: now() + OWNER_LIFETIME_MS,
    lastUsed: now()
  };
  Object.defineProperty(session, 'token', { enumerable: false, get() { return tokenFor(this); } });
  sessions.set(hash, session);
  return session;
}
function tokenScopes(headers) {
  const value = headers && typeof headers.get === 'function' ? String(headers.get('x-oauth-scopes') || '') : '';
  return [...new Set(value.split(',').map(scope => scope.trim()).filter(scope => /^[a-z0-9:_-]{1,80}$/i.test(scope)))].slice(0, 60);
}
function reserveGitBody(req) {
  const length = Number(req.headers['content-length'] || 0);
  const size = Number.isFinite(length) && length > 0 ? Math.min(length, 100 * 1024 * 1024) : 100 * 1024 * 1024;
  if (activeGitBodies + size > gitBodyBudget) fail(429, 'Too many Git pushes are being uploaded. Try again shortly.');
  activeGitBodies += size;
  return size;
}
function releaseGitBody(size) {
  activeGitBodies = Math.max(0, activeGitBodies - size);
}

function publicOrigin() {
  return PUBLIC_ORIGIN || '';
}
function accessOrigin() {
  return ACCESS_ORIGINS[0] || '';
}
function ownerOrigin() {
  return OWNER_ORIGINS[0] || '';
}
function validOrigin(value, exact) {
  try {
    const parsed = new URL(value);
    if (!['http:', 'https:'].includes(parsed.protocol)) return '';
    if (exact && parsed.origin !== value) return '';
    return parsed.origin;
  } catch {
    return '';
  }
}
function loopbackRequest(req) {
  const address = String(req.socket.remoteAddress || '').replace(/^::ffff:/, '');
  return address === '127.0.0.1' || address === '::1';
}
function requestHostOrigin(req) {
  let host = String(req.headers.host || '');
  const trustedProxy = process.env.KEYROOM_TRUST_PROXY === '1' || loopbackRequest(req);
  if (trustedProxy) host = String(req.headers['x-forwarded-host'] || '').split(',')[0].trim() || host;
  if (!host || host.length > 300 || /[\/\s]/.test(host)) return '';
  const forwardedProto = trustedProxy ? String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() : '';
  const protocol = forwardedProto || (req.socket.encrypted ? 'https' : 'http');
  if (!['http', 'https'].includes(protocol)) return '';
  return protocol + '://' + host;
}
function requestSourceOrigin(req) {
  const headerOrigin = typeof req.headers.origin === 'string' ? req.headers.origin : '';
  if (headerOrigin) return validOrigin(headerOrigin, true) || '';
  const referer = typeof req.headers.referer === 'string' ? req.headers.referer : '';
  if (referer) return validOrigin(referer, false) || '';
  return null;
}
function originHost(origin) {
  try {
    return new URL(origin).host;
  } catch {
    return '';
  }
}
function loopbackOrigin(origin) {
  try {
    const hostname = new URL(origin).hostname;
    return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]';
  } catch {
    return false;
  }
}
function requestPortal(req) {
  const hostOrigin = requestHostOrigin(req);
  const sourceOrigin = requestSourceOrigin(req);
  if (SEPARATED_PORTALS) {
    const hostPortal = OWNER_ORIGINS.includes(hostOrigin) ? 'owner' : ACCESS_ORIGINS.includes(hostOrigin) ? 'access' : 'unknown';
    if (sourceOrigin === null) return hostPortal;
    if (!sourceOrigin) return 'unknown';
    const sourcePortal = OWNER_ORIGINS.includes(sourceOrigin) ? 'owner' : ACCESS_ORIGINS.includes(sourceOrigin) ? 'access' : 'unknown';
    if (sourcePortal === 'unknown' || hostPortal === 'unknown') return 'unknown';
    return hostPortal === sourcePortal ? hostPortal : 'unknown';
  }
  if (runtimeAccessOrigin && originHost(hostOrigin) === originHost(runtimeAccessOrigin)) {
    if (sourceOrigin === null) return 'access';
    if (!sourceOrigin || sourceOrigin !== runtimeAccessOrigin) return 'unknown';
    return 'access';
  }
  if (runtimeAccessOrigin) return loopbackOrigin(hostOrigin) ? 'both' : 'unknown';
  if (tunnelEverStarted) return loopbackOrigin(hostOrigin) ? 'both' : 'unknown';
  return 'both';
}
function requiredPortal(pathname, method) {
  if (pathname === '/style.css' || pathname === '/healthz') return 'shared';
  if (['/', '/owner', '/app.js', '/github-operations.json'].includes(pathname)) return 'owner';
  if (['/access', '/pair', '/recipient.js', '/pair.js'].includes(pathname)) return 'access';
  if (pathname.startsWith('/api/')) {
    if (pathname === '/api/connect' || pathname === '/api/session' || pathname === '/api/logout' || pathname === '/api/repos' || pathname === '/api/audit' || pathname === '/api/tunnel' || pathname === '/api/grants' || /^\/api\/grants\/[\w-]+\/(rotate|revoke)$/.test(pathname) || pathname === '/api/pending' || /^\/api\/pending\/[\w-]+(?:\/(?:approve|deny))?$/.test(pathname)) return 'owner';
    if (pathname === '/api/handoff') return method === 'POST' ? 'owner' : 'unknown';
    if (pathname === '/api/access' || pathname === '/api/account' || pathname === '/api/content' || pathname === '/api/pair' || /^\/api\/requests\/[\w-]+$/.test(pathname) || /^\/api\/handoff\/[\w-]+$/.test(pathname)) return 'access';
    return 'unknown';
  }
  if (pathname === '/github' || pathname.startsWith('/github/') || pathname === '/uploads' || pathname.startsWith('/uploads/') || pathname.startsWith('/git/')) return 'access';
  return 'unknown';
}
function portalAllows(actual, required) {
  return required === 'shared' || actual === 'both' || actual === required;
}
function ownerCookieName(req) {
  return isSecureRequest(req) ? '__Host-keyroom_owner' : 'keyroom_owner';
}
function ownerCookie(req, value, maxAge) {
  const secure = isSecureRequest(req);
  return ownerCookieName(req) + '=' + encodeURIComponent(value) + '; Path=/; Max-Age=' + maxAge + '; HttpOnly; SameSite=Strict' + (secure ? '; Secure' : '');
}
function sessionActive(session) {
  return session && session.expires > now() && session.lastUsed + OWNER_IDLE_MS > now();
}
function grantStatus(grant) {
  if (grant.revoked) return 'revoked';
  if (grant.expires <= now() || grant.lastUsed + grant.idleMs <= now()) return 'expired';
  if (grant.credentialMode === 'paired' && !grant.paired) return 'pending pairing';
  if (grant.requestsUsed >= (grant.maxRequests || 10000)) return 'used up';
  return 'active';
}
function publicGrant(grant) {
  return {
    id: grant.id,
    label: grant.label,
    gitOrigin: GIT_ORIGIN || runtimeAccessOrigin || accessOrigin() || publicOrigin(),
    accessOrigin: runtimeAccessOrigin || accessOrigin() || publicOrigin(),
    separatedPortals: SEPARATED_PORTALS,
    repos: grant.repos,
    branch: grant.branch,
    allowedBranches: grant.allowedBranches,
    blockedBranches: grant.blockedBranches,
    rateMax: grant.rateMax,
    rateWindowSec: grant.rateWindowSec,
    prefix: grant.prefix,
    blockedPaths: grant.blockedPaths,
    permissions: grant.permissions,
    approval: grant.approval,
    accountActions: grant.accountActions,
    accountApproval: grant.accountApproval,
    privateOnly: grant.privateOnly,
    customFields: grant.customFields,
    maxRequests: grant.maxRequests,
    requestsUsed: grant.requestsUsed,
    apiRules: grant.apiRules,
    apiApproval: grant.apiApproval,
    apiAccount: grant.apiAccount,
    apiSensitive: grant.apiSensitive,
    graphql: grant.graphql,
    gitRead: grant.gitRead,
    gitWrite: grant.gitWrite,
    gitApproval: grant.gitApproval,
    credentialMode: grant.credentialMode,
    paired: grant.paired,
    pairingExpires: grant.paired ? 0 : grant.pairingExpires || 0,
    created: grant.created,
    expires: grant.expires,
    idleMs: grant.idleMs,
    lastUsed: grant.lastUsed,
    status: grantStatus(grant)
  };
}
function auditFor(grant, action, details = {}) {
  audit.add(action, {
    owner: grant.owner,
    grant: grant.id,
    label: grant.label,
    ...details
  });
}
function revoke(grant, reason = 'revoked') {
  if (!grant || grant.revoked) return;
  grant.revoked = true;
  grant.epoch = (grant.epoch || 0) + 1;
  removeBearerCredential(grant);
  if (grant.credentialId) pairedCredentials.delete(grant.credentialId);
  for (const [id, handoff] of handoffs) if (handoff.grant === grant.id) handoffs.delete(id);
  for (const controller of grant.inflight || []) {
    try {
      controller.abort(new Error(reason));
    } catch {}
  }
  for (const request of pending.values()) {
    if (request.grant !== grant) continue;
    if (request.status === 'pending') {
      request.status = 'revoked';
      request.error = 'The access grant was revoked.';
      cleanupRequest(request);
    } else if (request.status === 'approved') {
      cleanupRequest(request);
      request.error = 'The access grant was revoked.';
    }
  }
  auditFor(grant, reason, { outcome: 'success' });
}
function ownerFrom(req) {
  const header = req.headers['x-keyroom-owner'];
  const cookies = parseCookies(req.headers.cookie);
  const cookie = cookies.__Host_keyroom_owner || cookies.keyroom_owner || '';
  const id = typeof header === 'string' && header ? header : cookie;
  const viaCookie = !(typeof header === 'string' && header) && Boolean(cookie);
  if (!id) fail(401, 'Connect GitHub again.');
  const hash = digest(id);
  const session = sessions.get(hash);
  if (!sessionActive(session)) {
    if (session) revokeOwner(session, 'session_expired');
    fail(401, 'Your owner session ended. Connect GitHub again.');
  }
  if (!session.clientHash || !safeEqual(session.clientHash, ownerClientHash(req))) {
    audit.add('owner_session_client_rejected', { owner: session.id, login: session.login, outcome: 'rejected' });
    revokeOwner(session, 'session_client_changed');
    fail(401, 'This owner session belongs to a different browser. Connect GitHub again.');
  }
  session.lastUsed = now();
  return { session, viaCookie };
}
function requireOwner(req) {
  const context = ownerFrom(req);
  requireCookieMutation(req, context.viaCookie);
  return context.session;
}
function checkGrant(grant, session) {
  if (!grant || grant.revoked || grant.expires <= now() || grant.lastUsed + grant.idleMs <= now()) fail(401, 'This access key is invalid, expired, or revoked.');
  if (grant.credentialMode === 'paired' && !grant.paired) fail(401, 'This grant has not completed device pairing.');
  if (session && (!sessionActive(session) || session.expires <= now())) {
    revokeOwner(session, 'session_expired');
    fail(401, 'The owner session has ended.');
  }
}
function operation(grant) {
  const session = sessions.get(grant.owner);
  checkGrant(grant, session);
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(new Error('operation timeout')), Math.max(1000, Math.min(180000, grant.expires - now(), grant.lastUsed + grant.idleMs - now())));
  if (!grant.inflight) grant.inflight = new Set();
  grant.inflight.add(controller);
  const epoch = grant.epoch || 0;
  let done = false;
  return {
    signal: controller.signal,
    assert() {
      checkGrant(grant, sessions.get(grant.owner));
      if (grant.revoked || grant.epoch !== epoch) fail(409, 'The operation was cancelled.');
    },
    done() {
      if (done) return;
      done = true;
      clearTimeout(timeout);
      if (grant.inflight) grant.inflight.delete(controller);
    }
  };
}
function verifyPairedProof(grant, req) {
  const keyId = String(req.headers['x-keyroom-key'] || '');
  const proof = String(req.headers['x-keyroom-proof'] || '');
  if (!keyId || !proof) fail(401, 'Device proof is required.');
  const parts = proof.split('.');
  if (parts.length !== 4 || parts[0] !== 'v1') fail(401, 'Invalid device proof.');
  const timestamp = Number(parts[1]);
  const nonce = parts[2];
  if (!Number.isInteger(timestamp) || Math.abs(now() - timestamp) > 120000 || !/^[A-Za-z0-9_-]{16,80}$/.test(nonce)) fail(401, 'Expired device proof.');
  const nonceKey = keyId + ':' + nonce;
  if (nonces.has(nonceKey)) fail(401, 'Device proof was already used.');
  let signature;
  try {
    signature = Buffer.from(parts[3], 'base64url');
  } catch {
    fail(401, 'Invalid device signature.');
  }
  const proofOrigins = [...new Set([...PUBLIC_ORIGINS, ...(runtimeAccessOrigin ? [runtimeAccessOrigin] : [])])];
  const proofHosts = proofOrigins.length ? proofOrigins.map(origin => new URL(origin).host) : [String(req.headers.host || '')];
  let valid = false;
  for (const proofHost of proofHosts) {
    const payload = ['v1', String(timestamp), nonce, req.method, req.url, proofHost].join('\n');
    try {
      if (crypto.verify('sha256', Buffer.from(payload), { key: grant.publicKey, dsaEncoding: 'ieee-p1363' }, signature)) {
        valid = true;
        break;
      }
    } catch {}
  }
  if (!valid) fail(401, 'Invalid device signature.');
  if (nonces.size >= 200000) {
    for (const [key, expires] of nonces) if (expires < now()) nonces.delete(key);
    if (nonces.size >= 200000) fail(429, 'Too many device proofs are active. Try again shortly.');
  }
  nonces.set(nonceKey, now() + 180000);
  return keyId;
}
function grantFrom(req, providedKey) {
  let grant;
  const supplied = providedKey || bearer(req);
  if (supplied) {
    grant = credentialGrants.get(digest(supplied));
    if (grant && grant.credentialMode !== 'bearer') fail(401, 'This grant requires a paired device.');
  } else if (req.headers['x-keyroom-key']) {
    const keyId = String(req.headers['x-keyroom-key']);
    grant = pairedCredentials.get(keyId);
    if (!grant || !grant.publicKey || grant.credentialId !== keyId) fail(401, 'This paired device is not recognized.');
    verifyPairedProof(grant, req);
  }
  const session = grant && sessions.get(grant.owner);
  checkGrant(grant, session);
  if (grant) req.authenticatedGrant = grant;
  if (!session || !sessionActive(session)) {
    if (grant) revoke(grant, 'session_expired');
    fail(401, 'The owner session has ended.');
  }
  const maxRequests = grant.maxRequests || 10000;
  if (grant.requestsUsed >= maxRequests) fail(401, 'This access key is invalid, expired, or revoked.');
  const rateMax = grant.rateMax || 60;
  const windowMs = grant.rateWindowSec * 1000;
  const cutoff = now() - windowMs;
  grant.recentRequests = grant.recentRequests.filter(time => time > cutoff);
  if (grant.recentRequests.length >= rateMax) {
    const error = new Error('Rate limit reached. Try again after the current time window.');
    error.status = 429;
    error.retryAfter = Math.max(1, Math.ceil((grant.recentRequests[0] + windowMs - now()) / 1000));
    throw error;
  }
  grant.recentRequests.push(now());
  grant.requestsUsed++;
  req.authenticatedGrant = grant;
  req.grantSession = session;
  return { grant, session };
}
function createGrant(body, session) {
  if ([...grants.values()].filter(grant => grant.owner === session.id && !grant.revoked).length >= 100) fail(429, 'This owner has too many active grants. Revoke unused access first.');
  if (grants.size >= 2000) fail(429, 'The broker has too many grants. Try again later.');
  if (!Array.isArray(body.repos) || body.repos.length > 25 || body.repos.some(repo => !validRepo(repo))) fail(400, 'Select up to 25 valid repositories.');
  const branch = typeof body.branch === 'string' && body.branch.trim() ? body.branch.trim() : 'main';
  if (!validBranch(branch)) fail(400, 'Enter a valid default branch.');
  const allowedBranches = Array.isArray(body.allowedBranches) ? [...new Set(body.allowedBranches)] : [];
  const blockedBranches = Array.isArray(body.blockedBranches) ? [...new Set(body.blockedBranches)] : [];
  if (allowedBranches.length > 100 || blockedBranches.length > 100 || [...allowedBranches, ...blockedBranches].some(item => !validBranch(item))) fail(400, 'Use up to 100 valid branch names per list.');
  const prefix = typeof body.prefix === 'string' ? body.prefix.trim().replace(/\/$/, '') : '';
  if (prefix) checkPath(prefix);
  const blockedPaths = Array.isArray(body.blockedPaths) ? [...new Set(body.blockedPaths)] : [];
  if (blockedPaths.length > 30) fail(400, 'Use up to 30 blocked paths.');
  for (const blocked of blockedPaths) checkPath(blocked);
  const customFields = Array.isArray(body.customFields) ? body.customFields : [];
  if (customFields.length > 10 || customFields.some(field => !field || typeof field.name !== 'string' || !field.name.trim() || field.name.length > 40 || typeof field.value !== 'string' || !field.value.trim() || field.value.length > 200)) fail(400, 'Use up to 10 custom fields with short text values.');
  for (const field of customFields) {
    if (scanText(field.name + '\n' + field.value).hard) fail(400, 'Custom fields must not contain credentials or private keys.');
  }
  const rateMax = body.rateMax === undefined || Number(body.rateMax) === 0 ? 60 : Number(body.rateMax);
  const rateWindowSec = body.rateWindowSec === undefined ? 60 : Number(body.rateWindowSec);
  if (!Number.isInteger(rateMax) || rateMax < 1 || rateMax > 10000 || !Number.isInteger(rateWindowSec) || rateWindowSec < 1 || rateWindowSec > 86400) fail(400, 'Invalid rate limit.');
  const maxRequests = body.maxRequests === undefined || Number(body.maxRequests) === 0 ? 1000 : Number(body.maxRequests);
  if (!Number.isInteger(maxRequests) || maxRequests < 1 || maxRequests > 10000) fail(400, 'Invalid request limit.');
  const permissions = Array.isArray(body.permissions) ? [...new Set(body.permissions)] : [];
  if (permissions.some(permission => !['read', 'write', 'delete'].includes(permission))) fail(400, 'Invalid file action.');
  const accountActions = Array.isArray(body.accountActions) ? [...new Set(body.accountActions)] : [];
  if (accountActions.some(action => !['profile_name', 'create_repo'].includes(action))) fail(400, 'Invalid account action.');
  const apiRules = parseRules(body.apiRules || []);
  const ownerRules = (ownerApiRules.get(session.id) || 0) + apiRules.length;
  if (ownerRules > 10000 || storedApiRules + apiRules.length > 50000) fail(429, 'The broker has too many stored API rules. Revoke unused access first.');
  const gitRead = body.gitRead === true;
  const gitWrite = body.gitWrite === true;
  const credentialMode = body.credentialMode === 'paired' ? 'paired' : 'bearer';
  if (credentialMode === 'paired' && (gitRead || gitWrite)) fail(400, 'Device-paired browser access cannot use normal Git. Use a bearer grant with secure handoff for Git.');
  if (body.graphql === true && !(body.apiAccount === true && body.apiSensitive === true && body.apiApproval !== false)) fail(400, 'GraphQL requires account-wide API access, sensitive API access and manual API approval.');
  if (!permissions.length && !apiRules.some(rule => rule.effect === 'allow') && !gitRead && !gitWrite && !accountActions.length) fail(400, 'Select at least one account, file, Git, or API action.');
  if ((permissions.length || gitRead || gitWrite) && !body.repos.length) fail(400, 'Select a repository for file or Git access.');
  const duration = Number(body.duration);
  const idle = Number(body.idle);
  if (!Number.isInteger(duration) || duration < 1 || duration > 480 || !Number.isInteger(idle) || idle < 1 || idle > 480 || idle > duration) fail(400, 'Use a lifetime of 1-480 minutes and an idle timeout no longer than the lifetime.');
  const grant = {
    id: random(12),
    owner: session.id,
    label: typeof body.label === 'string' ? body.label.trim().slice(0, 60) || 'Untitled access' : 'Untitled access',
    repos: [...new Set(body.repos)],
    branch,
    allowedBranches,
    blockedBranches,
    prefix,
    blockedPaths,
    permissions,
    approval: body.approval !== false,
    accountActions,
    accountApproval: body.accountApproval !== false,
    privateOnly: body.privateOnly !== false,
    customFields: customFields.map(field => ({ name: field.name.trim(), value: field.value.trim() })),
    rateMax,
    rateWindowSec,
    recentRequests: [],
    maxRequests,
    requestsUsed: 0,
    apiRules,
    apiApproval: body.apiApproval !== false,
    apiAccount: body.apiAccount === true,
    apiSensitive: body.apiSensitive === true,
    graphql: body.graphql === true,
    gitRead,
    gitWrite,
    gitApproval: body.gitApproval !== false,
    credentialMode,
    paired: credentialMode === 'bearer',
    created: now(),
    expires: Math.min(now() + duration * 60000, session.expires),
    idleMs: idle * 60000,
    lastUsed: now(),
    revoked: false,
    epoch: 0,
    inflight: new Set()
  };
  storeGrant(grant);
  storedApiRules += apiRules.length;
  ownerApiRules.set(session.id, ownerRules);
  let credential = {};
  if (credentialMode === 'paired') {
    credential.code = random(24);
    credential.grantId = grant.id;
    grant.pairingCodeHash = digest(credential.code);
    grant.pairingExpires = now() + 15 * 60000;
  } else {
    credential.key = random();
    indexBearerCredential(credential.key, grant);
  }
  auditFor(grant, 'grant_created', {
    outcome: 'success',
    repos: grant.repos,
    permissions: grant.permissions,
    apiRules: grant.apiRules.length,
    gitRead,
    gitWrite,
    credentialMode
  });
  return { grant, credential };
}
function findGrantById(id) {
  return grants.get(id) || null;
}
function storeGrant(grant) {
  if (grants.has(grant.id)) fail(500, 'Could not allocate a unique access grant.');
  if (grants.size >= 2000) fail(429, 'The broker has too many grants. Try again later.');
  grants.set(grant.id, grant);
}
function indexBearerCredential(key, grant) {
  const hash = digest(key);
  grant.credentialDigest = hash;
  credentialGrants.set(hash, grant);
}
function removeBearerCredential(grant) {
  if (grant && grant.credentialDigest) credentialGrants.delete(grant.credentialDigest);
}
function pendingBytes(owner) {
  let total = 0;
  let global = 0;
  for (const request of pending.values()) {
    if (!['pending', 'processing'].includes(request.status)) continue;
    global += request.bytes || 0;
    if (request.owner === owner) total += request.bytes || 0;
  }
  return { owner: total, global };
}
function scrubRequest(request, preserveResult = false) {
  if (!request) return;
  if (request.staged) {
    cleanupGit(request.staged);
    request.staged = null;
  }
  if (request.bodyFile) {
    try {
      fs.rmSync(path.dirname(request.bodyFile), { recursive: true, force: true });
    } catch {}
    uploadFiles.delete(request.bodyFile);
    request.bodyFile = null;
  }
  if (request.op && typeof request.op === 'object') {
    request.op.content = undefined;
    request.op.bodyBuffer = undefined;
    request.op.bodyFile = undefined;
    if (request.op.bodyText !== undefined) request.op.bodyText = undefined;
  }
  request.bodyText = null;
  request.snapshot = null;
  request.diff = null;
  request.bytes = 0;
  if (!preserveResult) request.result = null;
}
function cleanupRequest(request, preserveResult = false) {
  scrubRequest(request, preserveResult);
}
function resultMemory() {
  let total = 0;
  for (const request of pending.values()) {
    if (request.result && typeof request.result.bodyBase64 === 'string') total += request.result.bodyBase64.length;
    else if (request.result) total += Buffer.byteLength(JSON.stringify(request.result));
  }
  return total;
}
function enforceResultMemory() {
  let total = resultMemory();
  if (total <= RESULT_MEMORY_LIMIT) return;
  const completed = [...pending.values()].filter(request => request.result && request.status !== 'pending' && request.status !== 'processing').sort((a, b) => a.created - b.created);
  for (const request of completed) {
    if (total <= RESULT_MEMORY_LIMIT) break;
    if (request.result && typeof request.result.bodyBase64 === 'string' && request.result.bodyBase64) {
      total -= request.result.bodyBase64.length;
      request.result.bodyBase64 = '';
      request.result.truncated = true;
      request.result.evicted = true;
    } else if (request.result) {
      total -= Buffer.byteLength(JSON.stringify(request.result));
      request.result = null;
    }
  }
}
function makePending(grant, type, operation, extra = {}, bytes = 0) {
  checkGrant(grant, sessions.get(grant.owner));
  for (const request of pending.values()) {
    if (request.status === 'pending' && request.created + PENDING_MS <= now()) {
      request.status = 'expired';
      cleanupRequest(request);
    }
  }
  if (pending.size >= 5000) {
    for (const [id, request] of pending) {
      if (request.status !== 'pending' && request.status !== 'processing') {
        cleanupRequest(request);
        pending.delete(id);
      }
    }
    if (pending.size >= 5000) fail(429, 'The broker is holding too many request results. Try again shortly.');
  }
  const memory = pendingBytes(grant.owner);
  const pendingCount = [...pending.values()].filter(request => request.status === 'pending').length;
  if (pendingCount >= 500) fail(429, 'The broker has too many pending approvals. Try again shortly.');
  if (bytes > 4 * 1024 * 1024) fail(413, 'This approval request is too large to retain safely.');
  const perGrant = [...pending.values()].filter(request => request.grant === grant && request.status === 'pending').length;
  const perOwner = [...pending.values()].filter(request => request.owner === grant.owner && request.status === 'pending').length;
  if (perGrant >= 20 || perOwner >= 100) fail(429, 'Too many pending approvals. Wait for existing requests to finish.');
  if (type === 'git' && [...pending.values()].filter(request => request.owner === grant.owner && request.status === 'pending' && request.type === 'git').length >= 2) fail(429, 'Too many staged Git pushes are waiting for approval.');
  if (memory.owner + bytes > 16 * 1024 * 1024 || memory.global + bytes > 32 * 1024 * 1024) fail(429, 'Pending approvals are using too much memory.');
  const id = random(16);
  const created = now();
  const request = {
    id,
    owner: grant.owner,
    grant,
    type,
    op: operation,
    opHash: digest(JSON.stringify(operation)),
    created,
    expires: Math.min(created + PENDING_MS, grant.expires),
    status: 'pending',
    bytes,
    ...extra
  };
  pending.set(id, request);
  auditFor(grant, 'approval_requested', {
    requestId: id,
    type,
    action: operation.action,
    repo: operation.repo,
    path: operation.path,
    method: operation.method,
    apiPath: operation.target
  });
  return request;
}
function proposedBlobSha(request) {
  if (request.type !== 'file' || request.op.action !== 'write' || typeof request.op.content !== 'string') return null;
  return sha1(Buffer.concat([Buffer.from('blob ' + Buffer.byteLength(request.op.content) + '\u0000'), Buffer.from(request.op.content)]));
}
function pendingSummary(request) {
  const summary = {
    id: request.id,
    type: request.type,
    action: request.op.action,
    repo: request.op.repo,
    path: request.op.path,
    branch: request.op.branch,
    method: request.op.method,
    target: request.op.target,
    name: request.op.name,
    private: request.op.private,
    grantLabel: request.grant.label,
    approvalHash: request.opHash,
    created: request.created,
    expires: request.expires,
    status: request.status
  };
  if (request.type === 'file') {
    summary.proposedBlobSha = proposedBlobSha(request);
    summary.baseHead = request.snapshot ? request.snapshot.head : null;
  }
  if (request.type === 'api') {
    summary.bodySha256 = request.op.bodySha256;
    summary.bodySize = request.op.bodySize;
  }
  if (request.type === 'git' && request.staged) {
    summary.refs = request.staged.commands.map(command => ({ ref: command.ref, old: command.old, new: command.new }));
    summary.reviewSha256 = request.staged.reviewSha256 || null;
  }
  return summary;
}
function pendingDetail(request) {
  const detail = {
    ...pendingSummary(request),
    grantId: request.grant.id,
    credentialMode: request.grant.credentialMode
  };
  if (request.type === 'file') {
    const snapshot = request.snapshot || {};
    const newSha = proposedBlobSha(request);
    return {
      ...detail,
      message: request.op.message,
      oldSha: snapshot.target ? snapshot.target.sha : null,
      newSha,
      proposedBlobSha: newSha,
      baseHead: snapshot.head || null,
      baseTree: snapshot.treeSha || null,
      targetSha: snapshot.target ? snapshot.target.sha : null,
      targetMode: snapshot.target ? snapshot.target.mode : null,
      oldContent: snapshot.baseBinary ? null : snapshot.baseContent || '',
      newContent: request.op.action === 'write' && typeof request.op.content === 'string' ? request.op.content : null,
      binary: Boolean(snapshot.baseBinary),
      diff: request.diff ? request.diff.text : '',
      diffTruncated: request.diff ? request.diff.truncated : false,
      transition: {
        repo: request.op.repo,
        branch: request.op.branch,
        oldHead: snapshot.head || null,
        oldBlob: snapshot.target ? snapshot.target.sha : null,
        newBlob: newSha
      },
      warnings: request.warnings || []
    };
  }
  if (request.type === 'git') {
    return {
      ...detail,
      repo: request.op.repo,
      refs: request.op.refs,
      commands: request.staged ? request.staged.commands.map(command => ({
        branch: command.branch,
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
      })) : []
    };
  }
  if (request.type === 'api') {
    return {
      ...detail,
      service: request.op.service,
      query: request.op.query,
      contentType: request.op.contentType,
      body: request.bodyText,
      bodySha256: request.op.bodySha256,
      bodySize: request.op.bodySize,
      warnings: request.warnings || []
    };
  }
  return {
    ...detail,
    name: request.op.name,
    private: request.op.private
  };
}
function validateAccount(grant, body) {
  const action = body && body.action;
  if (!['profile_name', 'create_repo'].includes(action) || !grant.accountActions.includes(action)) fail(403, 'This account action is blocked.');
  if (action === 'profile_name') {
    const name = cleanText(body.name, 100, 'display name');
    if (/[\r\n]/.test(name)) fail(400, 'Enter a single-line display name.');
    return { type: 'account', action, name };
  }
  const name = typeof body.name === 'string' ? body.name.trim() : '';
  if (!/^[A-Za-z0-9_.-]{1,100}$/.test(name) || name === '.' || name === '..') fail(400, 'Enter a valid repository name.');
  const isPrivate = body.private === true;
  if (grant.privateOnly && !isPrivate) fail(403, 'Only private repositories are allowed.');
  return { type: 'account', action, name, private: isPrivate };
}
async function performAccount(grant, operation, token, signal) {
  const github = new GitHub(token);
  if (operation.action === 'profile_name') {
    const result = await github.json('/user', {
      method: 'PATCH',
      body: { name: operation.name },
      signal
    });
    return { name: result.name };
  }
  if (operation.action === 'create_repo') {
    const result = await github.json('/user/repos', {
      method: 'POST',
      body: { name: operation.name, private: operation.private, auto_init: true },
      signal
    });
    return {
      name: result.name,
      full_name: result.full_name,
      html_url: result.html_url,
      private: result.private
    };
  }
  fail(400, 'Unknown account action.');
}
function apiResponse(result) {
  const headers = {
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'none'; sandbox"
  };
  const type = result.headers['content-type'];
  if (type && /^[\w.+-]+\/[\w.+-]+(?:;\s*[\w-]+=[\w .+-]+)*$/i.test(type)) headers['Content-Type'] = type;
  else headers['Content-Type'] = 'application/octet-stream';
  if (!/^application\/json\b/i.test(headers['Content-Type'])) headers['Content-Disposition'] = 'attachment';
  return { headers, body: result.body };
}
async function executeApi(grant, operation, token, signal) {
  if (!['api', 'uploads'].includes(operation.service)) fail(400, 'Invalid API service.');
  const github = new GitHub(token);
  const endpoint = operation.target + (operation.query ? '?' + operation.query : '');
  const limit = operation.service === 'uploads' ? 2 * 1024 * 1024 : 4 * 1024 * 1024;
  const response = await github.buffer(endpoint, {
    method: operation.method,
    body: operation.bodyBuffer,
    service: operation.service,
    headers: {
      ...(operation.contentType ? { 'Content-Type': operation.contentType } : {}),
      Accept: operation.accept || 'application/vnd.github+json'
    },
    signal,
    timeout: 30000
  }, limit);
  const headers = {};
  for (const name of ['content-type', 'etag', 'x-github-request-id', 'x-ratelimit-remaining', 'x-ratelimit-reset', 'retry-after']) {
    const value = response.headers.get(name);
    if (value) headers[name] = value;
  }
  return { status: response.status, headers, body: response.body };
}
function storeUpload(buffer) {
  if (uploadFiles.size >= 8) fail(429, 'Too many uploads are waiting for approval.');
  let total = 0;
  for (const file of uploadFiles) {
    try {
      total += fs.statSync(file).size;
    } catch {}
  }
  if (total + buffer.length > 64 * 1024 * 1024) fail(429, 'Pending uploads are using too much storage.');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'keyroom-upload-'));
  const file = path.join(dir, 'body');
  try {
    fs.writeFileSync(file, buffer, { mode: 0o600 });
  } catch (error) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {}
    throw error;
  }
  uploadFiles.add(file);
  return file;
}
function validateApiBody(grant, operation, buffer) {
  operation.bodySha256 = crypto.createHash('sha256').update(buffer).digest('hex');
  operation.bodySize = buffer.length;
  operation.bodyBuffer = buffer;
  if (operation.service === 'uploads') {
    operation.bodyFile = storeUpload(buffer);
    operation.bodyBuffer = null;
    return { text: null, warnings: ['Binary upload. Review the SHA-256, size, destination and content type.'] };
  }
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(buffer);
  } catch {
    fail(400, 'API write bodies must be valid UTF-8 text.');
  }
  if (operation.contentType && /json/i.test(operation.contentType) && text) {
    try {
      JSON.parse(text);
    } catch {
      fail(400, 'The JSON request body is invalid.');
    }
  }
  const scan = scanText(text);
  if (scan.hard) fail(403, 'The request body contains private key or credential material.');
  return { text, warnings: scan.findings };
}
async function guardApiContents(grant, repo, target, query, session, signal) {
  const filePath = apiContentPath(target);
  if (filePath === null || filePath === '') return;
  if (!repo) fail(403, 'A repository is required for this contents request.');
  const params = new URLSearchParams(query);
  const refs = params.getAll('ref');
  if (refs.length > 1) fail(400, 'Use only one ref for a contents request.');
  let branch = '';
  if (refs.length) {
    branch = refs[0].startsWith('refs/heads/') ? refs[0].slice('refs/heads/'.length) : refs[0];
    if (!validBranch(branch)) fail(403, 'Contents API requests must use an explicit branch, not a tag or commit.');
  } else {
    const info = await new GitHub(session.token).json('/repos/' + repo.split('/').map(encodeURIComponent).join('/'), { signal });
    branch = info && info.default_branch;
    if (!validBranch(branch)) fail(502, 'GitHub returned an invalid default branch.');
  }
  checkBranch(grant, branch);
  const service = new FileService(new GitHub(session.token));
  await service.resolve(repo, branch, filePath, signal, true);
}
async function approve(request, session, confirmation) {
  if (request.status !== 'pending') fail(404, 'This request is no longer pending.');
  if (request.expires <= now()) {
    request.status = 'expired';
    cleanupRequest(request);
    fail(400, 'This approval request expired.');
  }
  checkGrant(request.grant, sessions.get(request.grant.owner));
  if (confirmation && confirmation !== request.opHash) fail(409, 'The approval fingerprint does not match. Reload the request and review it again.');
  if (digest(JSON.stringify(request.op)) !== request.opHash) {
    request.status = 'invalid';
    cleanupRequest(request);
    fail(409, 'The approval request changed and is no longer valid.');
  }
  const op = operation(request.grant);
  request.status = 'processing';
  try {
    let result;
    if (request.type === 'file') {
      const service = new FileService(new GitHub(session.token));
      result = await service.apply(request.snapshot, request.op, op.signal);
    } else if (request.type === 'account') {
      result = await performAccount(request.grant, request.op, session.token, op.signal);
    } else if (request.type === 'api') {
      const body = request.op.bodyFile ? fs.readFileSync(request.op.bodyFile) : request.op.bodyBuffer;
      result = await executeApi(request.grant, { ...request.op, bodyBuffer: body }, session.token, op.signal);
      const fullBody = result.body;
      result = {
        status: result.status,
        headers: result.headers,
        bodyBase64: fullBody.subarray(0, RESULT_BODY_LIMIT).toString('base64'),
        bodySize: fullBody.length,
        truncated: fullBody.length > RESULT_BODY_LIMIT
      };
    } else if (request.type === 'git') {
      if (!request.staged) fail(409, 'The staged Git push is no longer available.');
      const stagedRefs = request.staged.commands.map(command => ({ ref: command.ref, old: command.old, new: command.new }));
      if (request.op.reviewSha256 !== request.staged.reviewSha256 || JSON.stringify(request.op.refs) !== JSON.stringify(stagedRefs)) {
        fail(409, 'The staged Git push no longer matches the reviewed request.');
      }
      result = await pushStaged(request.staged, session.token, new GitHub(session.token), op.signal);
    }
    op.assert();
    request.status = 'approved';
    request.result = result;
    enforceResultMemory();
    request.error = null;
    auditFor(request.grant, 'approval_completed', {
      requestId: request.id,
      type: request.type,
      outcome: 'success',
      repo: request.op.repo,
      path: request.op.path,
      method: request.op.method,
      target: request.op.target,
      refs: request.type === 'git' ? request.op.refs : undefined,
      bodySha256: request.type === 'api' ? request.op.bodySha256 : undefined
    });
    return result;
  } catch (error) {
    request.status = error.status === 409 ? 'conflict' : 'failed';
    request.error = error.message;
    auditFor(request.grant, 'approval_completed', {
      requestId: request.id,
      type: request.type,
      outcome: request.status,
      repo: request.op.repo,
      path: request.op.path
    });
    throw error;
  } finally {
    op.done();
    cleanupRequest(request, true);
    if (request.type === 'file') {
      request.op = { type: 'file', action: request.op.action, repo: request.op.repo, path: request.op.path, branch: request.op.branch };
      request.snapshot = null;
      request.diff = null;
    } else if (request.type === 'api') {
      request.op = { type: 'api', action: request.op.action, service: request.op.service, method: request.op.method, target: request.op.target, query: request.op.query, bodySha256: request.op.bodySha256, bodySize: request.op.bodySize };
      request.bodyText = null;
    } else if (request.type === 'git' && request.staged) {
      request.staged = null;
    }
  }
}
function sendApi(res, result) {
  const safe = apiResponse(result);
  res.writeHead(result.status, {
    ...securityHeaders,
    ...safe.headers,
    'Content-Length': safe.body.length
  });
  res.end(safe.body);
}
async function relay(req, res, options) {
  const { url, token, grant, git, session } = options;
  const controller = new AbortController();
  if (!grant.inflight) grant.inflight = new Set();
  grant.inflight.add(controller);
  const epoch = grant.epoch || 0;
  const headers = {
    Authorization: git ? 'Basic ' + Buffer.from('x-access-token:' + token).toString('base64') : 'Bearer ' + token,
    'User-Agent': 'githubaccess-brokerxom'
  };
  for (const name of ['accept', 'content-type', 'content-length', 'git-protocol', 'x-github-api-version', 'if-match', 'if-none-match', 'if-modified-since', 'if-unmodified-since', 'range', 'content-range', 'x-github-otp']) {
    if (req.headers[name]) headers[name] = req.headers[name];
  }
  if (!git && !headers.accept) headers.accept = 'application/vnd.github+json';
  let response;
  try {
    const hasBody = options.body !== undefined || !['GET', 'HEAD', 'OPTIONS'].includes(req.method);
    if (options.uploadPack) delete headers['git-protocol'];
    if (!hasBody) delete headers['content-length'];
    const requestBody = options.body !== undefined ? options.body : hasBody ? req : undefined;
    response = await fetch(url, {
      method: req.method,
      headers,
      body: requestBody,
      duplex: hasBody ? 'half' : undefined,
      redirect: 'manual',
      signal: controller.signal
    });
    if (grant.revoked || grant.epoch !== epoch) fail(409, 'The operation was cancelled.');
    if (response.status >= 300 && response.status < 400 && response.status !== 304) {
      if (response.body) await response.body.cancel();
      fail(502, 'GitHub returned a redirect. This broker does not follow redirects.');
    }
    const length = Number(response.headers.get('content-length') || 0);
    if (length > 100 * 1024 * 1024) {
      if (response.body) await response.body.cancel();
      fail(413, 'GitHub response exceeds the broker limit.');
    }
    const outputHeaders = {
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Content-Security-Policy': "default-src 'none'; sandbox"
    };
    const type = response.headers.get('content-type');
    if (type) outputHeaders['Content-Type'] = type;
    for (const name of ['etag', 'last-modified', 'x-github-request-id', 'x-github-media-type', 'x-ratelimit-limit', 'x-ratelimit-remaining', 'x-ratelimit-reset', 'retry-after', 'content-range', 'accept-ranges']) {
      const value = response.headers.get(name);
      if (value) outputHeaders[name] = value;
    }
    const link = response.headers.get('link');
    if (link) outputHeaders.link = link.replaceAll('https://api.github.com/', '/github/').replaceAll('https://uploads.github.com/', '/uploads/');
    if (grant.revoked || grant.epoch !== epoch) fail(409, 'The operation was cancelled.');
    res.writeHead(response.status, outputHeaders);
    if (!response.body) return res.end();
    let size = 0;
    const stream = Readable.fromWeb(response.body);
    await new Promise((resolve, reject) => {
      stream.on('data', chunk => {
        size += chunk.length;
        if (size > 100 * 1024 * 1024) {
          controller.abort();
          reject(Object.assign(new Error('GitHub response exceeded the broker limit.'), { status: 413 }));
        }
      });
      stream.on('error', reject);
      stream.on('end', resolve);
      res.on('close', () => {
        if (!res.writableEnded) controller.abort();
        resolve();
      });
      stream.pipe(res);
    });
    if (grant.revoked || grant.epoch !== epoch) return;
    auditFor(grant, git ? 'git_read' : 'api_read', {
      outcome: response.status < 400 ? 'success' : 'upstream_error',
      status: response.status,
      target: options.target,
      method: req.method
    });
  } catch (error) {
    if (!res.headersSent) {
      const status = error.status || 502;
      send(res, status, { error: error.status ? error.message : 'Could not reach GitHub.' }, error.retryAfter ? { 'Retry-After': String(error.retryAfter) } : {});
    } else {
      res.destroy();
    }
  } finally {
    grant.inflight.delete(controller);
  }
}

function gitPacketBuffer(payload) {
  return Buffer.concat([Buffer.from((payload.length + 4).toString(16).padStart(4, '0'), 'ascii'), payload]);
}
function gitPacket(line) {
  return gitPacketBuffer(Buffer.from(line, 'utf8'));
}
function sendGitReceiveReport(res, unpack, statuses = [], sideband = false) {
  const chunks = [gitPacket('unpack ' + String(unpack).replace(/[\r\n]+/g, ' ') + '\n')];
  for (const status of statuses) {
    const line = (status.ok ? 'ok ' : 'ng ') + status.ref + (status.ok ? '' : ' ' + String(status.reason || 'rejected').replace(/[\r\n]+/g, ' ')) + '\n';
    chunks.push(gitPacket(line));
  }
  chunks.push(Buffer.from('0000', 'ascii'));
  const report = Buffer.concat(chunks);
  const body = sideband ? Buffer.concat([gitPacketBuffer(Buffer.concat([Buffer.from([1]), report])), Buffer.from('0000', 'ascii')]) : report;
  res.writeHead(200, {
    'Content-Type': 'application/x-git-receive-pack-result',
    'Content-Length': body.length,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
  });
  res.end(body);
}

async function serveStatic(req, res, pathname) {
  const files = {
    '/': 'owner.html',
    '/owner': 'owner.html',
    '/access': 'recipient.html',
    '/pair': 'recipient.html',
    '/app.js': 'app.js',
    '/recipient.js': 'recipient.js',
    '/pair.js': 'pair.js',
    '/style.css': 'style.css',
    '/github-operations.json': 'github-operations.json'
  };
  const file = files[pathname];
  if (!file) return send(res, 404, { error: 'Not found' });
  const type = file.endsWith('.js') ? 'text/javascript' : file.endsWith('.css') ? 'text/css' : file.endsWith('.json') ? 'application/json' : 'text/html';
  const content = await fs.promises.readFile(path.join(__dirname, 'public', file));
  res.writeHead(200, {
    ...securityHeaders,
    'Content-Type': type + '; charset=utf-8',
    'Content-Length': content.length
  });
  res.end(content);
}
async function handle(req, res) {
  limiter.check('ip:' + clientAddress(req), 600, 60000);
  const rawPath = req.url.split('?')[0];
  if (rawPath === '/github' || rawPath.startsWith('/github/') || rawPath === '/uploads' || rawPath.startsWith('/uploads/')) {
    if (!canonicalApiPath(rawPath.slice(rawPath.startsWith('/github') ? 7 : 8) || '/')) fail(400, 'Invalid API path.');
  }
  const url = new URL(req.url, 'http://local');
  const pathname = url.pathname;
  if (pathname === '/healthz' && req.method === 'GET') return send(res, 200, { ok: true });
  if (SEPARATED_PORTALS || tunnelEverStarted) {
    const required = requiredPortal(pathname, req.method);
    const actual = requestPortal(req);
    if (required === 'unknown' || !portalAllows(actual, required)) {
      if (pathname === '/' && actual === 'access') return send(res, 404, { error: 'Owner portal is not available on the recipient origin.' });
      if ((pathname === '/access' || pathname === '/pair') && actual === 'owner') return send(res, 404, { error: 'Recipient portal is not available on the owner origin.' });
      fail(403, 'This route is not available on this portal origin.');
    }
  }
  if (pathname === '/github' || pathname.startsWith('/github/') || pathname === '/uploads' || pathname.startsWith('/uploads/')) {
    const service = pathname === '/uploads' || pathname.startsWith('/uploads/') ? 'uploads' : 'api';
    const prefix = service === 'api' ? '/github' : '/uploads';
    const target = canonicalApiPath(pathname.slice(prefix.length) || '/');
    if (!target) fail(400, 'Invalid API path.');
    if (!['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) fail(405, 'Method not supported.');
    const { grant, session } = grantFrom(req);
    const matching = matchingRules(grant, service, req.method, target);
    if (matching.some(rule => rule.effect === 'block')) fail(403, 'API request blocked by your access rules.');
    if (!matching.some(rule => rule.effect === 'allow')) fail(403, 'API request does not match an allow rule.');
    const repo = apiRepo(target);
    const graphql = isGraphql(target);
    const account = isAccountApi(target);
    if (hardProtectedApi(target)) fail(403, 'Secret-like file paths are blocked in the API proxy.');
    if (graphql && (!grant.graphql || !grant.apiAccount || !grant.apiSensitive)) fail(403, 'GraphQL requires explicit account-wide and sensitive API access.');
    if (repo && !repoAllowed(grant, repo)) fail(403, 'Repository is outside this grant.');
    if (account && !grant.apiAccount) fail(403, 'Account API access is not enabled for this grant.');
    if ((sensitiveApi(target, req.method) || sensitiveAccountApi(target)) && !grant.apiSensitive) fail(403, 'Sensitive API endpoints are not enabled for this grant.');
    if (repo && req.method === 'GET' && apiContentPath(target) !== null) {
      const contentOp = operation(grant);
      try {
        await guardApiContents(grant, repo, target, url.search ? url.search.slice(1) : '', session, contentOp.signal);
        contentOp.assert();
      } finally {
        contentOp.done();
      }
    }
    if (graphql && req.method !== 'POST') fail(405, 'GraphQL requires POST.');
    if (graphql && service !== 'api') fail(403, 'GraphQL is unavailable on the upload host.');
    const query = url.search ? url.search.slice(1) : '';
    if (query.length > 2000 || /[\x00-\x20\x7f#]/.test(query)) fail(400, 'Invalid query string.');
    const op = operation(grant);
    try {
      if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
        await relay(req, res, {
          url: (service === 'api' ? 'https://api.github.com' : 'https://uploads.github.com') + target + (query ? '?' + query : ''),
          token: session.token,
          grant,
          session,
          target
        });
        return;
      }
      if (service === 'uploads' && !grant.apiApproval) fail(403, 'Binary uploads require manual API approval.');
      if (graphql && !grant.apiApproval) fail(403, 'GraphQL operations require manual approval.');
      if (account && !grant.apiApproval) fail(403, 'Account API writes require manual approval. Use the built-in account tool or enable API approval.');
      if ((sensitiveApi(target, req.method) || sensitiveAccountApi(target)) && !grant.apiApproval) fail(403, 'Sensitive repository and account API writes require manual API approval.');
      const limit = service === 'uploads' ? 25 * 1024 * 1024 : 2 * 1024 * 1024;
      const buffer = await readBuffer(req, limit);
      op.assert();
      const contentType = String(req.headers['content-type'] || 'application/octet-stream').slice(0, 200);
      const accept = String(req.headers.accept || 'application/vnd.github+json').slice(0, 200);
      const operationBody = {
        type: 'api',
        action: req.method.toLowerCase(),
        service,
        method: req.method,
        target,
        query,
        contentType,
        accept
      };
      const validated = validateApiBody(grant, operationBody, buffer);
      if (graphql) validated.warnings.push('GraphQL can access resources outside the selected repositories and cannot be constrained by path rules.');
      if ((sensitiveApi(target, req.method) || sensitiveAccountApi(target)) && !graphql) validated.warnings.push('This API endpoint can change repository or account state outside the simple file and Git controls.');
      if (grant.apiApproval) {
        let request;
        try {
          request = makePending(grant, 'api', operationBody, {
            bodyText: validated.text,
            bodyFile: operationBody.bodyFile || null,
            warnings: validated.warnings
          }, service === 'uploads' ? 0 : buffer.length + Buffer.byteLength(validated.text || ''));
        } catch (error) {
          if (operationBody.bodyFile) {
            try {
              fs.rmSync(path.dirname(operationBody.bodyFile), { recursive: true, force: true });
            } catch {}
            uploadFiles.delete(operationBody.bodyFile);
            operationBody.bodyFile = null;
          }
          throw error;
        }
        send(res, 202, {
          status: 'pending',
          request_id: request.id,
          poll: '/api/requests/' + request.id,
          expires: request.expires,
          message: 'The owner must approve this exact API request.'
        });
        return;
      }
      let parsed = null;
      if (contentType.includes('json') && validated.text) {
        try {
          parsed = JSON.parse(validated.text);
        } catch {}
      }
      if (graphql || account || sensitiveApi(target, req.method) || sensitiveAccountApi(target) || !autoApiAllowed(grant, service, req.method, target, query, parsed)) {
        fail(403, 'Automatic API writes allow only validated issue, pull-request and reaction creation on selected repositories. Enable manual API approval for this operation.');
      }
      const result = await executeApi(grant, operationBody, session.token, op.signal);
      op.assert();
      auditFor(grant, 'api_write', {
        outcome: result.status < 400 ? 'success' : 'upstream_error',
        status: result.status,
        method: req.method,
        target,
        bodySha256: operationBody.bodySha256
      });
      sendApi(res, result);
    } finally {
      op.done();
    }
  }
  if (pathname.startsWith('/git/')) {
    const match = pathname.match(/^\/git\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)\.git\/(info\/refs|git-upload-pack|git-receive-pack)$/);
    if (!match) fail(404, 'Unknown Git endpoint.');
    const repo = match[1] + '/' + match[2];
    const endpoint = match[3];
    let service;
    if (endpoint === 'info/refs' && req.method === 'GET') {
      if (url.searchParams.getAll('service').length !== 1 || url.searchParams.size !== 1) fail(400, 'Invalid Git service.');
      service = url.searchParams.get('service');
    } else if (req.method === 'POST' && endpoint !== 'info/refs' && !url.search) {
      service = endpoint;
    } else {
      fail(405, 'Invalid Git request.');
    }
    if (!['git-upload-pack', 'git-receive-pack'].includes(service)) fail(400, 'Unsupported Git service.');
    const basicKey = parseBasic(req);
    let access;
    try {
      access = grantFrom(req, basicKey || undefined);
    } catch (error) {
      if (error.status === 401) return send(res, 401, { error: error.message }, { 'WWW-Authenticate': 'Basic realm="githubaccess brokerxom", charset="UTF-8"' });
      throw error;
    }
    const { grant, session } = access;
    if (!repoAllowed(grant, repo)) fail(403, 'Repository is outside this grant.');
    if (service === 'git-upload-pack' && !grant.gitRead) fail(403, 'Git clone/fetch is blocked.');
    if (service === 'git-receive-pack' && !grant.gitWrite) fail(403, 'Git push is blocked.');
    if (service === 'git-upload-pack' && (grant.prefix || grant.blockedPaths.length)) fail(403, 'Git clone/fetch cannot enforce file path restrictions. Remove the prefix and blocked paths or use the simple file tool.');
    if (endpoint === 'git-receive-pack') {
      const op = operation(grant);
      let staged = null;
      let handedOff = false;
      let sideband = false;
      let bodyReservation = 0;
      try {
        bodyReservation = reserveGitBody(req);
        const body = await readBuffer(req, 100 * 1024 * 1024);
        const commandArea = body.subarray(0, Math.min(body.length, 8192));
        sideband = commandArea.includes(Buffer.from('side-band-64k')) || commandArea.includes(Buffer.from('side-band'));
        op.assert();
        staged = await stagePush({
          grant,
          repo,
          token: session.token,
          body,
          headers: req.headers,
          signal: op.signal,
          assert: () => op.assert()
        });
        op.assert();
        if (staged.automatic) {
          const result = await pushStaged(staged, session.token, new GitHub(session.token), op.signal);
          op.assert();
          cleanupGit(staged);
          handedOff = true;
          auditFor(grant, 'git_push', {
            outcome: 'success',
            repo,
            refs: result.refs,
            reviewSha256: staged.reviewSha256,
            automatic: true
          });
          const backend = staged.backend;
          const type = backend.headers['content-type'] || 'application/x-git-receive-pack-result';
          res.writeHead(200, {
            'Content-Type': type,
            'Content-Length': backend.body.length,
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff'
          });
          res.end(backend.body);
          return;
        }
        const retainedBytes = Buffer.byteLength(JSON.stringify(staged.commands));
        const request = makePending(grant, 'git', {
          type: 'git',
          action: 'push',
          repo,
          refs: staged.commands.map(command => ({ ref: command.ref, old: command.old, new: command.new })),
          reviewSha256: staged.reviewSha256,
          transitions: staged.commands.map(command => ({
            ref: command.ref,
            old: command.old,
            new: command.new,
            base: command.base,
            isNewBranch: command.isNewBranch,
            commitCount: command.commitCount
          }))
        }, { staged }, retainedBytes);
        handedOff = true;
        auditFor(grant, 'git_push_staged', {
          requestId: request.id,
          repo,
          refs: request.op.refs
        });
        sendGitReceiveReport(res, 'ok', request.op.refs.map(item => ({
          ref: item.ref,
          ok: false,
          reason: 'Owner approval required. Request ID: ' + request.id + '. Poll /api/requests/' + request.id + ' with your grant credential. The target branch has not been updated.'
        })), sideband);
      } catch (error) {
        if (res.headersSent) return res.destroy();
        req.grantIdleBlocked = true;
        const message = error.status ? error.message : 'The Git push could not be staged.';
        sendGitReceiveReport(res, message, [], sideband);
      } finally {
        if (bodyReservation) releaseGitBody(bodyReservation);
        if (staged && !handedOff) cleanupGit(staged);
        op.done();
      }
    }
    if (service === 'git-receive-pack' && endpoint === 'info/refs') {
      const op = operation(grant);
      try {
        op.assert();
        const advertisement = await advertiseReceivePack(grant, repo, session.token, op.signal);
        op.assert();
        res.writeHead(200, {
          ...securityHeaders,
          'Content-Type': 'application/x-git-receive-pack-advertisement',
          'Content-Length': advertisement.body.length
        });
        res.end(advertisement.body);
        auditFor(grant, 'git_push_advertisement', { outcome: 'success', repo });
      } finally {
        op.done();
      }
      return;
    }
    if (service === 'git-upload-pack' && endpoint === 'info/refs') {
      const op = operation(grant);
      try {
        op.assert();
        const advertisement = await advertiseUploadPack(grant, repo, session.token, op.signal);
        op.assert();
        res.writeHead(200, {
          ...securityHeaders,
          'Content-Type': 'application/x-git-upload-pack-advertisement',
          'Content-Length': advertisement.body.length
        });
        res.end(advertisement.body);
        auditFor(grant, 'git_read', { outcome: 'success', repo, method: 'advertisement' });
      } finally {
        op.done();
      }
      return;
    }
    if (service === 'git-upload-pack') {
      const op = operation(grant);
      try {
        const body = await readBuffer(req, maxUploadBytes);
        op.assert();
        await validateUploadPack(grant, repo, session.token, body, op.signal);
        op.assert();
        await relay(req, res, {
          url: 'https://github.com/' + repo.split('/').map(encodeURIComponent).join('/') + '.git/' + endpoint,
          token: session.token,
          grant,
          session,
          git: true,
          uploadPack: true,
          body,
          target: repo
        });
      } finally {
        op.done();
      }
      return;
    }
    await relay(req, res, {
      url: 'https://github.com/' + repo.split('/').map(encodeURIComponent).join('/') + '.git/' + endpoint + (url.search || ''),
      token: session.token,
      grant,
      session,
      git: true,
      target: repo
    });
    return;
  }
  if (!pathname.startsWith('/api/')) return serveStatic(req, res, pathname);
  sameOrigin(req);
  if (pathname === '/api/connect' && req.method === 'POST') {
    limiter.check('connect:' + clientAddress(req), 10, 60000);
    const body = await readJson(req, 64 * 1024);
    if (typeof body.token !== 'string' || !body.token.trim() || body.token.length > 500) fail(400, 'Enter a valid GitHub token.');
    const token = body.token.trim();
    const tokenKind = githubTokenKind(token);
    if (!tokenKind) fail(400, 'Enter a classic personal access token beginning with ghp_ or a fine-grained token beginning with github_pat_.');
    if (tokenKind === 'classic' && process.env.KEYROOM_ALLOW_CLASSIC_TOKEN === '0') fail(403, 'Classic personal access tokens are disabled on this server. Use a fine-grained token.');
    if (tokenKind === 'classic' && body.classicConfirmed !== true) fail(400, 'Classic personal access tokens can have broad access. Confirm that you want to use this classic token.');
    const github = new GitHub(token);
    const identity = await github.jsonDetailed('/user');
    const user = identity.data;
    if (!user || typeof user.login !== 'string') fail(400, 'Could not identify this GitHub account.');
    const scopes = tokenKind === 'classic' ? tokenScopes(identity.headers) : [];
    const broadScopes = scopes.filter(scope => /^(?:admin(?::|$)|delete_repo$|delete:packages$|write:packages$|write:org$|manage_|site_admin$)/i.test(scope));
    if (broadScopes.length && process.env.KEYROOM_ALLOW_BROAD_CLASSIC_TOKEN !== '1') fail(403, 'This classic token has high-risk GitHub scopes: ' + broadScopes.join(', ') + '. Use a narrower token or explicitly allow broad classic tokens on this server.');
    const oldHeader = req.headers['x-keyroom-owner'];
    const cookies = parseCookies(req.headers.cookie);
    const oldId = typeof oldHeader === 'string' && oldHeader ? oldHeader : cookies.__Host_keyroom_owner || cookies.keyroom_owner;
    if (oldId) {
      const oldHash = digest(oldId);
      const oldSession = sessions.get(oldHash);
      if (oldSession) revokeOwner(oldSession, 'owner_replaced');
      else sessions.delete(oldHash);
    }
    if (sessions.size >= 1000) {
      for (const [key, value] of sessions) if (!sessionActive(value)) revokeOwner(value, 'session_expired');
      if (sessions.size >= 1000) fail(429, 'Too many owner sessions are active. Try again later.');
    }
    const id = random();
    const hash = digest(id);
    const session = createOwnerSession(id, token, user, tokenKind, scopes, ownerClientHash(req));
    audit.add('owner_connected', { owner: hash, login: user.login, authKind: tokenKind, authFingerprint: session.tokenFingerprint, authScopes: scopes, outcome: 'success' });
    return send(res, 200, {
      login: user.login,
      ownerKey: id,
      tokenType: tokenKind,
      tokenScopes: scopes,
      idleSeconds: OWNER_IDLE_MS / 1000,
      expires: session.expires
    });
  }
  if (pathname === '/api/session' && req.method === 'GET') {
    const session = requireOwner(req);
    return send(res, 200, {
      login: session.login,
      tokenType: session.tokenKind,
      tokenScopes: session.tokenScopes,
      tokenFingerprint: session.tokenFingerprint,
      expires: session.expires,
      idleExpires: session.lastUsed + OWNER_IDLE_MS
    });
  }
  if (pathname === '/api/logout' && req.method === 'POST') {
    const session = requireOwner(req);
    revokeOwner(session, 'owner_logout');
    audit.add('owner_logout', { owner: session.id, outcome: 'success' });
    return send(res, 200, { ok: true }, {
      'Set-Cookie': ownerCookie(req, '', 0)
    });
  }
  if (pathname === '/api/audit' && req.method === 'GET') {
    const session = requireOwner(req);
    const offset = Math.max(0, Math.min(5000, Number(url.searchParams.get('offset')) || 0));
    const limit = Math.max(1, Math.min(100, Number(url.searchParams.get('limit')) || 50));
    return send(res, 200, audit.list(session.id, offset, limit));
  }
  if (pathname === '/api/repos' && req.method === 'GET') {
    const session = requireOwner(req);
    const page = Math.min(20, Math.max(1, Number(url.searchParams.get('page')) || 1));
    const repos = await new GitHub(session.token).json('/user/repos?per_page=100&page=' + page + '&sort=updated&affiliation=owner,collaborator,organization_member');
    return send(res, 200, {
      repos: repos.map(repo => ({
        full_name: repo.full_name,
        private: repo.private,
        default_branch: repo.default_branch
      })),
      hasMore: repos.length === 100
    });
  }
  if (pathname === '/api/grants' && req.method === 'GET') {
    const session = requireOwner(req);
    return send(res, 200, {
      grants: [...grants.values()].filter(grant => grant.owner === session.id).map(publicGrant).reverse()
    });
  }
  if (pathname === '/api/grants' && req.method === 'POST') {
    const session = requireOwner(req);
    const body = await readJson(req, 1024 * 1024);
    const { grant, credential } = createGrant(body, session);
    const response = { grant: publicGrant(grant) };
    if (grant.credentialMode === 'bearer') response.key = credential.key;
    else response.pairing = { grantId: grant.id, code: credential.code, expires: grant.pairingExpires };
    return send(res, 201, response);
  }
  const grantAction = pathname.match(/^\/api\/grants\/([\w-]+)\/(rotate|revoke)$/);
  if (grantAction && req.method === 'POST') {
    const session = requireOwner(req);
    const old = findGrantById(grantAction[1]);
    if (!old || old.owner !== session.id) fail(404, 'Grant not found.');
    if (grantAction[2] === 'revoke') {
      revoke(old, 'grant_revoked');
      return send(res, 200, { ok: true });
    }
    if (old.revoked || old.expires <= now() || old.lastUsed + old.idleMs <= now()) fail(400, 'Only an active grant can be rotated.');
    if (grants.size >= 2000) fail(429, 'The broker has too many grants. Try again later.');
    const replacementRules = (ownerApiRules.get(session.id) || 0) + old.apiRules.length;
    if (replacementRules > 10000 || storedApiRules + old.apiRules.length > 50000) fail(429, 'The broker has too many stored API rules. Revoke unused access first.');
    const replacement = {
      ...old,
      id: random(12),
      created: now(),
      lastUsed: now(),
      requestsUsed: 0,
      recentRequests: [...old.recentRequests],
      revoked: false,
      epoch: 0,
      inflight: new Set(),
      paired: old.credentialMode === 'bearer',
      publicKey: null,
      credentialId: null,
      credentialDigest: null,
      pairingCodeHash: null,
      pairingExpires: 0,
      pairingAttempts: 0
    };
    let credential = {};
    revoke(old, 'grant_rotated');
    storeGrant(replacement);
    storedApiRules += old.apiRules.length;
    ownerApiRules.set(session.id, replacementRules);
    if (replacement.credentialMode === 'bearer') {
      credential.key = random();
      indexBearerCredential(credential.key, replacement);
    } else {
      credential = { grantId: replacement.id, code: random(24) };
      replacement.pairingCodeHash = digest(credential.code);
      replacement.pairingExpires = now() + 15 * 60000;
    }
    auditFor(replacement, 'grant_rotated', { previous: old.id, outcome: 'success' });
    const response = { grant: publicGrant(replacement) };
    if (credential.key) response.key = credential.key;
    else response.pairing = { grantId: replacement.id, code: credential.code, expires: replacement.pairingExpires };
    return send(res, 201, response);
  }
  if (pathname === '/api/tunnel') {
    requireOwner(req);
    if (!tunnelManager) fail(404, 'Managed tunnels are only available in local mode.');
    if (!loopbackOrigin(requestHostOrigin(req))) fail(403, 'Managed tunnels can only be controlled from localhost.');
    if (req.method === 'GET') return send(res, 200, tunnelManager.state());
    if (req.method === 'POST') {
      try {
        return send(res, 200, await tunnelManager.start());
      } catch (error) {
        fail(503, error.message || 'No tunnel provider is available.');
      }
    }
    if (req.method === 'DELETE') {
      await tunnelManager.stop();
      return send(res, 200, tunnelManager.state());
    }
    fail(405, 'Method not allowed.');
  }
  if (pathname === '/api/handoff' && req.method === 'POST') {
    const session = requireOwner(req);
    const body = await readJson(req, 64 * 1024);
    const key = typeof body.key === 'string' ? body.key : '';
    const grant = credentialGrants.get(digest(key));
    if (!grant || grant.owner !== session.id || grant.credentialMode !== 'bearer' || grant.revoked || grant.expires <= now() || grant.lastUsed + grant.idleMs <= now()) fail(404, 'Grant not found.');
    if (typeof body.encryptedKey !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(body.encryptedKey) || body.encryptedKey.length < 40 || body.encryptedKey.length > 16 * 1024) fail(400, 'Invalid encrypted handoff payload.');
    const encrypted = Buffer.from(body.encryptedKey, 'base64');
    if (encrypted.length < 29 || encrypted.length > 12 * 1024 || encrypted.toString('base64') !== body.encryptedKey) fail(400, 'Invalid encrypted handoff payload.');
    for (const [id, handoff] of handoffs) if (handoff.expires <= now()) handoffs.delete(id);
    while (handoffs.size >= 1000) handoffs.delete(handoffs.keys().next().value);
    if ([...handoffs.values()].filter(handoff => handoff.owner === session.id).length >= 100) fail(429, 'Too many encrypted handoffs are waiting. Try again shortly.');
    const id = random(18);
    handoffs.set(id, {
      id,
      owner: session.id,
      grant: grant.id,
      encryptedKey: body.encryptedKey,
      created: now(),
      expires: Math.min(now() + 15 * 60000, grant.expires)
    });
    auditFor(grant, 'secure_handoff_created', { outcome: 'success', handoffId: id });
    return send(res, 201, { id, expires: handoffs.get(id).expires });
  }
  const handoffMatch = pathname.match(/^\/api\/handoff\/([\w-]+)$/);
  if (handoffMatch && req.method === 'GET') {
    limiter.check('handoff:' + clientAddress(req), 60, 60000);
    const handoff = handoffs.get(handoffMatch[1]);
    if (!handoff || handoff.expires <= now()) {
      handoffs.delete(handoffMatch[1]);
      fail(404, 'This handoff is unavailable or expired.');
    }
    handoffs.delete(handoffMatch[1]);
    auditFor(grants.get(handoff.grant) || { id: handoff.grant, owner: handoff.owner, label: 'deleted access' }, 'secure_handoff_retrieved', { outcome: 'success', handoffId: handoff.id });
    return send(res, 200, { encryptedKey: handoff.encryptedKey, expires: handoff.expires });
  }
  if (pathname === '/api/pair' && req.method === 'POST') {
    limiter.check('pair:' + clientAddress(req), 20, 60000);
    const body = await readJson(req, 64 * 1024);
    const grant = findGrantById(typeof body.grantId === 'string' ? body.grantId : '');
    const pairingSession = grant && sessions.get(grant.owner);
    if (!grant || grant.revoked || grant.credentialMode !== 'paired' || grant.paired || !grant.pairingCodeHash || grant.pairingExpires <= now() || grant.expires <= now() || grant.lastUsed + grant.idleMs <= now() || !sessionActive(pairingSession)) fail(400, 'Pairing is unavailable or expired.');
    grant.pairingAttempts = (grant.pairingAttempts || 0) + 1;
    if (grant.pairingAttempts > 10) fail(429, 'Too many pairing attempts. Ask the owner to rotate this access.');
    if (typeof body.code !== 'string' || !safeEqual(digest(body.code), grant.pairingCodeHash)) fail(403, 'Invalid pairing code.');
    if (!body.publicKey || typeof body.publicKey !== 'object' || body.publicKey.kty !== 'EC' || body.publicKey.crv !== 'P-256' || body.publicKey.d || !body.publicKey.x || !body.publicKey.y) fail(400, 'A P-256 public key is required.');
    let publicKey;
    try {
      if (!/^[A-Za-z0-9_-]{43}$/.test(body.publicKey.x) || !/^[A-Za-z0-9_-]{43}$/.test(body.publicKey.y)) fail(400, 'Invalid device public key.');
      publicKey = crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: body.publicKey.x, y: body.publicKey.y }, format: 'jwk' });
    } catch {
      fail(400, 'Invalid device public key.');
    }
    const credentialId = random(16);
    grant.publicKey = publicKey;
    grant.credentialId = credentialId;
    grant.paired = true;
    grant.pairingCodeHash = null;
    grant.pairingExpires = 0;
    pairedCredentials.set(credentialId, grant);
    auditFor(grant, 'device_paired', { outcome: 'success' });
    return send(res, 201, {
      credentialId,
      grant: publicGrant(grant)
    });
  }
  if (pathname === '/api/pending' && req.method === 'GET') {
    const session = requireOwner(req);
    const offset = Math.max(0, Math.min(1000, Number(url.searchParams.get('offset')) || 0));
    const limit = Math.max(1, Math.min(50, Number(url.searchParams.get('limit')) || 20));
    const requests = [...pending.values()].filter(request => request.owner === session.id && request.status === 'pending' && request.expires > now()).sort((a, b) => b.created - a.created);
    return send(res, 200, {
      requests: requests.slice(offset, offset + limit).map(pendingSummary),
      total: requests.length
    });
  }
  const pendingMatch = pathname.match(/^\/api\/pending\/([\w-]+)$/);
  if (pendingMatch && req.method === 'GET') {
    const session = requireOwner(req);
    const request = pending.get(pendingMatch[1]);
    if (!request || request.owner !== session.id) fail(404, 'Request not found.');
    if (request.status === 'pending' && request.expires <= now()) {
      request.status = 'expired';
      cleanupRequest(request);
    }
    return send(res, 200, pendingDetail(request));
  }
  const approvalMatch = pathname.match(/^\/api\/pending\/([\w-]+)\/(approve|deny)$/);
  if (approvalMatch && req.method === 'POST') {
    const session = requireOwner(req);
    const request = pending.get(approvalMatch[1]);
    if (!request || request.owner !== session.id || request.status !== 'pending') fail(404, 'Request not found.');
    if (approvalMatch[2] === 'deny') {
      request.status = 'denied';
      request.error = 'Denied by the owner.';
      cleanupRequest(request);
      auditFor(request.grant, 'approval_denied', { requestId: request.id, type: request.type, outcome: 'success' });
      return send(res, 200, { ok: true });
    }
    const body = await readJson(req, 16 * 1024);
    const confirmation = typeof body.fingerprint === 'string' ? body.fingerprint : typeof body.approvalHash === 'string' ? body.approvalHash : '';
    if (!/^[a-f0-9]{64}$/.test(confirmation)) fail(400, 'Review the request fingerprint before approving.');
    const result = await approve(request, session, confirmation);
    return send(res, 200, { ok: true, result });
  }
  if (pathname === '/api/access' && req.method === 'GET') {
    const { grant } = grantFrom(req);
    return send(res, 200, { grant: publicGrant(grant) });
  }
  if (pathname === '/api/account' && req.method === 'POST') {
    const { grant, session } = grantFrom(req);
    const body = await readJson(req, 64 * 1024);
    const op = operation(grant);
    try {
      op.assert();
      const operationBody = validateAccount(grant, body);
      if (operationBody.action === 'create_repo' || grant.accountApproval) {
        const request = makePending(grant, 'account', operationBody);
        return send(res, 202, {
          status: 'pending',
          request_id: request.id,
          expires: request.expires,
          message: 'The owner must approve this account change.'
        });
      }
      const result = await performAccount(grant, operationBody, session.token, op.signal);
      op.assert();
      auditFor(grant, 'account_action', {
        outcome: 'success',
        action: operationBody.action,
        name: operationBody.name
      });
      return send(res, 200, { status: 'complete', result });
    } finally {
      op.done();
    }
  }
  if (pathname === '/api/content' && ['GET', 'PUT', 'DELETE'].includes(req.method)) {
    const { grant, session } = grantFrom(req);
    const body = req.method === 'GET' ? Object.fromEntries(url.searchParams) : await readJson(req, 1024 * 1024);
    const op = operation(grant);
    try {
      op.assert();
      const filePath = typeof body.path === 'string' ? body.path : '';
      const repo = typeof body.repo === 'string' ? body.repo : '';
      const branch = typeof body.branch === 'string' && body.branch ? body.branch : grant.branch;
      const action = req.method === 'GET' ? 'read' : req.method === 'PUT' ? 'write' : 'delete';
      checkFileScope(grant, repo, filePath, action, branch);
      if (action !== 'read') {
        const message = cleanText(body.message, 200, 'commit message');
        if (scanText(message).hard) fail(403, 'The commit message contains credential material.');
        if (action === 'write' && (typeof body.content !== 'string' || Buffer.byteLength(body.content) > 750 * 1024)) fail(400, 'Content must be text under 750 KB.');
        if (action === 'write') {
          const scan = scanText(body.content);
          if (scan.hard) fail(403, 'The file contains private key or credential material.');
        }
        const service = new FileService(new GitHub(session.token));
        const snapshot = await service.snapshot(repo, branch, filePath, action, op.signal);
        op.assert();
        if (body.sha && snapshot.target && body.sha !== snapshot.target.sha) fail(409, 'The file changed since it was read. Read it again.');
        if (!grant.approval) {
          if (sensitiveConfig(filePath) || (snapshot.target && snapshot.target.mode !== '100644') || !autoFileAllowed(filePath, action, action === 'write' ? body.content : '', snapshot.target)) {
            fail(403, 'Automatic file changes allow only create or update of small documentation and text-data files without secrets. Enable manual file approval for code, configuration, executable files, deletion or binary changes.');
          }
          const result = await service.apply(snapshot, { action, message, content: body.content }, op.signal);
          op.assert();
          auditFor(grant, 'file_' + action, {
            outcome: 'success',
            repo,
            path: filePath,
            branch,
            automatic: true,
            commit: result.commit
          });
          return send(res, 200, { status: 'complete', result });
        }
        const diff = action === 'write' ? lineDiff(snapshot.baseContent, body.content, filePath) : lineDiff(snapshot.baseContent, '', filePath);
        const request = makePending(grant, 'file', {
          type: 'file',
          action,
          repo,
          path: filePath,
          branch,
          message,
          content: action === 'write' ? body.content : undefined,
          sha: snapshot.target ? snapshot.target.sha : null,
          baseHead: snapshot.head,
          baseTree: snapshot.treeSha,
          oldMode: snapshot.target ? snapshot.target.mode : null
        }, {
          snapshot,
          diff,
          warnings: [
            ...scanText(action === 'write' ? body.content : snapshot.baseContent).findings,
            ...(snapshot.baseBinary ? ['Binary file content is not rendered. The exact old blob, mode, and branch head remain bound to this approval.'] : [])
          ]
        }, Buffer.byteLength(action === 'write' ? body.content : snapshot.baseContent) * 4 + 4096);
        return send(res, 202, {
          status: 'pending',
          request_id: request.id,
          expires: request.expires,
          message: 'The owner must approve this exact file transition.'
        });
      }
      const service = new FileService(new GitHub(session.token));
      let result;
      try {
        result = await service.snapshot(repo, branch, filePath, action, op.signal);
      } catch (error) {
        if (error.status !== 400 || !/directory/i.test(error.message)) throw error;
        result = { result: await service.readDirectory(repo, branch, filePath, op.signal) };
      }
      op.assert();
      auditFor(grant, 'file_read', {
        outcome: 'success',
        repo,
        path: filePath,
        branch
      });
      return send(res, 200, { status: 'complete', result: result.result });
    } finally {
      op.done();
    }
  }
  const requestMatch = pathname.match(/^\/api\/requests\/([\w-]+)$/);
  if (requestMatch && req.method === 'GET') {
    const { grant } = grantFrom(req);
    const request = pending.get(requestMatch[1]);
    if (!request || request.grant !== grant) fail(404, 'Request not found.');
    return send(res, 200, {
      status: request.status,
      created: request.created,
      expires: request.expires,
      result: request.result,
      error: request.error
    });
  }
  return send(res, 404, { error: 'Not found' });
}
const server = http.createServer((req, res) => {
  res.on('finish', () => {
    const grant = req.authenticatedGrant;
    if (grant && !grant.revoked && !req.grantIdleBlocked && res.statusCode >= 200 && res.statusCode < 400 && grant.expires > now() && grant.lastUsed + grant.idleMs > now()) grant.lastUsed = now();
  });
  handle(req, res).catch(error => {
    if (res.headersSent) return res.destroy();
    const status = error.status || 500;
    if (status >= 500) console.error('Request failed:', error.message);
    if (req.authenticatedGrant) {
      try {
        auditFor(req.authenticatedGrant, 'request_failed', {
          outcome: 'error',
          status,
          method: req.method,
          path: String(req.url || '').split('?')[0].slice(0, 200)
        });
      } catch {}
    }
    send(res, status, {
      error: error.status ? error.message : 'Something went wrong.'
    }, error.retryAfter ? { 'Retry-After': String(error.retryAfter) } : {});
  });
});
server.requestTimeout = 180000;
server.headersTimeout = 20000;
server.keepAliveTimeout = 5000;
server.maxHeadersCount = 100;
if (!production && process.env.KEYROOM_TUNNEL !== '0') {
  tunnelManager = new TunnelManager({
    port: PORT,
    localOrigin: 'http://127.0.0.1:' + PORT,
    onOrigin: updateRuntimeOrigin
  });
}
server.listen(PORT, HOST, () => {
  console.log('githubaccess brokerxom listening on ' + HOST + ':' + PORT);
  if (!production && HOST === '0.0.0.0') console.log('Preview mode: protect this port and do not enter a valuable token.');
});
function shutdown() {
  if (tunnelManager) tunnelManager.stop().finally(() => process.exit(0));
  else process.exit(0);
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
process.on('exit', () => {
  for (const session of sessions.values()) wipeTokenVault(session.tokenVault);
  if (tunnelManager && tunnelManager.child) {
    try {
      tunnelManager.child.kill('SIGTERM');
    } catch {}
  }
});
setInterval(() => {
  const time = now();
  for (const [, session] of sessions) {
    if (!sessionActive(session)) revokeOwner(session, 'session_expired');
  }
  for (const [id, grant] of grants) {
    if (!sessions.has(grant.owner) || grant.expires + 3600000 < time) {
      if (grant.credentialId) pairedCredentials.delete(grant.credentialId);
      removeBearerCredential(grant);
      grants.delete(id);
      storedApiRules = Math.max(0, storedApiRules - (grant.apiRules ? grant.apiRules.length : 0));
      const ruleCount = ownerApiRules.get(grant.owner) || 0;
      if (ruleCount <= (grant.apiRules ? grant.apiRules.length : 0)) ownerApiRules.delete(grant.owner);
      else ownerApiRules.set(grant.owner, ruleCount - (grant.apiRules ? grant.apiRules.length : 0));
    }
  }
  for (const [id, request] of pending) {
    if (request.status === 'pending' && request.expires <= time) {
      request.status = 'expired';
      cleanupRequest(request);
    }
    if (request.status !== 'pending' && request.status !== 'processing' && request.created + RESULT_MS < time) {
      cleanupRequest(request);
      pending.delete(id);
    }
  }
  for (const [id, handoff] of handoffs) if (handoff.expires <= time) handoffs.delete(id);
  for (const [nonce, expires] of nonces) if (expires < time) nonces.delete(nonce);
  limiter.cleanup();
}, 30000).unref();
