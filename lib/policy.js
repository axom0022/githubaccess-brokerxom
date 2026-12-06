const path = require('path');
const { fail } = require('./util');

const catalog = require('../public/github-operations.json');
const catalogById = new Map(catalog.map(operation => [operation.id, operation]));
const safeExtensions = new Set(['.md', '.markdown', '.txt', '.rst', '.adoc', '.csv', '.tsv']);
const codeExtensions = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.rb', '.php', '.go', '.rs', '.java', '.c', '.h', '.cc', '.cpp', '.cs', '.swift', '.kt', '.sh', '.bash', '.zsh', '.ps1', '.sql', '.html', '.htm', '.css', '.scss', '.sass', '.vue', '.svelte']);
const secretNames = new Set(['.env', '.npmrc', '.pypirc', '.netrc', '.git-credentials', 'credentials.json', 'secrets.json', 'secrets.yaml', 'secrets.yml']);
const secretDirectories = new Set(['.aws', '.kube', '.ssh', '.gnupg', '.docker']);
const reviewNames = new Set(['codeowners', 'security.md', 'package.json', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'cargo.lock', 'poetry.lock', 'pipfile', 'pipfile.lock', 'gemfile', 'gemfile.lock', 'composer.json', 'composer.lock', 'go.mod', 'go.sum', 'requirements.txt', 'pyproject.toml', 'setup.py', 'dockerfile', 'docker-compose.yml', 'docker-compose.yaml', 'render.yaml', 'vercel.json', 'netlify.toml', 'procfile', 'makefile', 'jenkinsfile', '.gitlab-ci.yml', '.drone.yml', 'azure-pipelines.yml', 'cloudbuild.yaml', '.gitmodules', '.gitattributes', 'renovate.json']);
const reviewPrefixes = ['.github/', '.circleci/', '.buildkite/', '.vscode/', '.idea/', '.husky/', '.git/hooks/'];
function validRepo(repo) {
  return typeof repo === 'string' && /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo) && repo.length <= 140 && !repo.split('/').some(part => part === '.' || part === '..');
}
function repoAllowed(grant, repo) {
  return validRepo(repo) && grant.repos.some(item => item.toLowerCase() === repo.toLowerCase());
}
function validBranch(branch) {
  return typeof branch === 'string' && branch.length > 0 && branch.length <= 200 && /^[A-Za-z0-9._/-]+$/.test(branch) && !/[\x00-\x20~^:?*\[\\]/.test(branch) && !branch.includes('..') && !branch.includes('//') && !branch.includes('@{') && !branch.startsWith('/') && !branch.endsWith('/') && !branch.endsWith('.') && !branch.split('/').some(part => part.startsWith('.') || part.endsWith('.lock')) && branch !== '@';
}
function checkBranch(grant, branch) {
  if (!validBranch(branch)) fail(400, 'Enter a valid branch name.');
  if (grant.blockedBranches.includes(branch)) fail(403, 'This branch is blocked.');
  const allowed = grant.allowedBranches.length ? grant.allowedBranches : [grant.branch];
  if (!allowed.includes(branch)) fail(403, 'This branch is not on the allow list.');
  return branch;
}
function checkPath(value) {
  if (typeof value !== 'string' || !value || value.length > 600 || value.startsWith('/') || value.includes('\\') || /[\x00-\x1f\x7f]/.test(value) || value.split('/').some(part => !part || part === '.' || part === '..')) {
    fail(400, 'Use a valid relative file path without empty, dot, or parent segments.');
  }
  if (value.split('/').some(part => part.toLowerCase() === '.git')) fail(403, 'Git metadata paths are blocked.');
  return value;
}
function pathWithin(prefix, value) {
  return !prefix || value === prefix || value.startsWith(prefix.replace(/\/$/, '') + '/');
}
function checkPathScope(grant, filePath) {
  checkPath(filePath);
  if (grant.prefix && !pathWithin(grant.prefix, filePath)) fail(403, 'Path is outside this grant.');
  if (grant.blockedPaths.some(blocked => pathWithin(blocked, filePath))) fail(403, 'This file path is blocked.');
  if (hardProtected(filePath)) fail(403, 'Secret-like files are blocked.');
}
function checkFileScope(grant, repo, filePath, action, branch) {
  if (!repoAllowed(grant, repo)) fail(403, 'Repository is outside this grant.');
  if (!grant.permissions.includes(action)) fail(403, 'This file action is blocked.');
  checkBranch(grant, branch || grant.branch);
  checkPathScope(grant, filePath);
  return {
    reviewRequired: action !== 'read' && sensitiveConfig(filePath),
    hardProtected: false
  };
}
function hardProtected(filePath) {
  const lower = filePath.toLowerCase();
  const parts = lower.split('/');
  const name = parts[parts.length - 1];
  return secretNames.has(name) || name.startsWith('.env.') || parts.some(part => secretDirectories.has(part) || part === '.git') || /\.(pem|p12|pfx|key|keystore)$/.test(name) || /^id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$/.test(name);
}
function sensitiveConfig(filePath) {
  const lower = filePath.toLowerCase();
  const name = lower.split('/').pop();
  return reviewNames.has(name) || reviewPrefixes.some(prefix => lower.startsWith(prefix));
}
function extension(filePath) {
  return path.posix.extname(filePath).toLowerCase();
}
function autoSafePath(filePath) {
  return safeExtensions.has(extension(filePath)) && !sensitiveConfig(filePath);
}
function entropy(value) {
  const counts = new Map();
  for (const char of value) counts.set(char, (counts.get(char) || 0) + 1);
  let result = 0;
  for (const count of counts.values()) {
    const probability = count / value.length;
    result -= probability * Math.log2(probability);
  }
  return result;
}
function scanText(content) {
  const findings = [];
  let hard = false;
  if (typeof content !== 'string' || !content.isWellFormed()) return { hard: true, findings: ['Content is not valid Unicode text.'] };
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(content)) return { hard: true, findings: ['Binary or control-character content is not allowed.'] };
  const patterns = [
    [/-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/, 'Private key material'],
    [/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/, 'GitHub credential'],
    [/\bgithub_pat_[A-Za-z0-9_]{40,}\b/, 'GitHub credential'],
    [/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/, 'Cloud access key'],
    [/\bAIza[0-9A-Za-z_-]{35}\b/, 'API key'],
    [/\bxox[baprs]-[A-Za-z0-9-]{20,}\b/, 'Chat service credential'],
    [/\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/, 'Payment service credential'],
    [/\bnpm_[A-Za-z0-9]{30,}\b/, 'Package registry credential'],
    [/\bglpat-[A-Za-z0-9_-]{20,}\b/, 'Repository credential'],
    [/\bsk-[A-Za-z0-9]{32,}\b/, 'API credential'],
    [/\bsk-proj-[A-Za-z0-9_-]{20,}\b/, 'API credential'],
    [/\bAGE-SECRET-KEY-1[0-9A-Z]{20,}\b/, 'Encryption key'],
    [/\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b/, 'GitHub credential']
  ];
  for (const [pattern, label] of patterns) {
    if (pattern.test(content)) {
      findings.push(label + ' detected.');
      hard = true;
    }
  }
  const assignment = /(?:api[_-]?key|secret|token|password|passwd|credential)\s*[:=]\s*['"]?([^\s'"]{12,})/gi;
  for (const match of content.matchAll(assignment)) {
    findings.push('Possible embedded secret assignment.');
    if (entropy(match[1]) > 4.2 || match[1].length >= 24) hard = true;
    break;
  }
  if (/\beyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}\b/.test(content)) findings.push('Possible web token detected.');
  return { hard, findings: [...new Set(findings)] };
}
function autoFileAllowed(filePath, action, content, existing) {
  if (!autoSafePath(filePath)) return false;
  if (action === 'delete') return false;
  if (action !== 'write') return false;
  if (typeof content !== 'string' || Buffer.byteLength(content) > 256 * 1024) return false;
  const scan = scanText(content);
  return !scan.hard && scan.findings.length === 0;
}
function canonicalApiPath(raw) {
  if (typeof raw !== 'string' || !raw.startsWith('/') || raw.includes('\\') || raw.includes('%') || /[;\x00-\x20\x7f?#]/.test(raw)) return null;
  if (raw.includes('//')) return null;
  const trimmed = raw.length > 1 ? raw.replace(/\/+$/, '') : raw;
  if (!trimmed || trimmed.split('/').some(part => part === '.' || part === '..')) return null;
  return trimmed;
}
function normalizeRulePath(value) {
  const canonical = canonicalApiPath(value);
  if (!canonical || canonical.length > 600) fail(400, 'Use a plain GitHub API path without query strings, encoded characters, or dot segments.');
  return canonical;
}
function parseRules(input) {
  if (!Array.isArray(input) || input.length > 1500) fail(400, 'Use up to 1,500 API rules.');
  return input.map(rule => {
    if (rule && rule.match === 'template') return parseCatalogRule(rule);
    if (!rule || !['api', 'uploads'].includes(rule.service) || !['*', 'GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(rule.method) || !['allow', 'block'].includes(rule.effect) || !['exact', 'prefix'].includes(rule.match || 'prefix')) {
      fail(400, 'Invalid API rule.');
    }
    return {
      effect: rule.effect,
      service: rule.service,
      method: rule.method,
      match: rule.match || 'prefix',
      path: normalizeRulePath(rule.path)
    };
  });
}
function parseCatalogRule(rule) {
  const operation = catalogById.get(rule.operationId);
  if (!operation || !['allow', 'block'].includes(rule.effect) || !rule.params || typeof rule.params !== 'object' || Array.isArray(rule.params)) fail(400, 'Invalid catalog action.');
  const params = {};
  for (const name of operation.params) {
    const value = rule.params[name];
    if (typeof value !== 'string' || !value || value.length > 300 || /[?#%\x00-\x20\\]/.test(value) || value.includes('//') || value.split('/').some(part => part === '.' || part === '..' || part === '') || (value.includes('*') && value !== '*')) {
      fail(400, 'Fill every action field with a valid value or * for one path part.');
    }
    params[name] = value;
  }
  return {
    effect: rule.effect,
    service: operation.service,
    method: operation.method,
    match: 'template',
    path: operation.path,
    operationId: operation.id,
    summary: operation.summary,
    params
  };
}
function regexEscape(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
function templateMatches(rule, target, ignoreCase) {
  let pattern = '';
  let last = 0;
  for (const match of rule.path.matchAll(/\{([^}]+)\}/g)) {
    pattern += regexEscape(rule.path.slice(last, match.index));
    const value = rule.params[match[1]];
    pattern += value === '*' ? '[^/]+' : regexEscape(value);
    last = match.index + match[0].length;
  }
  pattern += regexEscape(rule.path.slice(last));
  return new RegExp('^' + pattern + '$', ignoreCase ? 'i' : '').test(target);
}
function ruleMatches(rule, service, method, target) {
  if (rule.service !== service || !(rule.method === '*' || rule.method === method)) return false;
  if (rule.match === 'template') return templateMatches(rule, target, rule.effect === 'block');
  if (rule.effect === 'block') return rule.match === 'exact' ? target.toLowerCase() === rule.path.toLowerCase() : target.toLowerCase() === rule.path.toLowerCase() || rule.path === '/' || target.toLowerCase().startsWith(rule.path.toLowerCase() + '/');
  return rule.match === 'exact' ? target === rule.path : target === rule.path || rule.path === '/' || target.startsWith(rule.path + '/');
}
function matchingRules(grant, service, method, target) {
  return grant.apiRules.filter(rule => ruleMatches(rule, service, method, target));
}
function apiRepo(target) {
  const match = target.match(/^\/repos\/([^/]+)\/([^/]+)(?:\/|$)/i);
  return match ? match[1] + '/' + match[2] : null;
}
function isGraphql(target) {
  return /^\/graphql/i.test(target);
}
function isAccountApi(target) {
  return !apiRepo(target) && !isGraphql(target);
}
function sensitiveApi(target, method = 'GET') {
  const repoBase = /^\/repos\/[^/]+\/[^/]+$/i;
  if (repoBase.test(target)) return !['GET', 'HEAD', 'OPTIONS'].includes(method);
  if (/^\/repos\/[^/]+\/[^/]+\/(?:actions|hooks|keys|environments|installation|collaborators|invitations|rulesets|contents|git|merges|dispatches|transfer|forks|pages|vulnerability-alerts|automated-security-fixes|private-vulnerability-reporting|code-scanning|secret-scanning|dependabot|dependency-graph|security-advisories|deployments|statuses|check-runs|check-suites|codespaces|copilot|interaction-limits|autolinks|topics|properties|import|generate)/i.test(target)) return true;
  if (/^\/repos\/[^/]+\/[^/]+\/branches\/[^/]+\/protection/i.test(target)) return true;
  return /^\/repos\/[^/]+\/[^/]+\/pulls\/\d+\/merge/i.test(target);
}
function sensitiveAccountApi(target) {
  return /^\/user\/(?:keys|gpg_keys|ssh_signing_keys|emails|social_accounts|blocks|orgs|installations|marketplace_purchases|migrations|interaction-limits|repository_invitations|memberships|teams)/i.test(target) || /^\/(?:orgs|enterprises|app|installation|marketplace_listing|scim|teams)/i.test(target);
}
function apiContentPath(target) {
  const match = target.match(/^\/repos\/[^/]+\/[^/]+\/contents[^/]*(?:\/(.*))?$/i);
  if (!match || !match[1]) return null;
  return match[1];
}
function hardProtectedApi(target) {
  const filePath = apiContentPath(target);
  if (!filePath) return false;
  const parts = filePath.split('/');
  if (parts.some(part => !part || part === '.' || part === '..')) return true;
  return hardProtected(filePath);
}
function autoApiAllowed(grant, service, method, target, query, body) {
  if (service !== 'api' || method !== 'POST' || query || !body || typeof body !== 'object' || Array.isArray(body)) return false;
  const repo = apiRepo(target);
  if (!repo || !repoAllowed(grant, repo)) return false;
  const suffix = target.slice(('/repos/' + repo).length);
  let fields;
  if (/^\/issues$/i.test(suffix)) {
    if (typeof body.title !== 'string' || !body.title.trim() || body.title.length > 300) return false;
    fields = ['title', 'body', 'labels', 'assignees', 'milestone'];
  } else if (/^\/issues\/\d+\/comments$/i.test(suffix)) {
    if (typeof body.body !== 'string' || !body.body.trim()) return false;
    fields = ['body'];
  } else if (/^\/pulls\/\d+\/comments$/i.test(suffix) || /^\/pulls\/\d+\/reviews$/i.test(suffix)) {
    if (typeof body.body !== 'string' || !body.body.trim()) return false;
    if (/^\/pulls\/\d+\/reviews$/i.test(suffix)) {
      if (body.event !== undefined && body.event !== 'COMMENT') return false;
      if (body.comments !== undefined) return false;
    }
    fields = ['body', 'commit_id', 'path', 'position', 'side', 'line', 'start_line', 'start_side', 'in_reply_to', 'event'];
  } else if (/^\/pulls$/i.test(suffix)) {
    if (typeof body.title !== 'string' || !body.title.trim() || body.title.length > 300 || typeof body.head !== 'string' || !body.head || body.head.length > 200 || typeof body.base !== 'string' || !body.base || body.base.length > 200) return false;
    if (body.head.includes(':')) return false;
    try {
      checkBranch(grant, body.head);
      checkBranch(grant, body.base);
    } catch {
      return false;
    }
    fields = ['title', 'head', 'base', 'body', 'draft', 'maintainer_can_modify'];
  } else if (/^\/(?:issues|pulls)\/comments\/\d+\/reactions$/i.test(suffix) || /^\/issues\/\d+\/reactions$/i.test(suffix)) {
    if (typeof body.content !== 'string' || !/^(?:\+1|-1|laugh|confused|heart|hooray|rocket|eyes)$/.test(body.content)) return false;
    fields = ['content'];
  } else {
    return false;
  }
  if (Object.keys(body).some(key => !fields.includes(key))) return false;
  const text = JSON.stringify(body);
  if (Buffer.byteLength(text) > 64 * 1024) return false;
  const scan = scanText(text);
  return !scan.hard && scan.findings.length === 0;
}
function autoGitAllowed(changes, commits, isNewBranch) {
  if (isNewBranch || commits > 5 || changes.length > 10) return false;
  let total = 0;
  for (const change of changes) {
    if (!['A', 'M'].includes(change.status)) return false;
    if (change.mode !== '100644' || !['000000', '100644'].includes(change.oldMode)) return false;
    if (!autoSafePath(change.path) || change.binary || change.unscanned || (change.size || 0) > 256 * 1024 || change.findings.length) return false;
    total += change.size || 0;
  }
  return total <= 1024 * 1024;
}
module.exports = {
  autoApiAllowed,
  autoFileAllowed,
  autoGitAllowed,
  autoSafePath,
  canonicalApiPath,
  hardProtected,
  hardProtectedApi,
  catalog,
  catalogById,
  checkBranch,
  checkFileScope,
  checkPath,
  checkPathScope,
  codeExtensions,
  isAccountApi,
  isGraphql,
  apiContentPath,
  apiRepo,
  matchingRules,
  parseRules,
  regexEscape,
  repoAllowed,
  safeExtensions,
  scanText,
  sensitiveApi,
  sensitiveAccountApi,
  sensitiveConfig,
  templateMatches,
  validBranch,
  validRepo,
};
module.exports.pathWithin = pathWithin;