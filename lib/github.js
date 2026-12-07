const { fail } = require('./util');

class GitHub {
  constructor(token) {
    this.token = token;
  }
  async request(endpoint, options = {}) {
    if (typeof endpoint !== 'string' || !endpoint.startsWith('/') || endpoint.startsWith('//') || endpoint.includes('\\') || /[\x00-\x20\x7f]/.test(endpoint)) fail(400, 'Invalid GitHub request path.');
    const hosts = { api: 'https://api.github.com', uploads: 'https://uploads.github.com' };
    const service = options.service || 'api';
    if (!hosts[service]) fail(400, 'Invalid GitHub service.');
    const timeout = options.timeout || 20000;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error('timeout')), timeout);
    const outer = options.signal;
    const abort = () => controller.abort(outer && outer.reason ? outer.reason : new Error('aborted'));
    if (outer) {
      if (outer.aborted) abort();
      else outer.addEventListener('abort', abort, { once: true });
    }
    try {
      const response = await fetch(hosts[service] + endpoint, {
        method: options.method || 'GET',
        headers: {
          Authorization: 'Bearer ' + this.token,
          Accept: options.accept || 'application/vnd.github+json',
          'X-GitHub-Api-Version': '2022-11-28',
          'User-Agent': 'githubaccess-brokerxom',
          ...(options.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
          ...(options.headers || {})
        },
        body: options.body === undefined ? undefined : typeof options.body === 'string' || Buffer.isBuffer(options.body) ? options.body : JSON.stringify(options.body),
        redirect: 'manual',
        signal: controller.signal
      });
      return response;
    } catch {
      if (outer && outer.aborted) {
        const error = new Error('The operation stopped because access was revoked or expired.');
        error.status = 409;
        error.code = 'REVOKED';
        throw error;
      }
      fail(502, 'Could not reach GitHub.');
    } finally {
      clearTimeout(timer);
      if (outer) outer.removeEventListener('abort', abort);
    }
  }
  async json(endpoint, options = {}) {
    const result = await this.jsonDetailed(endpoint, options);
    return result.data;
  }
  async jsonDetailed(endpoint, options = {}) {
    const response = await this.buffer(endpoint, options, 16 * 1024 * 1024);
    let data;
    try {
      data = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(response.body));
    } catch {
      data = {};
    }
    if (!response.ok) {
      const status = [400, 401, 403, 404, 409, 410, 422, 429].includes(response.status) ? response.status : 502;
      const message = typeof data.message === 'string' ? data.message.slice(0, 250) : 'GitHub rejected the request.';
      const error = new Error('GitHub: ' + message);
      error.status = status;
      error.upstreamStatus = response.status;
      if (response.headers.get('retry-after')) error.retryAfter = response.headers.get('retry-after');
      throw error;
    }
    return { data, headers: response.headers };
  }
  async buffer(endpoint, options = {}, limit = 5 * 1024 * 1024) {
    const response = await this.request(endpoint, options);
    const length = Number(response.headers.get('content-length') || 0);
    if (length > limit) {
      if (response.body) await response.body.cancel();
      fail(502, 'GitHub response exceeded the broker limit.');
    }
    const reader = response.body ? response.body.getReader() : null;
    const chunks = [];
    let size = 0;
    if (reader) {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.length;
        if (size > limit) {
          await reader.cancel();
          fail(502, 'GitHub response exceeded the broker limit.');
        }
        chunks.push(Buffer.from(value));
      }
    }
    return {
      status: response.status,
      ok: response.ok,
      headers: response.headers,
      body: Buffer.concat(chunks, size)
    };
  }
}

module.exports = { GitHub };