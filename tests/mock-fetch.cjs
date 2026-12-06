const real = global.fetch;
global.fetch = async (url, opts = {}) => {
  const u = new URL(url);
  if (['api.github.com', 'uploads.github.com', 'github.com'].includes(u.hostname)) {
    const original = u.hostname;
    u.host = '127.0.0.1:3102';
    u.protocol = 'http:';
    const headers = new Headers(opts.headers || {});
    headers.set('x-keyroom-test-upstream', original);
    return real(u, { ...opts, headers });
  }
  return real(url, opts);
};