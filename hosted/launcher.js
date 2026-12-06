(function () {
  const app = document.getElementById('app');
  function show(title, message) {
    app.innerHTML = '<div class="access-wrap"><div class="panel access-card"><div class="eyebrow">RECIPIENT ACCESS PORTAL</div><h1>' + title + '</h1><p class="subtitle">' + message + '</p></div></div>';
  }
  function decode(value) {
    const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
    const binary = atob(normalized);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  }
  const fragment = location.hash.slice(1);
  history.replaceState(null, '', location.pathname);
  if (!fragment.startsWith('launch.')) {
    show('Secure access launcher', 'Open the complete one-time link supplied by the owner. This hosted page only launches a temporary recipient portal and does not store credentials.');
    return;
  }
  try {
    const target = new URL(decode(fragment.slice(7)));
    const allowed = target.protocol === 'https:' && !target.username && !target.password && target.pathname === '/access' && (target.hostname.endsWith('.trycloudflare.com') || target.hostname.endsWith('.loca.lt'));
    if (!allowed) throw new Error('This launcher target is not allowed.');
    app.innerHTML = '<div class="access-wrap"><div class="panel access-card"><div class="eyebrow">RECIPIENT ACCESS PORTAL</div><h1>Open your secure access</h1><p class="subtitle">This access is served by a temporary broker at <strong>' + target.host.replace(/[&<>"']/g, '') + '</strong>. The one-time credential is carried in the link fragment.</p><button class="btn" id="continue-access">Continue to secure access</button><p class="muted">Only continue if you trust the owner who sent this link.</p></div></div>';
    document.getElementById('continue-access').onclick = () => location.replace(target.href);
  } catch (error) {
    show('Access unavailable', 'This one-time launcher is invalid or expired. Ask the owner for a new link.');
  }
})();
