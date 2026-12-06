(function () {
  const databaseName = 'keyroom-pairing';
  const storeName = 'credentials';
  function open() {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(databaseName, 1);
      request.onupgradeneeded = () => {
        if (!request.result.objectStoreNames.contains(storeName)) request.result.createObjectStore(storeName, { keyPath: 'id' });
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(new Error('Could not open the paired-device store.'));
    });
  }
  async function get(id) {
    const db = await open();
    return new Promise((resolve, reject) => {
      const request = db.transaction(storeName, 'readonly').objectStore(storeName).get(id);
      request.onsuccess = () => resolve(request.result || null);
      request.onerror = () => reject(new Error('Could not read the paired-device credential.'));
    });
  }
  async function put(value) {
    const db = await open();
    return new Promise((resolve, reject) => {
      const request = db.transaction(storeName, 'readwrite').objectStore(storeName).put(value);
      request.onsuccess = () => resolve();
      request.onerror = () => reject(new Error('Could not store the paired-device credential.'));
    });
  }
  async function remove(id) {
    const db = await open();
    return new Promise((resolve, reject) => {
      const request = db.transaction(storeName, 'readwrite').objectStore(storeName).delete(id);
      request.onsuccess = () => resolve();
      request.onerror = () => reject(new Error('Could not remove the paired-device credential.'));
    });
  }
  function base64url(buffer) {
    let binary = '';
    for (const byte of new Uint8Array(buffer)) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }
  function text(buffer) {
    return new TextDecoder().decode(buffer);
  }
  async function load() {
    if (!window.isSecureContext) return null;
    return get('active');
  }
  async function pair(grantId, code) {
    if (!window.isSecureContext || !window.crypto || !crypto.subtle || !window.indexedDB) throw new Error('Device pairing needs HTTPS and a browser with WebCrypto and IndexedDB.');
    const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const publicKey = await crypto.subtle.exportKey('jwk', keys.publicKey);
    const response = await fetch('/api/pair', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ grantId, code, publicKey })
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || 'Pairing failed.');
    await put({ id: 'active', credentialId: data.credentialId, privateKey: keys.privateKey, publicKey: keys.publicKey, grant: data.grant, created: Date.now() });
    return load();
  }
  async function sign(method, url, record) {
    const target = new URL(url, location.origin);
    if (target.origin !== location.origin) throw new Error('Paired credentials can only be used with this broker.');
    const timestamp = Date.now();
    const nonce = base64url(crypto.getRandomValues(new Uint8Array(18)));
    const payload = ['v1', String(timestamp), nonce, method.toUpperCase(), target.pathname + target.search, location.host].join('\n');
    const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, record.privateKey, new TextEncoder().encode(payload));
    return {
      'X-Keyroom-Key': record.credentialId,
      'X-Keyroom-Proof': 'v1.' + timestamp + '.' + nonce + '.' + base64url(signature)
    };
  }
  async function request(url, options = {}) {
    const record = await load();
    if (!record) throw new Error('No paired credential is stored in this browser.');
    const target = new URL(url, location.origin);
    const headers = new Headers(options.headers || {});
    const auth = await sign(options.method || 'GET', target.href, record);
    headers.set('X-Keyroom-Key', auth['X-Keyroom-Key']);
    headers.set('X-Keyroom-Proof', auth['X-Keyroom-Proof']);
    let body = options.body;
    if (body && typeof body === 'object' && !(body instanceof Blob) && !(body instanceof ArrayBuffer) && !(body instanceof FormData) && !(body instanceof URLSearchParams)) {
      body = JSON.stringify(body);
      if (!headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
    }
    const response = await fetch(target.pathname + target.search, { ...options, headers, body });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || 'Request failed.');
    return data;
  }
  async function forget() {
    await remove('active');
  }
  window.KeyroomPair = { pair, load, forget, request, sign, decode: text };
})();