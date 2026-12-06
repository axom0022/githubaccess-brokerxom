const { fail } = require('./util');
const { checkFileScope, checkPath } = require('./policy');

const encodePath = value => value.split('/').map(encodeURIComponent).join('/');
const repoApi = repo => '/repos/' + repo.split('/').map(encodeURIComponent).join('/');
const refApi = (repo, branch) => repoApi(repo) + '/git/ref/heads/' + encodePath(branch);
class FileService {
  constructor(github) {
    this.github = github;
  }
  async resolve(repo, branch, filePath, signal, allowDirectory = false) {
    checkPath(filePath);
    let ref;
    try {
      ref = await this.github.json(refApi(repo, branch), { signal });
    } catch (error) {
      if (error.status === 404) fail(404, 'The selected branch was not found.');
      throw error;
    }
    const head = ref && ref.object && ref.object.sha;
    if (!/^[a-f0-9]{40}$/.test(head || '')) fail(502, 'GitHub returned an invalid branch head.');
    const commit = await this.github.json(repoApi(repo) + '/git/commits/' + head, { signal });
    const treeSha = commit && commit.tree && commit.tree.sha;
    if (!/^[a-f0-9]{40}$/.test(treeSha || '')) fail(502, 'GitHub returned an invalid tree.');
    const tree = await this.github.json(repoApi(repo) + '/git/trees/' + treeSha + '?recursive=1', { signal });
    if (!tree || tree.truncated || !Array.isArray(tree.tree)) fail(409, 'The repository tree is too large to verify safely.');
    if (tree.tree.length > 100000) fail(413, 'The repository tree has too many entries to inspect safely.');
    const entries = new Map(tree.tree.map(entry => [entry.path, entry]));
    const parts = filePath.split('/');
    for (let index = 1; index < parts.length; index++) {
      const parent = entries.get(parts.slice(0, index).join('/'));
      if (parent && parent.type !== 'tree') fail(403, 'A parent path is a link or submodule. Only normal directories are allowed.');
    }
    const target = entries.get(filePath);
    if (target && target.type === 'tree' && allowDirectory) {
      return {
        repo,
        branch,
        path: filePath,
        head,
        treeSha,
        target: { sha: target.sha, mode: target.mode, size: 0, type: 'tree' }
      };
    }
    if (target && (target.type !== 'blob' || !['100644', '100755'].includes(target.mode))) {
      if (target.mode === '120000') fail(403, 'Symbolic links are blocked. Choose the real file path.');
      if (target.mode === '160000') fail(403, 'Submodules are blocked.');
      if (target.type === 'tree') fail(400, 'This path is a directory.');
      fail(403, 'Only regular files are allowed.');
    }
    return {
      repo,
      branch,
      path: filePath,
      head,
      treeSha,
      target: target ? { sha: target.sha, mode: target.mode, size: Number(target.size) || 0, type: 'blob' } : null
    };
  }
  async snapshot(repo, branch, filePath, action, signal) {
    const resolved = await this.resolve(repo, branch, filePath, signal);
    const target = resolved.target;
    const snapshot = {
      ...resolved,
      action,
      baseContent: '',
      baseBinary: false
    };
    if (action === 'read') {
      if (!target) fail(404, 'File not found.');
      if (target.size > 2 * 1024 * 1024) fail(413, 'This file is too large for the simple file tool.');
      const blob = await this.github.json(repoApi(repo) + '/git/blobs/' + target.sha, { signal });
      if (!blob || blob.encoding !== 'base64' || typeof blob.content !== 'string') fail(502, 'GitHub returned an unreadable file.');
      return {
        ...snapshot,
        result: {
          type: 'file',
          path: filePath,
          sha: target.sha,
          size: target.size,
          mode: target.mode,
          encoding: 'base64',
          content: blob.content.replace(/\s/g, '')
        }
      };
    }
    if (action === 'delete' && !target) fail(404, 'File not found.');
    if (target) {
      if (target.size > 1024 * 1024) fail(413, 'This file is too large to review safely.');
      const blob = await this.github.json(repoApi(repo) + '/git/blobs/' + target.sha, { signal });
      if (!blob || typeof blob.content !== 'string') fail(502, 'GitHub returned an unreadable file.');
      const buffer = Buffer.from(blob.content, 'base64');
      let text;
      try {
        text = new TextDecoder('utf-8', { fatal: true }).decode(buffer);
      } catch {
        text = null;
      }
      if (text === null || text.includes('\u0000')) {
        snapshot.baseBinary = true;
        if (action === 'write') fail(400, 'Binary files cannot be replaced through the simple file tool.');
      } else {
        snapshot.baseContent = text;
      }
    }
    return snapshot;
  }
  async readDirectory(repo, branch, directory, signal) {
    let ref;
    try {
      ref = await this.github.json(refApi(repo, branch), { signal });
    } catch (error) {
      if (error.status === 404) fail(404, 'The selected branch was not found.');
      throw error;
    }
    const head = ref.object.sha;
    const commit = await this.github.json(repoApi(repo) + '/git/commits/' + head, { signal });
    const tree = await this.github.json(repoApi(repo) + '/git/trees/' + commit.tree.sha + '?recursive=1', { signal });
    if (tree.truncated || !Array.isArray(tree.tree)) fail(409, 'The repository tree is too large to verify safely.');
    if (tree.tree.length > 100000) fail(413, 'The repository tree has too many entries to inspect safely.');
    const prefix = directory ? directory.replace(/\/$/, '') + '/' : '';
    if (prefix) {
      const directoryEntry = tree.tree.find(entry => entry.path === prefix.slice(0, -1));
      if (!directoryEntry || directoryEntry.type !== 'tree') fail(directoryEntry ? 403 : 404, directoryEntry ? 'Symbolic links are blocked.' : 'Directory not found.');
    }
    const children = new Map();
    for (const entry of tree.tree) {
      if (!entry.path.startsWith(prefix)) continue;
      const rest = entry.path.slice(prefix.length);
      if (!rest || rest.includes('/')) continue;
      children.set(entry.path, {
        path: entry.path,
        type: entry.type === 'tree' ? 'dir' : entry.mode === '120000' ? 'symlink' : entry.type === 'blob' ? 'file' : 'submodule',
        sha: entry.sha,
        mode: entry.mode
      });
    }
    return [...children.values()].sort((a, b) => a.path.localeCompare(b.path));
  }
  async apply(snapshot, operation, signal) {
    const current = await this.github.json(refApi(snapshot.repo, snapshot.branch), { signal });
    if (!current || !current.object || current.object.sha !== snapshot.head) fail(409, 'The branch changed after this request was prepared. Review it again.');
    const treeEntry = {
      path: snapshot.path,
      mode: snapshot.target ? snapshot.target.mode : '100644',
      type: 'blob',
      sha: snapshot.action === 'write' ? null : null
    };
    if (snapshot.action === 'write') {
      const blob = await this.github.json(repoApi(snapshot.repo) + '/git/blobs', {
        method: 'POST',
        body: {
          content: Buffer.from(operation.content, 'utf8').toString('base64'),
          encoding: 'base64'
        },
        signal
      });
      if (!blob || !/^[a-f0-9]{40}$/.test(blob.sha || '')) fail(502, 'GitHub did not create the file blob.');
      treeEntry.sha = blob.sha;
    }
    const tree = await this.github.json(repoApi(snapshot.repo) + '/git/trees', {
      method: 'POST',
      body: {
        base_tree: snapshot.treeSha,
        tree: [treeEntry]
      },
      signal
    });
    if (!tree || !/^[a-f0-9]{40}$/.test(tree.sha || '')) fail(502, 'GitHub did not create the file tree.');
    const verifiedTree = await this.github.json(repoApi(snapshot.repo) + '/git/trees/' + tree.sha + '?recursive=1', { signal });
    if (!verifiedTree || verifiedTree.truncated || !Array.isArray(verifiedTree.tree) || verifiedTree.tree.length > 100000) fail(502, 'GitHub did not return a verifiable file tree.');
    const verifiedEntry = verifiedTree.tree.find(entry => entry.path === snapshot.path);
    if (snapshot.action === 'delete') {
      if (verifiedEntry) fail(502, 'The delete tree still contains the file.');
    } else {
      if (!verifiedEntry || verifiedEntry.type !== 'blob' || verifiedEntry.sha !== treeEntry.sha || verifiedEntry.mode !== treeEntry.mode) fail(502, 'The commit tree does not match the approved file transition.');
      const parts = snapshot.path.split('/');
      for (let index = 1; index < parts.length; index++) {
        const parent = verifiedTree.tree.find(entry => entry.path === parts.slice(0, index).join('/'));
        if (parent && parent.type !== 'tree') fail(502, 'The commit tree contains an unsafe parent path.');
      }
    }
    const commit = await this.github.json(repoApi(snapshot.repo) + '/git/commits', {
      method: 'POST',
      body: {
        message: operation.message,
        tree: tree.sha,
        parents: [snapshot.head]
      },
      signal
    });
    if (!commit || !/^[a-f0-9]{40}$/.test(commit.sha || '')) fail(502, 'GitHub did not create the commit.');
    const verifiedCommit = await this.github.json(repoApi(snapshot.repo) + '/git/commits/' + commit.sha, { signal });
    if (!verifiedCommit || !verifiedCommit.tree || verifiedCommit.tree.sha !== tree.sha || !Array.isArray(verifiedCommit.parents) || verifiedCommit.parents.length !== 1 || verifiedCommit.parents[0].sha !== snapshot.head) fail(502, 'GitHub did not preserve the approved commit transition.');
    try {
      await this.github.json(refApi(snapshot.repo, snapshot.branch), {
        method: 'PATCH',
        body: { sha: commit.sha, force: false },
        signal
      });
    } catch (error) {
      const verified = await this.github.json(refApi(snapshot.repo, snapshot.branch), { signal }).catch(() => null);
      if (!verified || !verified.object || verified.object.sha !== commit.sha) {
        if (error.status === 409 || error.status === 422) fail(409, 'The branch changed while the commit was being applied. Nothing was updated.');
        throw error;
      }
    }
    const verified = await this.github.json(refApi(snapshot.repo, snapshot.branch), { signal });
    if (!verified || !verified.object || verified.object.sha !== commit.sha) fail(502, 'The branch update could not be verified.');
    return {
      repo: snapshot.repo,
      path: snapshot.path,
      branch: snapshot.branch,
      action: snapshot.action,
      oldHead: snapshot.head,
      newHead: commit.sha,
      commit: commit.sha,
      tree: tree.sha,
      blob: treeEntry.sha
    };
  }
}
module.exports = { FileService };