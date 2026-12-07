# githubaccess brokerxom

githubaccess brokerxom is an experimental, memory-only GitHub authorization broker. An owner connects the original GitHub token, defines narrow permissions, and gives a recipient a separate temporary credential. The original token is never returned to recipients.

This is not an independently audited security product. Both classic and fine-grained GitHub personal access tokens are accepted. Fine-grained tokens restricted to the repositories and permissions needed for a test are recommended. A server operator or a compromised server can access the original token while the owner session is active. Restarting the process clears sessions, grants, pending requests, pairings, and audit entries.

## Access modes

The four modes are independent. Selecting one does not implicitly grant another.

Account actions are limited to changing the GitHub display name and creating a personal repository. Repository creation always requires exact owner approval, even when other account approvals are disabled. Private-only repository creation is the default. Account-wide API endpoints are a separate control.

Simple file access supports selected repositories, exact branch allow and block lists, an optional path prefix, blocked paths, and read, write, and delete actions. An empty branch allow list means only the suggested default branch. Blocked branches win. File changes require owner approval by default. The path prefix and blocked paths also bound every Git push.

Normal Git access supports clone and fetch and staged push for selected repositories. Clone and fetch advertise only allowed, non-blocked branches and hide other branch names. They expose every path on those branches, so the broker fails closed when a file prefix or blocked paths are configured. Git push is restored behind exact staged inspection and approval by default.

GitHub API access uses explicit allow and block rules. Rules can be created through quick choices, friendly fields, the bundled REST catalog, or custom exact and prefix rules. Repository access, account-wide endpoints, sensitive repository and administration endpoints, GraphQL, and uploads have separate controls. API writes require exact owner approval by default.

## Separate owner and recipient portals

The owner application and recipient portal now have different HTML documents and JavaScript bundles. The owner portal is served at `/` and loads `/app.js`. The recipient portal is served at `/access` and `/pair` and loads `/recipient.js` and `/pair.js`. The recipient bundle contains no owner token-connection code, owner session storage, or owner approval functions. The owner bundle contains no recipient pairing implementation.

Production requires two distinct origins. Set `KEYROOM_OWNER_ORIGIN` to the private owner-portal origin and `KEYROOM_ACCESS_ORIGIN` to the recipient-portal origin. `KEYROOM_OWNER_ORIGINS` and `KEYROOM_ACCESS_ORIGINS` can contain comma-separated aliases. The owner origin receives owner pages and owner APIs only. The recipient origin receives recipient pages, recipient APIs, Git transport, and GitHub API proxy routes only. Shared health and stylesheet routes remain available. Both hostnames must route to this broker so it can enforce the boundary; do not publish both bundles on one unrestricted static origin.

The owner creates share and handoff links using the configured recipient origin. The recipient portal uses its own origin for API requests. If a reverse proxy such as Vercel is used, route both hostnames to the backend and preserve the original host or origin for portal classification. The direct Git origin, including Render's external URL when configured, is treated as a recipient endpoint. Local development without portal-origin variables keeps both portals on the local origin for convenience; that mode does not provide origin isolation.

## File protections

File operations validate the repository, action, branch, and relative path before contacting GitHub. Git metadata paths, secret-like filenames, parent traversal, symbolic links, and submodule paths are rejected. The broker reads the branch head and complete Git tree, rejects links in parent directories, and uses a Git blob, tree, commit, and branch-ref transition rather than a blind contents replacement.

A pending file request captures the old branch head, old blob, complete old content, proposed content, mode, and proposed Git blob. Approval requires the request fingerprint. Applying the request first verifies that the branch head is unchanged. The resulting tree and commit are checked, and the ref update uses a non-force transition. The branch is read again after the update. Deletion review includes the complete text file being deleted. Binary deletions show an explicit binary notice, old blob, mode, and base head rather than pretending to render the bytes.

When file approval is disabled, automatic writes are limited to small documentation and text-data files without detected credential material. Code, configuration, executable files, binary replacement, deletion, links, and protected paths are blocked; they require exact file approval to be enabled. Secret detection is pattern-based and incomplete. It is not a malware scanner or a guarantee that content is safe.

## Git push protections

Git pushes are written to an isolated temporary bare repository first. The broker does not forward the recipient's pack directly to GitHub. It validates pkt-line commands, allows only branch updates, rejects branch deletion and tags, checks the configured branch scope, and inspects every commit in the proposed transition. It rejects merges, non-fast-forward updates, missing objects, symbolic links, submodules, Git metadata changes, secret-like paths, detected credential material, oversized changes, and too many commits or files.

The owner sees each old and new branch head, commit, old and new file blob, mode transition, and complete unified diff. The path prefix and blocked paths are enforced for every commit and final file transition, including automatic pushes. A SHA-256 review digest binds every reviewed commit, file transition, and diff to the approval fingerprint. Approval requires that fingerprint. Before applying, the broker verifies the current remote branch head through the GitHub API. The final push uses force-with-lease against the approved old head and verifies the resulting ref. A changed branch or altered staged review invalidates the approval.

Automatic Git push, when explicitly enabled, accepts only fast-forward documentation changes on existing branches inside the configured path scope, with at most five commits, ten file revisions, 1 MB of total content, and clean commit messages. With exact Git approval enabled, new branches, file deletions, code, configuration, executable modes, and binary content can be reviewed within the same protocol, size, and history limits. Symlink and submodule updates, branch deletion, merges, and non-fast-forward updates are always blocked. A staged push is limited to 100 MB on the wire and a 256 MB temporary inspection area. Four pushes can be prepared concurrently, two staged pushes can wait per owner, and simultaneous push upload buffers share a 256 MB budget. These limits reduce resource exhaustion but do not make a large repository inexpensive to process.

Normal Git clone and fetch expose every path and reachable history on allowed branches, including secret-like files that the simple file tool would hide. They cannot enforce a file prefix or blocked paths, so those grants fail closed instead of silently widening access. Do not enable Git read access when repository-wide branch and history disclosure is unacceptable.

## API protections

API requests require a matching allow rule and no matching block rule. Block rules use case-insensitive path matching. Allow rules remain exact about case and support exact, prefix, and catalog-template matching. Repository and GraphQL endpoint classification is case-insensitive, so path casing cannot bypass repository, account, sensitive, or GraphQL gates. The broker rejects encoded path separators, dot segments, backslashes, control characters, ambiguous paths, and redirects.

Repository API paths require a selected repository. Account-wide paths require the account API switch. Sensitive contents, Git data, repository administration, secrets, hooks, collaborators, branch protection, merge, and dispatch endpoints require the sensitive API switch. Contents API reads must use an allowed branch, reject tag and commit refs, and reject symbolic links and link parent directories. GraphQL requires account-wide access, sensitive access, manual approval, and an explicit GraphQL rule.

Manual API approval captures the method, host service, canonical path, complete query string, content type, body bytes, body size, and SHA-256. The owner must approve that fingerprint. Execution uses the stored bytes rather than recipient-supplied replacement data. Uploads always require manual approval and are stored in bounded temporary files while pending.

Automatic API writes, when explicitly enabled, are limited to selected issue, pull-request, comment, review, and reaction operations with validated fields, small bodies, and no detected credential material. Other writes require manual approval. API rules can reach alternate endpoints that expose related data. Disabling a file action or an exact endpoint does not prove that the same result is impossible through another allowed endpoint.

## Credentials and pairing

Bearer grants return a separate random recipient key once. It can be used with the recipient page, API, and normal Git. The share link does not contain the key. The owner can create an encrypted handoff. The server stores only AES-GCM ciphertext, while the decryption secret stays in the URL fragment and is never sent to the server. A handoff can be retrieved once, expires after 15 minutes, and remains a bearer credential for anyone who obtains the complete link.

Device-paired grants use a one-time pairing code and a P-256 key pair created by the recipient browser. The private key is non-exportable and stored in IndexedDB. Each request is signed with the method, path, query, host, timestamp, and a single-use nonce. The pairing code cannot authenticate by itself. Paired credentials are browser-bound and cannot use normal Git. A compromised browser can still use the credential until it expires or is revoked.

Owner sessions use a separate owner key in browser sessionStorage. Recipient requests never receive the owner key. Keys and tokens should not be placed in URLs, chat messages, shell arguments, logs, persistent Git configuration, or browser localStorage.

## Original token protection

Classic `ghp_` tokens and fine-grained `github_pat_` tokens are accepted. Classic tokens require explicit owner confirmation. Set `KEYROOM_ALLOW_CLASSIC_TOKEN=0` to disable classic tokens. Classic tokens with high-risk scopes are rejected unless `KEYROOM_ALLOW_BROAD_CLASSIC_TOKEN=1` is set.

The original token is sealed with AES-256-GCM before it is stored in the in-memory session. Each record uses a random initialization vector and authenticated session context. The vault key is random per process unless `KEYROOM_TOKEN_VAULT_KEY` is set to a 32-byte base64 value or 64 hexadecimal characters. Owner sessions are also bound to a browser fingerprint. Set `KEYROOM_BIND_OWNER_IP=1` to include the client address in that binding.

The original token is never returned to recipients, included in links, written to audit entries, or stored as session plaintext. Logout, expiry, replacement, client-binding failure and vault failure wipe the sealed record. The server must decrypt the token to call GitHub, so encryption in memory does not protect against a fully compromised running process.

## Expiry, limits, approval, and revocation

Grants have a hard lifetime and an idle timeout, each between 1 and 480 minutes. The defaults are a 30-minute lifetime, a five-minute idle timeout, 1,000 authenticated requests, and 60 requests per rolling minute. Request counts include denied attempts and Git protocol steps. Rate history survives rotation, while the request counter resets. Hard expiry is preserved by rotation.

Pending requests expire after five minutes. Approval state is bounded to 20 pending requests per grant, 100 per owner, 500 globally, 16 MB per owner, and 32 MB globally, including processing requests. Staged Git and upload files have separate disk limits. Stored API rules are bounded per owner and globally. Denied and expired requests have their submitted content removed. Revocation removes the credential and handoff, invalidates pending approvals, and aborts tracked in-flight work where the runtime permits it.

Revocation cannot undo a GitHub change that already completed. Network timing can allow an upstream operation to finish after the owner revokes access. Grant credentials remain usable within their permissions until revocation or expiry, so a leaked credential is not zero risk.

The audit log is process-local and bounded to 5,000 entries. It excludes common secret fields and records fingerprints rather than request bodies. Optional file logging uses mode 0600 when possible. The hash chain is not an immutable or tamper-proof audit store.

## Recipient example

For a bearer file grant, open `/access` and enter the key received through a trusted handoff. The page shows the permitted repositories, branches, paths, actions, and approval requirements. To read or write, select a repository, enter a path, choose a branch, and use the file tool. A 202 response means the owner must approve the exact request before it reaches GitHub.

For the API, the recipient can use a browser session on the access page or an HTTP client. Keep the key in an environment variable only for the session, never directly in a command argument. For example:

read -rsp "Access key: " KEYROOM_KEY; echo
export KEYROOM_KEY
node -e 'fetch("https://broker.example/api/access", { headers: { Authorization: "Bearer " + process.env.KEYROOM_KEY } }).then(async r => { console.log(r.status, await r.text()) })'
unset KEYROOM_KEY

For normal Git, use the URL shown for the grant and let Git prompt for credentials:

git -c credential.helper= clone https://broker.example/git/OWNER/REPOSITORY.git
git -c credential.helper= push origin HEAD

Use `keyroom` as the username and the recipient access key as the password. The owner's GitHub token is never used as the recipient password. A push may be rejected until the owner approves the exact staged request. Check the request ID shown by Git with the grant credential.

For paired access, open `/pair`, enter the grant ID and one-time code, and keep using the same browser profile. Use the forget control when finished on a shared device.

## Local owner page and recipient tunnel

For a local session, start the broker with `npm start` and open `http://localhost:3000`. Connect GitHub and create access from the owner page. When the share window opens for a bearer grant, the broker starts a temporary public tunnel and prepares a one-time recipient link. The owner page and owner APIs stay on localhost. The public tunnel serves only the recipient portal, recipient APIs, Git transport, handoff redemption, and GitHub API proxy routes.

Cloudflared is the first tunnel provider. On Linux x64, the broker can download the pinned cloudflared release into a temporary cache and verifies its size and SHA-256 checksum before execution. Set `CLOUDFLARED_PATH` to use an existing binary, or `KEYROOM_TUNNEL_AUTO_DOWNLOAD=0` to disable downloading. If cloudflared cannot provide a reachable URL, the broker tries localtunnel 2.0.2 through `npx`. Set `KEYROOM_TUNNEL_ORIGIN` to an HTTPS tunnel that you manage if you want to use that endpoint instead. Set `KEYROOM_TUNNEL=0` to disable managed tunnels.

The bearer link has the form `/access#handoff.ID.SECRET`. The server stores the encrypted recipient key for one retrieval and the fragment contains the decryption secret. The original GitHub token is never placed in the link. The fragment is not sent to the tunnel in HTTP requests, but the complete link is still a bearer secret and a chat application can log it. Treat the link as sensitive, use a trusted channel, and rely on the short expiry and one-time retrieval to reduce exposure. This does not make an intercepted link safe.

The share window also creates hosted launcher fallbacks for `https://githubacess-brokerxom.vercel.app` and `https://keyroom-seven.vercel.app`. These use the same `/access` endpoint as the hosted version and lead the recipient back to the temporary tunnel. When the hosted backend is connected, Vercel rewrites the recipient routes to Render and the recipient bundle handles both handoff and launcher fragments. The static launcher in `hosted/` remains available for deployments without a backend. The direct tunnel link remains the primary local-sharing method and does not depend on the hosted deployment.

The managed tunnel stops when the local broker stops. An owner can also stop it with `DELETE /api/tunnel` from localhost. Tunnel controls are rejected on the public recipient origin, and the public origin cannot retrieve the owner page, owner JavaScript, owner session APIs, or approval controls. Keep the local broker running while the recipient uses the grant.

## Hosted Render and Vercel deployment

The Render Blueprint defines the backend service `githubaccess-brokerxom-backend`. Its owner origin is `https://githubaccess-brokerxom-backend.onrender.com`. The recipient origins are `https://githubacess-brokerxom.vercel.app` and `https://keyroom-seven.vercel.app`. The owner origin is not included in recipient responses or share links.

The Vercel deployment serves the static landing page at `/` and rewrites `/access`, `/pair`, recipient scripts, recipient APIs, Git transport, GitHub API proxy routes, uploads, and health checks to the Render backend. Vercel preserves the original host for backend portal classification. The recipient portal handles API requests on its own origin.

Vercel rewrites are subject to the hosting plan's request and response body limits. Large Git pushes or API uploads may need a direct recipient Git origin on a separate hostname that is also routed to the same backend. Render Free sleeps and restarts, which clears all in-memory sessions, grants, pairings, handoffs, and pending approvals.

## Run and test

Run `npm start` to start the local service. Run `npm test` to execute the mocked integration suite and UI checks. The suite covers scoped file access, symlink rejection, exact file transitions, approval fingerprints, account actions, API read and write approvals, automatic-write restrictions, real local Git clone and staged push, non-fast-forward rejection, symlink push rejection, revocation during a blocked write, pairing, replay rejection, encrypted handoff, approval bounds, rate limits, rotation, and audit behavior.

The tests use a local GitHub mock and local Git repositories. They cover branch-filtered Git advertisements, rejection of wants outside allowed branch tips, Contents API symlink rejection, one-time handoff, exact review rendering, automatic API write restrictions, and the existing file, Git, pairing, and revocation cases. They do not use a live GitHub account, validate provider proxy behavior, or establish production security. No absolute security guarantee is made.
