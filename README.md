# githubaccess-brokerxom
githubaccess brokerxom provides safe, controlled access to a GitHub access token without security risks and no permenant access

githubaccess brokerxom, in-memory GitHub access broker for people and services. Start it with `node server.js` and open http://localhost:3000. It requires Node.js 20+ and, for Git operations, a standard Git client. The owner connects a GitHub personal access token; recipients receive a different, expiring githubaccess brokerxom key. GitHub ultimately applies the original token's permissions and repository protections.

## Access types

Each grant can have a custom hard lifetime (1-480 minutes), inactivity timeout, and an optional authenticated-request limit, and an optional per-key rolling rate limit (requests per number of seconds). Rate-limited attempts return 429 and do not extend inactivity. The rolling limit counts authenticated requests, including denied operations, recipient-page checks, and individual Git protocol steps. Rotation preserves the rolling-window history, so it does not reset a rate limit. The server also has a separate global IP-based limiter. The owner session can end earlier than the chosen hard lifetime. Every authenticated request counts, including opening the recipient page, blocked requests and individual Git protocol steps. An exhausted count prevents new authenticated requests but does not automatically cancel in-flight requests or already-pending file approvals. The limit is a request budget, not a count of human actions.

The owner session is authenticated with a separate high-privilege owner-session key held in the current browser tab’s session storage when available (and otherwise only in JavaScript memory); it is not the recipient key. Do not share it. This avoids relying on third-party cookies in the embedded preview.

Owners can rotate an unexpired key: its old key is immediately revoked, pending requests for the old key can no longer be approved, and the new key keeps the original hard expiry while its inactivity timer and request count reset. To change any permissions, revoke the old key and create a new grant.

Custom fields are name/value notes visible to recipients. They are not security controls; do not put secrets in them. A grant's Details button shows the policies and custom fields, not the secret key.

Each grant may include any combination of:

0. **Account actions:** Change the owner's GitHub profile display name (not the username), and/or create a repository under the owner's personal account. These require no existing repository to be selected. The owner can require approval and make new repositories private-only; both defaults are on. The recipient uses the account controls on their link, or sends `POST /api/account` with `{"action":"profile_name","name":"New Name"}` or `{"action":"create_repo","name":"new-repo","private":true}`. If approval is enabled, this returns a request ID; the owner must approve in their dashboard. A new repository is initialized with a README but is not automatically added to Git access. GitHub must authorize the action: a fine-grained token needs Profile write to change the display name and sufficient repository creation permissions for creation. Classic tokens need the relevant scopes. These controls do not apply to custom GitHub API rules, which can allow the same actions independently and without approval.
1. **Simple file access:** Read, create/update, or delete individual files on selected repositories, a recipient-selected branch (with a suggested default), an optional allowed path prefix, and optional blocked file/folder prefixes. The blocked paths take precedence. Writes and deletions can require owner approval in the dashboard.
2. **Normal Git over HTTP:** Clone/fetch and/or push selected repositories using a Git client. This is Git smart HTTP, not a simulated push. When prompted, the recipient uses any username and their githubaccess brokerxom key as the password. The remote is `https://YOUR-BROKER-HOST/git/OWNER/REPO.git`. For example, `git -c credential.helper= clone REMOTE` disables configured credential helpers for that command; use the same option when pushing to avoid saving the key. Never put the key in the remote URL.
3. **GitHub API proxy:** Method and path-prefix allow/block rules for `api.github.com` (service `api`, including REST and GraphQL) and `uploads.github.com` (service `uploads`). Clients send a githubaccess brokerxom key as `Authorization: Bearer KEY` to `https://YOUR-BROKER-HOST/github/PATH` or `https://YOUR-BROKER-HOST/uploads/PATH`. For example, `/github/repos/owner/repo/issues` maps to GitHub's `/repos/owner/repo/issues` endpoint, preserving query parameters and the request body. GitHub sees the owner's token, never the recipient's githubaccess brokerxom key.

The bundled catalog contains 1,288 operations from the official [GitHub REST API OpenAPI description](https://github.com/github/rest-api-description), retrieved 2026-12-06. Search by action or category and add an allow or block rule. For each path field, provide a specific value or `*` for any single path segment. Exact values can include a slash where GitHub accepts it; `*` does not cross slashes. The catalog is a snapshot and does not automatically update. Not every action will work with every token, and redirected downloads and other protocol limitations still apply. The app also offers plain-language quick choices for viewing account information, listing accessible repositories, viewing selected repositories, and listing or creating issues and pull requests. Quick choices generate exact-method, exact-path API rules. These API requests execute directly without owner approval. The built-in account and file tools have separate approval options.

Advanced API rules are written one per line, for example:

```
ALLOW GET api /repos/owner/repo/issues
ALLOW POST api /repos/owner/repo/issues
BLOCK DELETE api /repos/owner/repo
EXACT ALLOW GET api /user
```

Use `*` for every supported HTTP method. `ALLOW * api /` allows the whole API reachable by the token, including GraphQL; `ALLOW * uploads /` enables upload endpoints. A matching block always wins, and unmatched requests are denied. Rules prefixed with EXACT match only the listed path; other rules match the listed path and descendants. Allow rules match paths case-sensitively; block rules match case-insensitively to prevent common bypasses. Prefix rules require a path boundary. Rules act on HTTP method and path, not GitHub's semantic actions: the same action or data can be accessible through a different allowed endpoint, including GraphQL. A rule allowing `POST /graphql` permits any GraphQL operation the token can perform. Check your rules carefully.

**The four access types are independent.** Selected repositories constrain simple file and Git operations, not the API proxy. Optional exact-name branch allow and block lists apply to simple file access and to ordinary Git pushes; empty lists impose no branch restriction and block takes precedence. With branch rules enabled, the Git broker inspects every pushed ref and blocks tags, non-branch refs, signed pushes, unsupported push formats, and compressed HTTP pushes. Git fetch/clone can still read the full repository and its branches. File-path rules and file approval apply only to the simple file interface. GitHub API calls are independent of those branch/path/approval rules and can change branches if permitted by the API rules. GitHub branch protection and token restrictions should be used as additional safeguards.

## Limitations

- The Arena preview is access-protected; its link and Git/API URLs may not be reachable by other people outside the preview session. Use a separately hosted instance to share, after a security review.
- This is a prototype, **not independently audited or production-ready**. A leaked broker key can perform any permitted operations until revoked or expired. Approval can protect built-in account changes and simple-file writes and deletes, not reads, Git or direct API calls. No system can honestly promise zero risk from a leaked bearer key.
- The server receives and holds the original token in process memory. The server operator or a compromised server can access it. Use a trusted host, HTTPS, and a fine-grained GitHub token restricted to necessary repositories and permissions. Never expose a valuable full-access token to an untrusted host.
- All state is in memory. Restarting the process invalidates sessions, GitHub tokens, access keys and pending changes. The owner session expires after eight hours. Grants have both a fixed expiry and an inactivity timeout. Revoking a key aborts active proxy requests where possible, but a change already accepted by GitHub cannot be undone automatically.
- The proxy supports GET, HEAD, OPTIONS, POST, PUT, PATCH and DELETE, selected GitHub-related headers, and request bodies up to 100 MB. It does not follow upstream redirects, so GitHub endpoints that require redirects (such as some downloads), Git LFS, and other GitHub hosts are not fully supported. The proxy is not a promise that every GitHub feature or protocol is supported.
- API paths are checked against rules after decoding; allow rules are case-sensitive and block rules are case-insensitive; encoded backslashes, double-encoded paths, and ambiguous paths are rejected. Block rules cannot account for equivalent actions exposed by other endpoints or GraphQL.
- Git push requires GitHub token contents permissions and may also require GitHub workflow permissions depending on the files. GitHub branch rules and token permissions still apply.
- A production system needs independent security review, encrypted secret storage and key management, strong owner authentication, hardened session and CSRF controls, distributed rate limits, audit logs, monitoring, durable shared state, and safeguards for long-running requests. This server is not designed for serverless deployment or multiple independent instances.

this is still under work and will receive further updates.
case use example : pushing your terminal work to GitHub.

you can use it by local 
OR
use the website

