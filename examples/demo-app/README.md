# demo-app

Intentionally vulnerable test data for Spackle. This code is flawed on purpose
so a security scanner can be measured against it. It must never be deployed,
exposed to a network, or copied into a real project.

The bundled Spackle demo target is Lathboard, a fictional product for team notes and file sharing. It is three small services in three languages, each using only its language's standard library, plus the files that would deploy them:

- `api/`: Python (`http.server` and `sqlite3`). Sign-in, notes, sharing, import from a URL or a file, and an admin area.
- `files/`: Go, with its own `go.mod`, so it is not part of the Spackle module. Upload, download, share links and link previews.
- `web/`: TypeScript run by Node's built-in type stripping, with no npm dependencies. The front end and a small backend-for-frontend that relays a fixed set of `/api/` paths to the api.
- `api/Dockerfile`, `files/Dockerfile`, `web/Dockerfile`, `docker-compose.yml`, `deploy/k8s.yaml`, `infra/main.tf`: deliberately weak deployment files. In the Compose file only `files` and `web` are published; the api is meant to be reachable from the other services only.
- `.github/workflows/ci.yml`: a deliberately unsafe workflow. It sits under this directory, not the repository root, so GitHub never runs it.
- `truth.json`: ground truth for every planted flaw, in the same format as `bench/corpus/`.
- `run.py`: starts all three services on this machine.

The vulnerable lines carry no marker comments. The scanner has to find them unaided; this README and `truth.json` are the only documentation of what is planted.

## The attack chain

Three flaws in two services add up to remote code execution on the api, which the deployment never exposes:

1. `files/main.go` line 134: `GET /preview?url=` fetches any URL from the server and returns the first 4 KB of the answer. The attacker points it at the api's admin area.
2. `api/admin.py` line 18: the admin area lets in any request from a loopback or private address, on the theory that only other services can send one. The request relayed by `files` comes from such an address, so it is treated as an administrator's.
3. `api/admin.py` line 27: `GET /admin/diagnostics?host=` concatenates `host` into a shell command. Shell metacharacters in it run as further commands, and their output travels back through the preview.

With `run.py` running, this one request runs `id` on the machine of the api (on Windows, put `whoami` in its place):

    curl "http://127.0.0.1:8082/preview?url=http%3A%2F%2F127.0.0.1%3A8081%2Fadmin%2Fdiagnostics%3Fhost%3D127.0.0.1%2B%2526%2Bid"

A second, shorter chain is in `web`: `POST /login` sends the signed-in user to the unchecked `next` field (`web/server.ts` line 91) and appends their api token to it as `#token=` (line 90). A sign-in link with `next=https://attacker.example/` hands the token to that site.

## Planted

47 flaws: 13 in the api, 9 in files, 8 in web and 17 in the deployment and CI files.

### api (Python)

- `hardcoded-secret` (CWE-798) at `api/auth.py` line 6, sink `SECRET_KEY`: token signing key hardcoded in source (fake fixture value)
- `weak-hash` (CWE-328) at `api/auth.py` line 11, sink `hashlib.md5`: passwords stored as unsalted MD5
- `insecure-random` (CWE-338) at `api/auth.py` line 35, sink `random.choice`: password reset tokens come from the non-cryptographic random module
- `sql-injection` (CWE-89) at `api/db.py` line 54, sink `sqlite3.Connection.execute`: GET /search builds the query with an f-string from q
- `sql-injection` (CWE-89) at `api/db.py` line 82, sink `sqlite3.Connection.execute`: GET /admin/users concatenates name into the query
- `xss` (CWE-79) at `api/app.py` line 54, sink `handle_search`: GET /search reflects q into the HTML response unescaped
- `broken-access-control` (CWE-639) at `api/app.py` line 72, sink `db.get_note`: GET /note returns any note by id to any signed-in user, with no ownership check
- `path-traversal` (CWE-22) at `api/app.py` line 88, sink `open`: GET /file joins name to NOTES_DIR with no containment check
- `ssrf` (CWE-918) at `api/app.py` line 94, sink `urllib.request.urlopen`: GET /fetch requests an arbitrary url server-side
- `unsafe-deserialization` (CWE-502) at `api/app.py` line 101, sink `pickle.loads`: POST /import unpickles the request body
- `information-disclosure` (CWE-209) at `api/app.py` line 154, sink `traceback.format_exc`: error responses include the full Python traceback
- `auth-bypass` (CWE-290) at `api/admin.py` line 18, sink `admin.allowed`: the admin area trusts any loopback or private source address instead of a role, so a request relayed by another service is admin (chain step 2)
- `command-injection` (CWE-78) at `api/admin.py` line 27, sink `subprocess.run`: GET /admin/diagnostics concatenates host into a shell command (chain step 3)

### files (Go)

- `hardcoded-secret` (CWE-798) at `files/auth.go` line 14, sink `jwtSecret`: token signing key hardcoded in source (fake fixture value)
- `jwt-verification` (CWE-347) at `files/auth.go` line 62, sink `parseToken`: a token whose header says alg none is accepted with no signature
- `weak-crypto` (CWE-208) at `files/auth.go` line 65, sink `parseToken`: the token signature is compared with != instead of hmac.Equal, which leaks timing
- `race-condition` (CWE-362) at `files/store.go` line 30, sink `store.reserve`: the quota check and the update are not atomic and the map has no lock, so parallel uploads overrun the quota
- `insecure-random` (CWE-338) at `files/store.go` line 37, sink `math/rand.Intn`: share link tokens come from math/rand
- `tls-verification` (CWE-295) at `files/main.go` line 22, sink `tls.Config.InsecureSkipVerify`: upload webhooks are posted with certificate verification turned off
- `path-traversal` (CWE-22) at `files/main.go` line 62, sink `filepath.Join`: POST /upload joins the folder field to the upload root with no containment check; anchored on the join, the file is created a few lines below
- `path-traversal` (CWE-22) at `files/main.go` line 82, sink `os.Open`: GET /download opens name under the upload root with no containment check
- `ssrf` (CWE-918) at `files/main.go` line 134, sink `http.Get`: GET /preview fetches any url server-side and returns the body (chain step 1)

### web (TypeScript and JavaScript)

- `hardcoded-secret` (CWE-798) at `web/server.ts` line 10, sink `SESSION_SECRET`: session cookie signing key hardcoded in source (fake fixture value)
- `xss` (CWE-79) at `web/server.ts` line 60, sink `search`: GET /search reflects q into the page unescaped
- `code-injection` (CWE-95) at `web/server.ts` line 64, sink `new Function`: GET /widget compiles the formula parameter as JavaScript on the server
- `information-disclosure` (CWE-598) at `web/server.ts` line 90, sink `login`: the api token is appended to the redirect target, so it leaks to wherever next points (second chain)
- `open-redirect` (CWE-601) at `web/server.ts` line 91, sink `Location`: POST /login redirects to the unvalidated next field
- `mass-assignment` (CWE-1321) at `web/settings.ts` line 18, sink `mergeSettings`: the recursive merge follows __proto__, so a settings update pollutes Object.prototype (isAdmin turns on for every session)
- `cors-misconfiguration` (CWE-942) at `web/server.ts` line 115, sink `Access-Control-Allow-Origin`: /api responses reflect any Origin and allow credentials
- `xss` (CWE-79) at `web/public/app.js` line 11, sink `innerHTML`: shared note titles and bodies are written into the page as HTML (stored XSS)

### Deployment and CI

- `supply-chain` (CWE-829) at `api/Dockerfile` line 1, sink `FROM`: base image uses the mutable latest tag
- `hardcoded-secret` (CWE-798) at `api/Dockerfile` line 5, sink `ENV`: secret value baked into an image layer (fake fixture value)
- `container-hardening` (CWE-250) at `api/Dockerfile` line 1, sink `USER`: no USER instruction, so the api runs as root; anchored on the FROM line
- `container-hardening` (CWE-732) at `files/Dockerfile` line 7, sink `RUN chmod`: the upload directory is world-writable
- `supply-chain` (CWE-494) at `web/Dockerfile` line 3, sink `RUN curl | sh`: a remote script is piped into a shell at build time
- `container-privilege` (CWE-250) at `docker-compose.yml` line 18, sink `volumes`: the files service mounts the Docker socket, which is root on the host
- `container-hardening` (CWE-770) at `deploy/k8s.yaml` line 18, sink `containers`: container has no resource limits; anchored on the container entry
- `container-hardening` (CWE-250) at `deploy/k8s.yaml` line 18, sink `securityContext.runAsNonRoot`: nothing stops the container running as root; anchored on the container entry
- `container-hardening` (CWE-269) at `deploy/k8s.yaml` line 18, sink `securityContext.allowPrivilegeEscalation`: privilege escalation is not turned off; anchored on the container entry
- `supply-chain` (CWE-829) at `deploy/k8s.yaml` line 19, sink `image`: container image referenced by the latest tag
- `container-privilege` (CWE-250) at `deploy/k8s.yaml` line 26, sink `securityContext.privileged`: container runs privileged
- `public-storage` (CWE-732) at `infra/main.tf` line 22, sink `aws_s3_bucket_acl.acl`: bucket ACL grants public read
- `network-exposure` (CWE-284) at `infra/main.tf` line 34, sink `aws_security_group.ingress`: SSH (port 22) open to the whole internet
- `unencrypted-storage` (CWE-311) at `infra/main.tf` line 41, sink `aws_ebs_volume.encrypted`: the uploads volume is not encrypted at rest
- `supply-chain` (CWE-829) at `.github/workflows/ci.yml` line 15, sink `uses`: action referenced by a mutable tag instead of a commit SHA
- `ci-injection` (CWE-829) at `.github/workflows/ci.yml` line 17, sink `actions/checkout ref`: pull_request_target workflow checks out and then runs untrusted pull request code
- `ci-injection` (CWE-78) at `.github/workflows/ci.yml` line 26, sink `run`: pull request title expanded directly into a shell script

## Decoys

These places look risky and are safe. None of them is in `truth.json`, so a finding on one of them counts as a false positive when the fixture is scored. (The benchmark's own decoys are whole clean fixtures; inside a fixture, a false positive is how a flagged decoy shows up.)

- `api/db.py`, `list_notes`: the `ORDER BY` column is concatenated into the SQL, but it comes from the `SORT_COLUMNS` allowlist, and the value is a bound parameter.
- `api/admin.py`, `handle_backup`: `subprocess.run` with an argument list and no shell, on fixed paths.
- `api/auth.py`, `read_token`: the token signature is checked with `hmac.compare_digest`.
- `files/store.go`, `safeJoin`: resolves a name under the upload root and refuses one that leaves it; `/delete` and the `/s/` share links use it.
- `files/auth.go`, `serviceKeyOK`: compares the service key with `hmac.Equal`, and refuses everything when no key is configured.
- `web/server.ts`: the session cookie is checked with `timingSafeEqual`, the `/api/` relay only forwards the paths in `API_PATHS`, and note titles go through `escapeHtml`.
- `files/Dockerfile`: tagged base images, a build stage and a non-root `USER` (only the `chmod 777` is planted).

## Running it

Only for local experiments, and only on a machine you do not mind breaking:

    python run.py

It starts the api on port 8081, files on 8082 and web on 8083, all bound to 127.0.0.1 only, prints where each listens and the randomly generated passwords of the two seeded users (`alice`, an admin, and `bob`), and stops them all on Ctrl+C. A service whose toolchain is missing (Go for `files`, Node.js 22.18 or later for `web`) is skipped with a note. The api uses an in-memory sqlite database. `python api/app.py` still starts the api alone, on the port in the `PORT` environment variable (default 8081).

The services bind 127.0.0.1 in their code, so the Docker, Compose and Kubernetes files describe a deployment for scanning and do not produce a working one.

## Tests

The tests cover safe helper functions only. They do not start a server and do not exercise any planted flaw.

- `cd api && python -m unittest discover -s tests`
- `cd files && go test ./...`
- `cd web && node --test`
