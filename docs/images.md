# Container image scans

A scan of a directory reads the source tree, so it sees the packages a lockfile names. The operating system packages of the base image, and anything an install step adds, exist only in the built image. An image scan reads those.

```shell
spackle scan image:myapp:1.4 --dockerfile Dockerfile
spackle scan image:sha256:3758d08e096c
```

## What it needs and sends

- [Trivy](https://trivy.dev) on `PATH`. The scan is Trivy's: `trivy image --scanners vuln,secret,misconfig`, run in an empty directory of its own like the other scanner adapters. Without Trivy the scan is refused with exit code 2.
- The image in the local Docker or Podman store (`docker build`, `podman build` or `docker pull` first). Trivy is told to read only from there (`--image-src docker,podman`), so nothing is pulled from a registry. `--allow-pull` adds the registry as a source.
- Trivy downloads its vulnerability database, so `--offline` refuses an image scan.
- No model is called and no scope file is needed: nothing is sent to a running system.

The reference after `image:` is a name with an optional tag or digest, or an image id. It is passed to Trivy after `--`, so it is never read as a flag.

## What it reports

| Finding | Class | From |
| :--- | :--- | :--- |
| A package with a known vulnerability, with the installed and fixed versions | `vulnerable-dependency` | Trivy's package and vulnerability data, for operating system and language packages |
| A credential in any layer, including one a later step deleted | `hardcoded-secret` | Trivy's secret rules, per layer. Trivy masks the value, and Spackle stores none of it |
| A misconfiguration in a file inside the image that Trivy checks | by check, as for a directory scan | Trivy's misconfiguration checks |

Each finding names the image, the path Trivy found it at, and the layer's history entry, such as `RUN /bin/sh -c apk add curl`.

## Linking findings to the Dockerfile

With `--dockerfile <file>`, the Dockerfile the image was built from, each finding points at a line of it:

- A package or secret in a layer that an instruction of the final stage made (`RUN`, `COPY`, `ADD`) points at that instruction. The layer's history entry is matched to the instruction text.
- Anything else points at the final stage's `FROM` line: the base image added it. The fix then says to move to a base image release that ships the fixed version.

The match is by text, so a Dockerfile changed since the image was built may send a finding to the `FROM` line. Rebuild, or scan without `--dockerfile`.

## Not covered

- Images in a registry that were never pulled, unless `--allow-pull` is given.
- Reachability: whether the image's code calls a vulnerable package is not checked.
- Base images are not compared with newer releases; the fixed version is Trivy's.
