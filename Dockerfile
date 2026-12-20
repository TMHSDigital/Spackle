# syntax=docker/dockerfile:1

# Both base images are pinned by digest, so a rebuild of the same commit
# starts from the same bytes and a moved tag cannot change a release.
# Update the digests by hand when the base images change.
FROM --platform=$BUILDPLATFORM golang:1.27@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown
WORKDIR /src
COPY go.mod go.su[m] ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
    -ldflags "-s -w \
      -X github.com/TMHSDigital/spackle/internal/version.Version=${VERSION} \
      -X github.com/TMHSDigital/spackle/internal/version.Commit=${COMMIT} \
      -X github.com/TMHSDigital/spackle/internal/version.Date=${DATE}" \
    -o /out/spackle ./cmd/spackle

# CI job image (docker build --target ci), published as <tag>-ci. CI systems
# that run a job inside an image (GitLab's Docker executor, Jenkins agent
# { docker }, Azure Pipelines container jobs, Bitbucket Pipelines) run the
# job's script with a shell, and --since, --changed and --staged need git, so
# this image has /bin/sh, bash, git and CA certificates, and no ENTRYPOINT.
# It runs as root because those systems expect to: Azure adds its own user
# with groupadd and useradd, GitLab and Bitbucket mount the checkout as root,
# and Jenkins passes its own -u. The checkout is then often owned by another
# user, so git is told to trust every directory (safe.directory). That goes in
# the file GIT_CONFIG_GLOBAL names, not the system config: Spackle runs git
# with GIT_CONFIG_NOSYSTEM=1, and HOME differs from one CI system to the next.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS ci
LABEL org.opencontainers.image.title="spackle-ci" \
      org.opencontainers.image.description="Spackle with a shell and git, for use as a CI job image" \
      org.opencontainers.image.source="https://github.com/TMHSDigital/Spackle" \
      org.opencontainers.image.licenses="Apache-2.0"
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git \
 && rm -rf /var/lib/apt/lists/* \
 && git config --file /etc/spackle-ci.gitconfig --add safe.directory '*'
ENV GIT_CONFIG_GLOBAL=/etc/spackle-ci.gitconfig
COPY --from=build /out/spackle /usr/local/bin/spackle
COPY LICENSE NOTICE THIRD_PARTY_NOTICES /usr/share/doc/spackle/
CMD ["/bin/bash"]

# Runtime stage: distroless, static, non-root. No shell, no package manager.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
LABEL org.opencontainers.image.title="spackle" \
      org.opencontainers.image.description="Agentic security and debugging for systems you own or are authorized to test" \
      org.opencontainers.image.source="https://github.com/TMHSDigital/Spackle" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/spackle /usr/local/bin/spackle
COPY LICENSE NOTICE THIRD_PARTY_NOTICES /usr/share/doc/spackle/
USER nonroot:nonroot
WORKDIR /work
# No EXPOSE: Spackle does not listen on any port.
ENTRYPOINT ["/usr/local/bin/spackle"]
CMD ["help"]
