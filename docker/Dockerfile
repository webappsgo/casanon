# =============================================================================
# Build Stage - Compile server and client binaries
# =============================================================================
# Rolling toolchain and runtime tags are required by AI.md.
# hadolint ignore=DL3007
FROM casjaysdev/go:latest AS builder

# Package names follow the required unpinned Alpine package set in AI.md.
# hadolint ignore=DL3018
RUN apk add --no-cache git bash

ARG TARGETARCH
ARG VERSION=devel
ARG PROJECT_NAME=casanon
ARG PROJECT_ORG=webappsgo
ARG INTERNAL_NAME=casanon
ARG BUILD_DATE
ARG BUILD_EPOCH
ARG COMMIT_ID
ARG OFFICIAL_SITE

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -buildvcs=false \
    -ldflags "-s -w -X 'main.Version=${VERSION}' -X 'main.CommitID=${COMMIT_ID}' -X 'main.BuildEpoch=${BUILD_EPOCH}' -X 'main.OfficialSite=${OFFICIAL_SITE}' -X 'main.ProjectName=${PROJECT_NAME}' -X 'main.ProjectOrg=${PROJECT_ORG}' -X 'main.InternalName=${INTERNAL_NAME}'" \
    -o /app/binary/casanon ./src && \
    CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -buildvcs=false \
    -ldflags "-s -w -X 'main.Version=${VERSION}' -X 'main.CommitID=${COMMIT_ID}' -X 'main.BuildEpoch=${BUILD_EPOCH}' -X 'main.OfficialSite=${OFFICIAL_SITE}' -X 'main.ProjectName=${PROJECT_NAME}' -X 'main.ProjectOrg=${PROJECT_ORG}' -X 'main.InternalName=${INTERNAL_NAME}'" \
    -o /app/binary/casanon-cli ./src/client

# =============================================================================
# Runtime Stage - Minimal Alpine image
# =============================================================================
# hadolint ignore=DL3007
FROM alpine:latest

ARG VERSION=devel
ARG BUILD_DATE
ARG BUILD_EPOCH
ARG COMMIT_ID
ARG LICENSE=MIT

# hadolint ignore=DL3018
RUN apk add --no-cache \
    git \
    curl \
    bash \
    tini \
    tor \
    i2pd \
    tzdata \
    ca-certificates && \
    apk upgrade --no-cache

ENV TZ=America/New_York \
    DATABASE_DIR=/data/db/sqlite

COPY --from=builder /app/binary/casanon /usr/local/bin/casanon
COPY --from=builder /app/binary/casanon-cli /usr/local/bin/casanon-cli
COPY docker/rootfs/ /
COPY docker/Dockerfile /root/Dockerfile

RUN chmod 755 /usr/local/bin/casanon /usr/local/bin/casanon-cli /usr/local/bin/entrypoint.sh

EXPOSE 80 53/tcp 53/udp 853/tcp 3128/tcp 9050/tcp

STOPSIGNAL SIGRTMIN+3

HEALTHCHECK --start-period=10m --interval=5m --timeout=15s --retries=3 \
    CMD ["/usr/local/bin/casanon", "--status"]

ENTRYPOINT [ "tini", "-p", "SIGTERM", "--", "/usr/local/bin/entrypoint.sh" ]
