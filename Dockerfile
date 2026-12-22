# The build stage runs on the native builder platform and cross-compiles for
# the target; running the Go compiler under QEMU emulation for arm64 makes
# the publish job many times slower for no benefit.
#
# Both images are named by digest, so that what a build starts from only ever
# changes in a pull request; Renovate proposes the new ones every week.

FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ARG VERSION=dev
ARG TARGETOS
ARG TARGETARCH
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X github.com/secretli/server/cmd.Version=${VERSION}" -o /secretli .

FROM gcr.io/distroless/static-debian12:latest@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2
COPY --from=build /secretli /secretli
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/secretli"]
