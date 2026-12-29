# The build stage runs on the builder's platform and cross-compiles.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/hallmonitor ./cmd/hallmonitor

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/hallmonitor /hallmonitor
EXPOSE 8080 9090
ENTRYPOINT ["/hallmonitor"]
