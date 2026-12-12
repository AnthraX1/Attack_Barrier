# Attack Barrier reverse proxy image. Operator-side protection only.
FROM node:22-bookworm AS web
WORKDIR /web
COPY web/package.json ./
RUN npm install
COPY web ./
RUN npm run build:static

FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /web/out ./internal/admin/webui/dist
RUN CGO_ENABLED=0 go build -tags embedui -trimpath -ldflags="-s -w" -o /out/attack-barrier ./cmd/attack-barrier

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates wget \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /out/attack-barrier /app/attack-barrier
COPY sinklets /app/sinklets
COPY signatures /app/signatures
EXPOSE 8080
ENTRYPOINT ["/app/attack-barrier"]
CMD ["-config", "/app/config.yaml"]
