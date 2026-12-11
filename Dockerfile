# Etapa 1: Build do Front-end React/Vite
FROM node:22-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json* ./
RUN npm ci
COPY web/ ./
RUN npm run build

# Etapa 2: Build do Binário Go (Linux estático)
FROM golang:alpine AS go-builder
ENV GOTOOLCHAIN=auto
WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/netscout ./cmd/netscout

# Etapa 3: Imagem final mínima (~20 MB) rodando sem privilégios de root
FROM alpine:3.21
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 netscout
WORKDIR /app
COPY --from=go-builder /out/netscout /app/netscout
COPY --from=web-builder /src/web/dist /app/web/dist

USER netscout

ENV PORT=8080 \
    NETSCOUT_STATIC_DIR=/app/web/dist \
    NETSCOUT_SCAN_POLICY=public_limited \
    TRUST_PROXY=true

EXPOSE 8080
ENTRYPOINT ["/app/netscout", "serve"]
