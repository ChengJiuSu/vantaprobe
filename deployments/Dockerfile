# syntax=docker/dockerfile:1

ARG GO_IMAGE=golang:1.26-alpine
ARG ALPINE_IMAGE=alpine:3.21

FROM ${GO_IMAGE} AS builder
ARG GOPROXY=https://proxy.golang.org,direct
ENV GOPROXY=${GOPROXY}
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/vantaprobe ./cmd/vantaprobe

FROM ${ALPINE_IMAGE}
RUN apk add --no-cache ca-certificates tzdata \
 && adduser -D -H vantaprobe \
 && mkdir -p /data \
 && chown -R vantaprobe:vantaprobe /data
WORKDIR /app
COPY --from=builder /out/vantaprobe /usr/local/bin/vantaprobe
COPY configs /app/configs

USER vantaprobe
EXPOSE 8080
ENTRYPOINT ["vantaprobe"]
CMD ["server", "--config", "/app/configs/server.example.yaml"]
