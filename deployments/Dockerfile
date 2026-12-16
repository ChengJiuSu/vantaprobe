# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/vantaprobe ./cmd/vantaprobe

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata && adduser -D -H vantaprobe
WORKDIR /app
COPY --from=builder /out/vantaprobe /usr/local/bin/vantaprobe
COPY configs /app/configs

USER vantaprobe
EXPOSE 8080
ENTRYPOINT ["vantaprobe"]
CMD ["server", "--config", "/app/configs/server.example.yaml"]
