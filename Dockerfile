# syntax=docker/dockerfile:1
FROM golang:1.26-alpine AS build

WORKDIR /src
RUN apk add --no-cache ca-certificates
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/souqguard ./cmd/souqguard

FROM alpine:3
RUN apk add --no-cache ca-certificates git && adduser -D -u 10001 guard
COPY --from=build /out/souqguard /usr/local/bin/souqguard
USER guard
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/souqguard"]
