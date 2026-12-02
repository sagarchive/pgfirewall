FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=0.1.0" -o /out/pgfirewall ./cmd/pgfirewall

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
RUN addgroup -S pgfirewall && adduser -S -G pgfirewall pgfirewall
COPY --from=build /out/pgfirewall /usr/local/bin/pgfirewall
RUN mkdir -p /var/lib/pgfirewall && chown -R pgfirewall:pgfirewall /var/lib/pgfirewall
USER pgfirewall
EXPOSE 5432 9090
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 CMD wget -q -O - http://127.0.0.1:9090/healthz >/dev/null || exit 1
ENTRYPOINT ["pgfirewall"]
CMD ["serve"]
