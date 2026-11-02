FROM golang:1.26-alpine AS build

WORKDIR /app

COPY go.mod main.go ./

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /auth-proxy .

FROM scratch

COPY --from=build /auth-proxy /auth-proxy

USER 65532:65532

EXPOSE 8080

ENTRYPOINT ["/auth-proxy"]