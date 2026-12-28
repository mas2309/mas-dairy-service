# syntax=docker/dockerfile:1.7
# Binario estático (musl) sobre distroless/static: sin glibc, sin shell, sin gestor de
# paquetes. Corre como usuario no root (uid 65532). Solo usamos rustls, así que no hace
# falta OpenSSL ni libc en la imagen final.

FROM rust:1.100-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p api -p worker \
    && mkdir -p /out \
    && cp target/release/api target/release/worker /out/

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=build /out/api /out/worker /app/
USER nonroot:nonroot
ENV TZ=America/Bogota
EXPOSE 8080
ENTRYPOINT ["/app/api"]
