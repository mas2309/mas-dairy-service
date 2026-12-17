# syntax=docker/dockerfile:1.7
# Imagen mínima: compilación en rust:slim y ejecución en distroless sin shell, como
# usuario no root (uid 65532).

FROM rust:1.97-slim-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p api -p worker \
    && mkdir -p /out \
    && cp target/release/api target/release/worker /out/

FROM gcr.io/distroless/cc-debian12:nonroot
WORKDIR /app
COPY --from=build /out/api /out/worker /app/
USER nonroot:nonroot
ENV TZ=America/Bogota
EXPOSE 8080
ENTRYPOINT ["/app/api"]
