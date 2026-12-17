FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/hivemoth ./cmd/hivemoth

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/hivemoth /usr/local/bin/hivemoth
USER nonroot:nonroot
EXPOSE 8768
ENTRYPOINT ["/usr/local/bin/hivemoth"]
CMD ["serve", "-demo", "-addr", "0.0.0.0:8768", "-listen-any"]
