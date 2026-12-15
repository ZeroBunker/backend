# Runtime image for a prebuilt static binary. Build the binary first, from the server root:
#   CGO_ENABLED=0 GOOS=linux GOARCH=<amd64|arm64> go build -trimpath -o deploy/prod/zerobunkerd ./cmd/zerobunkerd
FROM gcr.io/distroless/static-debian12:nonroot
COPY zerobunkerd /zerobunkerd
USER nonroot
ENTRYPOINT ["/zerobunkerd"]
CMD ["serve"]
