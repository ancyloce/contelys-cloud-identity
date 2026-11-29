# The proxy of scenario I03, which drops Keycloak's answer to the first creation of an account for an
# address that begins with lost-. It is built from the standard library alone, with the Go of Identity's
# own image.
FROM golang:1.27.0-alpine@sha256:4c9fe60190a2a3350ddc51de80d0224b8a6698d12bdfc999fee45ea9d6c46dbc AS build
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
WORKDIR /src
COPY main.go .
RUN go build -tags scenario -trimpath -o /out/lossy main.go

FROM scratch
COPY --from=build /out/lossy /lossy
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/lossy"]
