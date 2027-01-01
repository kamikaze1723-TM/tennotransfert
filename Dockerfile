FROM golang:1.27-alpine AS build
WORKDIR /src
COPY . .
ARG TARGETOS=linux TARGETARCH=amd64
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w" -o /sortie/tennotransfert . \
 && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -H windowsgui" -o /sortie/tennotransfert.exe .

FROM alpine:3
RUN apk add --no-cache ca-certificates && mkdir /data /config && chown 1000:1000 /data /config
COPY --from=build /sortie/ /app/
USER 1000:1000
# Dans le conteneur, l'administration écoute partout : c'est compose.yml qui la limite à 127.0.0.1.
ENV TENNO_ADMIN=:8444
VOLUME ["/data", "/config"]
EXPOSE 8443 8444
ENTRYPOINT ["/app/tennotransfert"]
CMD ["serveur"]
