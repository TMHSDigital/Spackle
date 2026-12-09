FROM golang:1.22-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -o /out/files .

FROM alpine:3.20
RUN adduser -D -u 10001 files && mkdir /data && chmod 777 /data
COPY --from=build /out/files /usr/local/bin/files
USER files
ENV PORT=8082
EXPOSE 8082
CMD ["files"]
