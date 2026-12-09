FROM docker.arvancloud.ir/golang:1.26-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/request-engine ./cmd/server

FROM swr.cn-north-4.myhuaweicloud.com/ddn-k8s/gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/request-engine /request-engine
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/request-engine"]
CMD ["--addr", "0.0.0.0:8080"]
