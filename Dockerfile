FROM golang:1.26-bookworm AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/admin-panel .

FROM debian:bookworm-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates tzdata wget && rm -rf /var/lib/apt/lists/*
COPY --from=builder /out/admin-panel ./admin-panel
COPY static/ ./static/
COPY products.json ./products.json
ENV TZ=Europe/Moscow PORT=8081
EXPOSE 8081
CMD ["./admin-panel"]
