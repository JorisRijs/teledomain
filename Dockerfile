FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -trimpath -ldflags="-s -w" -o /teledomain ./cmd/teledomain

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends libstdc++6 && rm -rf /var/lib/apt/lists/*
COPY --from=build /teledomain /usr/local/bin/teledomain
WORKDIR /var/lib/teledomain
VOLUME /var/lib/teledomain/data
ENTRYPOINT ["teledomain"]
