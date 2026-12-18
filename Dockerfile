FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /mercadogo .

FROM alpine:3.22
RUN addgroup -S app && adduser -S -G app app
WORKDIR /app
COPY --from=build /mercadogo ./mercadogo
COPY public ./public
COPY seed.sql ./seed.sql
RUN mkdir /data && chown app:app /data
USER app
ENV DB_PATH=/data/ecommerce.db SEED_FILE=/app/seed.sql
EXPOSE 8080
CMD ["./mercadogo"]
