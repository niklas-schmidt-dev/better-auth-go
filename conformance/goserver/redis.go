package main

import (
	"fmt"
	"strings"

	goredis "github.com/redis/go-redis/v9"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/redis"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

func openRedis(raw string) (db.KV, func(), error) {
	address, prefix, ok := strings.Cut(raw, "#")
	if !ok || prefix == "" {
		return nil, nil, fmt.Errorf("--redis needs a key prefix after #")
	}
	opts, err := goredis.ParseURL(address)
	if err != nil {
		return nil, nil, err
	}
	client := goredis.NewClient(opts)
	return redis.New(client, redis.Options{Prefix: prefix}), func() { _ = client.Close() }, nil
}
