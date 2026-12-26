package redis_test

import (
	"context"
	"log"

	goredis "github.com/redis/go-redis/v9"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/redis"
)

func Example() {
	client := goredis.NewClient(&goredis.Options{Addr: "localhost:6379"})
	defer client.Close()
	_ = betterauth.Config{SecondaryStorage: redis.New(client, redis.Options{})}
}

// Clear removes all sessions, which signs everybody out.
func ExampleStore_Clear() {
	client := goredis.NewClusterClient(&goredis.ClusterOptions{Addrs: []string{"localhost:7000", "localhost:7001"}})
	defer client.Close()
	store := redis.New(client, redis.Options{Prefix: "shop:auth:"})
	if err := store.Clear(context.Background()); err != nil {
		log.Print(err) // some keys may be left, call it again
	}
}
