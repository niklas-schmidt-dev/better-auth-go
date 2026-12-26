package mongodb_test

import (
	"context"
	"log"

	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mongodb"
)

func Example() {
	ctx := context.Background()
	client, err := mongo.Connect(options.Client().ApplyURI("mongodb://localhost:27017"))
	if err != nil {
		log.Fatal(err)
	}
	defer client.Disconnect(ctx)

	auth, err := betterauth.New(ctx, betterauth.Config{Database: mongodb.New(client.Database("app"), mongodb.Options{})})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(ctx) // before the client disconnects
}
