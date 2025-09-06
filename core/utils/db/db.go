package db

import (
	"context"
	"log"
	"time"

	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

var DB *mongo.Database

// Connect initializes MongoDB connection with a longer timeout
func Connect() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second) // give handshake more time
	defer cancel()

	client, err := mongo.Connect(ctx, options.Client().ApplyURI("mongodb://localhost:27017"))
	if err != nil {
		log.Fatalf("mongo.Connect error: %v", err)
	}

	// Optional: ping to verify
	if err := client.Ping(ctx, nil); err != nil {
		log.Fatalf("mongo.Ping error: %v", err)
	}

	DB = client.Database("redstorm")
	log.Println("Connected to MongoDB database 'redstorm'")
}

// GetCollection returns a reference to a collection
func GetCollection(name string) *mongo.Collection {
	return DB.Collection(name)
}

// InsertExample shows how to use a dedicated timeout per operation
func InsertExample(collection string, doc interface{}) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if _, err := GetCollection(collection).InsertOne(ctx, doc); err != nil {
		log.Printf("InsertOne error: %v", err)
	}
}
