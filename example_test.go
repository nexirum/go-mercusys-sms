package mercusyssms_test

import (
	"context"
	"fmt"
	"log"
	"time"

	mercusyssms "github.com/nexirum/go-mercusys-sms"
)

func ExampleNew() {
	client, err := mercusyssms.New(mercusyssms.Config{
		BaseURL:            "https://192.168.1.254",
		Password:           "router-password",
		InsecureSkipVerify: true,
		Timeout:            15 * time.Second,
	})
	if err != nil {
		log.Fatal(err)
	}
	_ = client
}

func ExampleClient_SendSMS() {
	client, err := mercusyssms.New(mercusyssms.Config{
		BaseURL:            "https://192.168.1.254",
		Password:           "router-password",
		InsecureSkipVerify: true,
	})
	if err != nil {
		log.Fatal(err)
	}

	result, err := client.SendSMS(context.Background(), "+351900000000", "Hello from Go")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("success=%v state=%s\n", result.Success, result.SendResult)
}

func ExampleClient_ListSMS() {
	client, err := mercusyssms.New(mercusyssms.Config{
		BaseURL:            "https://192.168.1.254",
		Password:           "router-password",
		InsecureSkipVerify: true,
	})
	if err != nil {
		log.Fatal(err)
	}

	messages, err := client.ListSMS(context.Background())
	if err != nil {
		log.Fatal(err)
	}
	for _, message := range messages {
		fmt.Printf("from=%s unread=%v: %s\n", message.From, message.Unread, message.Content)
	}
}

func ExampleClient_UnreadCount() {
	client, err := mercusyssms.New(mercusyssms.Config{
		BaseURL:            "https://192.168.1.254",
		Password:           "router-password",
		InsecureSkipVerify: true,
	})
	if err != nil {
		log.Fatal(err)
	}

	count, err := client.UnreadCount(context.Background())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("unread=%d\n", count)
}

func ExampleClient_MarkSMSRead() {
	client, err := mercusyssms.New(mercusyssms.Config{
		BaseURL:            "https://192.168.1.254",
		Password:           "router-password",
		InsecureSkipVerify: true,
	})
	if err != nil {
		log.Fatal(err)
	}

	ctx := context.Background()
	messages, err := client.ListSMS(ctx)
	if err != nil {
		log.Fatal(err)
	}
	if len(messages) > 0 && messages[0].Unread {
		if err := client.MarkSMSRead(ctx, messages[0]); err != nil {
			log.Fatal(err)
		}
	}
}

func ExampleClient_DeleteSMS() {
	client, err := mercusyssms.New(mercusyssms.Config{
		BaseURL:            "https://192.168.1.254",
		Password:           "router-password",
		InsecureSkipVerify: true,
	})
	if err != nil {
		log.Fatal(err)
	}

	ctx := context.Background()
	messages, err := client.ListSMS(ctx)
	if err != nil {
		log.Fatal(err)
	}
	if len(messages) > 0 {
		if err := client.DeleteSMS(ctx, messages[0]); err != nil {
			log.Fatal(err)
		}
	}
}
