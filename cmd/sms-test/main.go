package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	mercusyssms "github.com/nexirum/go-mercusys-sms"
)

func main() {
	var baseURL, model, action, to, message, stack string
	var insecure, forceLogin bool
	flag.StringVar(&baseURL, "router", "https://192.168.1.254", "router base URL")
	flag.StringVar(&model, "model", string(mercusyssms.ModelMB5205G), "router model: MB520-5G or MB115-4G")
	flag.StringVar(&action, "action", "list", "action: list, unread-count, send, mark-read, delete, outbox, or delete-outbox")
	flag.StringVar(&to, "to", "", "destination phone number for send")
	flag.StringVar(&message, "message", "Test from go-mercusys-sms", "SMS text for send")
	flag.StringVar(&stack, "stack", "", "message stack value for mark-read, delete, or delete-outbox")
	flag.BoolVar(&insecure, "insecure", true, "allow the router self-signed TLS certificate")
	flag.BoolVar(&forceLogin, "force-login", false, "allow MB115-4G to end another active web session")
	flag.Parse()

	password := os.Getenv("MERCUSYS_PASSWORD")
	if password == "" {
		log.Fatal("set MERCUSYS_PASSWORD")
	}

	client, err := mercusyssms.New(mercusyssms.Config{
		BaseURL:            baseURL,
		Model:              mercusyssms.Model(model),
		Password:           password,
		ForceLogin:         forceLogin,
		InsecureSkipVerify: insecure,
		Timeout:            15 * time.Second,
	})
	if err != nil {
		log.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	switch action {
	case "list":
		messages, err := client.ListSMS(ctx)
		if err != nil {
			log.Fatal(err)
		}
		for _, sms := range messages {
			fmt.Printf("index=%s from=%s time=%s unread=%v stack=%s\n%s\n\n",
				sms.Index, sms.From, sms.ReceivedTime, sms.Unread, sms.Stack, sms.Content)
		}

	case "unread-count":
		count, err := client.UnreadCount(ctx)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("unread=%d\n", count)

	case "send":
		if to == "" {
			log.Fatal("provide -to for action=send")
		}
		result, err := client.SendSMS(ctx, to, message)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("success=%v recipient=%s send_result=%s send_time=%s\n",
			result.Success, result.Recipient, result.SendResult, result.SendTime)

	case "mark-read":
		if stack == "" {
			log.Fatal("provide -stack for action=mark-read")
		}
		err := client.MarkSMSRead(ctx, mercusyssms.SMSMessage{Stack: stack})
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println("message marked as read")

	case "delete":
		if stack == "" {
			log.Fatal("provide -stack for action=delete")
		}
		err := client.DeleteSMS(ctx, mercusyssms.SMSMessage{Stack: stack})
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println("message deleted")

	case "delete-outbox":
		if stack == "" {
			log.Fatal("-stack is required")
		}
		err := client.DeleteSentSMS(ctx, mercusyssms.SentSMSMessage{Stack: stack})
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println("sent message deleted")

	case "outbox":
		messages, err := client.ListSentSMS(ctx)
		if err != nil {
			panic(err)
		}

		for _, msg := range messages {
			fmt.Printf(
				"index=%s to=%s time=%s stack=%s\n%s\n\n",
				msg.Index,
				msg.To,
				msg.SendTime,
				msg.Stack,
				msg.Content,
			)
		}

	default:
		log.Fatalf("unknown action %q", action)
	}
}
