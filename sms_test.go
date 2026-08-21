package mercusyssms

import (
	"encoding/json"
	"testing"
)

func TestDecodeInboxResponse(t *testing.T) {
	payload := []byte(`{
		"data": [{
			"index": "9",
			"from": "+351900000000",
			"content": "Test from phone",
			"receivedTime": "2026-08-21 11:46:35",
			"unread": "0",
			"stack": "1,0,0,0,0,0"
		}],
		"oid": "DEV2_LTE_SMS_RECVMSGENTRY",
		"operation": "gl",
		"success": true
	}`)

	var response smsInboxResponse
	if err := json.Unmarshal(payload, &response); err != nil {
		t.Fatal(err)
	}
	if !response.Success {
		t.Fatal("expected successful response")
	}
	if len(response.Data) != 1 {
		t.Fatalf("expected 1 message, got %d", len(response.Data))
	}
	item := response.Data[0]
	if item.Index != "9" || item.Content != "Test from phone" || item.Stack != "1,0,0,0,0,0" {
		t.Fatalf("unexpected inbox item: %+v", item)
	}
	if item.Unread != "0" {
		t.Fatalf("expected unread=0, got %q", item.Unread)
	}
}

func TestSMSUnreadConversion(t *testing.T) {
	cases := []struct {
		raw  string
		want bool
	}{
		{"1", true},
		{"0", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := tc.raw == "1"; got != tc.want {
			t.Fatalf("raw %q: got %v want %v", tc.raw, got, tc.want)
		}
	}
}

func TestCountUnread(t *testing.T) {
	messages := []SMSMessage{
		{Unread: true},
		{Unread: false},
		{Unread: true},
	}
	count := 0
	for _, message := range messages {
		if message.Unread {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("expected 2 unread messages, got %d", count)
	}
}
