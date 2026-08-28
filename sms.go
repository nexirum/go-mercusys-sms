package mercusyssms

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// SendSMS sends message to number through the router's SIM. Login is
// performed automatically on first use.
func (c *Client) SendSMS(ctx context.Context, number, message string) (*SendSMSResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	number = strings.TrimSpace(number)
	message = strings.TrimSpace(message)
	if number == "" {
		return nil, ErrInvalidNumber
	}
	if message == "" {
		return nil, ErrEmptyMessage
	}
	if err := c.ensureLoginLocked(ctx); err != nil {
		return nil, err
	}
	if c.model == ModelMB1154G {
		return c.sendMB115SMSLocked(ctx, number, message)
	}

	payload := map[string]any{
		"data": map[string]string{
			"index":       "1",
			"to":          number,
			"textContent": message,
			"stack":       stackValue,
			"pstack":      stackValue,
		},
		"operation":    "so",
		"oid":          "DEV2_LTE_SMS_SENDNEWMSG",
		"isuseractive": true,
	}

	plain, err := c.encryptedRequest(ctx, payload, false)
	if err != nil {
		return nil, fmt.Errorf("mercusyssms: submit SMS: %w", err)
	}
	var command commandResponse
	if err := json.Unmarshal(plain, &command); err != nil {
		return nil, fmt.Errorf("mercusyssms: decode submit response: %w", err)
	}
	if !command.Success || command.ErrorCode != 0 {
		return &SendSMSResult{Success: false, ErrorCode: command.ErrorCode, Recipient: number}, ErrSendFailed
	}

	statusPayload := map[string]any{
		"data":         map[string]string{"stack": stackValue, "pstack": stackValue},
		"operation":    "go",
		"oid":          "DEV2_LTE_SMS_SENDNEWMSG",
		"isuseractive": true,
	}
	statusPlain, err := c.encryptedRequest(ctx, statusPayload, false)
	if err != nil {
		return nil, fmt.Errorf("mercusyssms: query SMS status: %w", err)
	}
	var status smsStatusResponse
	if err := json.Unmarshal(statusPlain, &status); err != nil {
		return nil, fmt.Errorf("mercusyssms: decode status response: %w", err)
	}

	result := &SendSMSResult{
		Success:    status.Success,
		ErrorCode:  command.ErrorCode,
		SendResult: status.Data.SendResult,
		Recipient:  status.Data.To,
		SendTime:   status.Data.SendTime,
	}
	if !status.Success {
		return result, ErrSendFailed
	}
	return result, nil
}

// ListSentSMS returns the SMS messages currently stored in the router Outbox.
// It selects the protocol required by the configured router model internally.
func (c *Client) ListSentSMS(ctx context.Context) ([]SentSMSMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.ensureLoginLocked(ctx); err != nil {
		return nil, err
	}
	if c.model == ModelMB1154G {
		return c.listMB115SentSMSLocked(ctx)
	}

	// 1) Select Outbox page 0.
	page0 := map[string]any{
		"data": map[string]string{
			"PageNumber": "0",
			"stack":      stackValue,
			"pstack":     stackValue,
		},
		"operation":    "so",
		"oid":          "DEV2_LTE_SMS_SENDMSGBOX",
		"isuseractive": true,
	}

	if _, err := c.encryptedRequest(ctx, page0, false); err != nil {
		return nil, fmt.Errorf("mercusyssms: select outbox page 0: %w", err)
	}

	// 2) Query Outbox status.
	boxStatus := map[string]any{
		"data": map[string]string{
			"stack":  stackValue,
			"pstack": stackValue,
		},
		"operation": "go",
		"oid":       "DEV2_LTE_SMS_SENDMSGBOX",
	}

	if _, err := c.encryptedRequest(ctx, boxStatus, false); err != nil {
		return nil, fmt.Errorf("mercusyssms: query outbox status: %w", err)
	}

	// 3) Select Outbox page 1.
	page1 := map[string]any{
		"data": map[string]string{
			"PageNumber": "1",
			"stack":      stackValue,
			"pstack":     stackValue,
		},
		"operation": "so",
		"oid":       "DEV2_LTE_SMS_SENDMSGBOX",
	}

	if _, err := c.encryptedRequest(ctx, page1, false); err != nil {
		return nil, fmt.Errorf("mercusyssms: select outbox page 1: %w", err)
	}

	// 4) Read sent-message entries.
	entries := map[string]any{
		"data": map[string]string{
			"stack":  stackValue,
			"pstack": stackValue,
		},
		"operation": "gl",
		"oid":       "DEV2_LTE_SMS_SENDMSGENTRY",
	}

	plain, err := c.encryptedRequest(ctx, entries, false)
	if err != nil {
		return nil, fmt.Errorf("mercusyssms: list sent SMS entries: %w", err)
	}

	var response struct {
		Data      []SentSMSMessage `json:"data"`
		OID       string           `json:"oid"`
		Operation string           `json:"operation"`
		Success   bool             `json:"success"`
	}

	if err := json.Unmarshal(plain, &response); err != nil {
		return nil, fmt.Errorf("mercusyssms: decode outbox response: %w", err)
	}

	if !response.Success {
		return nil, errors.New("mercusyssms: router failed to list sent SMS messages")
	}

	return response.Data, nil
}

// DeleteSentSMS permanently removes message from the router Outbox.
//
// Callers should pass a SentSMSMessage returned by ListSentSMS because the
// router identifies the Outbox entry through its opaque Stack value.
func (c *Client) DeleteSentSMS(ctx context.Context, message SentSMSMessage) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if strings.TrimSpace(message.Stack) == "" {
		return ErrMessageStackRequired
	}

	if err := c.ensureLoginLocked(ctx); err != nil {
		return err
	}
	if c.model == ModelMB1154G {
		return c.deleteMB115SentSMSLocked(ctx, message)
	}

	payload := map[string]any{
		"data": map[string]string{
			"stack":  message.Stack,
			"pstack": stackValue,
		},
		"operation": "do",
		"oid":       "DEV2_LTE_SMS_SENDMSGENTRY",
	}

	plain, err := c.encryptedRequest(ctx, payload, false)
	if err != nil {
		return fmt.Errorf("mercusyssms: delete sent SMS: %w", err)
	}

	var response commandResponse
	if err := json.Unmarshal(plain, &response); err != nil {
		return fmt.Errorf("mercusyssms: decode delete sent SMS response: %w", err)
	}

	if !response.Success || response.ErrorCode != 0 {
		return fmt.Errorf(
			"%w: error code %d",
			ErrDeleteFailed,
			response.ErrorCode,
		)
	}

	return nil
}

// ListSMS returns the SMS messages currently stored in the router Inbox. It
// does not mark messages as read. It selects the protocol required by the
// configured router model internally.
func (c *Client) ListSMS(ctx context.Context) ([]SMSMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.ensureLoginLocked(ctx); err != nil {
		return nil, err
	}
	return c.listSMSLocked(ctx)
}

// UnreadCount returns the number of unread Inbox messages. The count is
// derived from ListSMS and does not change message state.
func (c *Client) UnreadCount(ctx context.Context) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.ensureLoginLocked(ctx); err != nil {
		return 0, err
	}
	messages, err := c.listSMSLocked(ctx)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, message := range messages {
		if message.Unread {
			count++
		}
	}
	return count, nil
}

func (c *Client) listSMSLocked(ctx context.Context) ([]SMSMessage, error) {
	if c.model == ModelMB1154G {
		return c.listMB115SMSLocked(ctx)
	}
	return c.listSMSLegacyLocked(ctx)
}

func (c *Client) listMB115SMSLocked(ctx context.Context) ([]SMSMessage, error) {
	plain, err := c.encryptedRequest(ctx, mb115Actions{
		{kind: mb115ActionSet, oid: "LTE_SMS_RECVMSGBOX", attrs: []string{"PageNumber=1"}},
		{kind: mb115ActionGetList, oid: "LTE_SMS_RECVMSGENTRY", attrs: []string{"index", "from", "content", "receivedTime", "unread"}},
	}, false)
	if err != nil {
		return nil, fmt.Errorf("mercusyssms: list SMS entries: %w", err)
	}
	if _, err := requireMB115ActionSuccess(plain); err != nil {
		return nil, fmt.Errorf("mercusyssms: list SMS entries: %w", err)
	}

	entries := parseMB115ActionResponse(string(plain))[1]
	messages := make([]SMSMessage, 0, len(entries))
	for _, entry := range entries {
		messages = append(messages, SMSMessage{
			Index:        entry["index"],
			From:         entry["from"],
			Content:      entry["content"],
			ReceivedTime: entry["receivedTime"],
			Unread:       entry["unread"] == "1",
			Stack:        mb115EntryStack(entry["__stack"]),
		})
	}
	return messages, nil
}

func (c *Client) sendMB115SMSLocked(ctx context.Context, number, message string) (*SendSMSResult, error) {
	plain, err := c.encryptedRequest(ctx, mb115Actions{
		{kind: mb115ActionSet, oid: "LTE_SMS_SENDNEWMSG", attrs: []string{
			"index=1",
			"to=" + number,
			"textContent=" + message,
		}},
	}, false)
	if err != nil {
		return nil, fmt.Errorf("mercusyssms: submit SMS: %w", err)
	}

	code, err := requireMB115ActionSuccess(plain)
	result := &SendSMSResult{Success: err == nil, ErrorCode: code, Recipient: number}
	if err != nil {
		return result, fmt.Errorf("%w: %v", ErrSendFailed, err)
	}

	// The MB115 action protocol only acknowledges submission. Unlike the MB520
	// JSON protocol, it does not expose a separate per-message status object.
	return result, nil
}

func (c *Client) listMB115SentSMSLocked(ctx context.Context) ([]SentSMSMessage, error) {
	plain, err := c.encryptedRequest(ctx, mb115Actions{
		{kind: mb115ActionSet, oid: "LTE_SMS_SENDMSGBOX", attrs: []string{"PageNumber=1"}},
		{kind: mb115ActionGetList, oid: "LTE_SMS_SENDMSGENTRY", attrs: []string{"index", "to", "content", "sendTime"}},
	}, false)
	if err != nil {
		return nil, fmt.Errorf("mercusyssms: list sent SMS entries: %w", err)
	}
	if _, err := requireMB115ActionSuccess(plain); err != nil {
		return nil, fmt.Errorf("mercusyssms: list sent SMS entries: %w", err)
	}

	entries := parseMB115ActionResponse(string(plain))[1]
	messages := make([]SentSMSMessage, 0, len(entries))
	for _, entry := range entries {
		messages = append(messages, SentSMSMessage{
			Index:    entry["index"],
			To:       entry["to"],
			Content:  entry["content"],
			SendTime: entry["sendTime"],
			Stack:    mb115EntryStack(entry["__stack"]),
		})
	}
	return messages, nil
}

func (c *Client) markMB115SMSReadLocked(ctx context.Context, message SMSMessage) error {
	plain, err := c.encryptedRequest(ctx, mb115Actions{
		{kind: mb115ActionSet, oid: "LTE_SMS_RECVMSGENTRY", stack: message.Stack, attrs: []string{"unread=0"}},
	}, false)
	if err != nil {
		return fmt.Errorf("mercusyssms: mark SMS read: %w", err)
	}
	if _, err := requireMB115ActionSuccess(plain); err != nil {
		return fmt.Errorf("mercusyssms: mark SMS read: %w", err)
	}
	return nil
}

func (c *Client) deleteMB115SMSLocked(ctx context.Context, message SMSMessage) error {
	plain, err := c.encryptedRequest(ctx, mb115Actions{
		{kind: mb115ActionDelete, oid: "LTE_SMS_RECVMSGENTRY", stack: message.Stack},
	}, false)
	if err != nil {
		return fmt.Errorf("mercusyssms: delete SMS: %w", err)
	}
	if _, err := requireMB115ActionSuccess(plain); err != nil {
		return fmt.Errorf("%w: %v", ErrDeleteFailed, err)
	}
	return nil
}

func (c *Client) deleteMB115SentSMSLocked(ctx context.Context, message SentSMSMessage) error {
	plain, err := c.encryptedRequest(ctx, mb115Actions{
		{kind: mb115ActionDelete, oid: "LTE_SMS_SENDMSGENTRY", stack: message.Stack},
	}, false)
	if err != nil {
		return fmt.Errorf("mercusyssms: delete sent SMS: %w", err)
	}
	if _, err := requireMB115ActionSuccess(plain); err != nil {
		return fmt.Errorf("%w: %v", ErrDeleteFailed, err)
	}
	return nil
}

func requireMB115ActionSuccess(plain []byte) (int, error) {
	for _, line := range strings.Split(string(plain), "\n") {
		line = strings.TrimSpace(line)
		var value string
		switch {
		case strings.HasPrefix(line, "$.ret="):
			value = strings.TrimSuffix(strings.TrimPrefix(line, "$.ret="), ";")
		case strings.HasPrefix(line, "[error]"):
			value = strings.TrimPrefix(line, "[error]")
		default:
			continue
		}

		code, err := strconv.Atoi(value)
		if err != nil {
			return 0, fmt.Errorf("invalid router result %q", line)
		}
		if code != 0 {
			return code, fmt.Errorf("router returned code %d", code)
		}
	}
	return 0, nil
}

func mb115EntryStack(raw string) string {
	parts := strings.Split(raw, "#")
	if len(parts) >= 2 {
		return parts[1]
	}
	return raw
}

type mb115ActionKind int

const (
	mb115ActionGet     mb115ActionKind = 1
	mb115ActionSet     mb115ActionKind = 2
	mb115ActionDelete  mb115ActionKind = 4
	mb115ActionGetList mb115ActionKind = 5
)

type mb115Action struct {
	kind   mb115ActionKind
	oid    string
	stack  string
	pstack string
	attrs  []string
}

type mb115Actions []mb115Action

func (actions mb115Actions) encode() string {
	if len(actions) == 0 {
		return ""
	}

	types := make([]string, len(actions))
	var body strings.Builder
	for i, action := range actions {
		types[i] = fmt.Sprintf("%d", action.kind)
		stack := action.stack
		if stack == "" {
			stack = stackValue
		}
		pstack := action.pstack
		if pstack == "" {
			pstack = stackValue
		}
		fmt.Fprintf(&body, "[%s#%s#%s]%d,%d\r\n", action.oid, stack, pstack, i, len(action.attrs))
		body.WriteString(strings.Join(action.attrs, "\r\n"))
		body.WriteString("\r\n")
	}

	return strings.Join(types, "&") + "\r\n" + body.String()
}

func parseMB115ActionResponse(response string) map[int][]map[string]string {
	result := make(map[int][]map[string]string)
	currentIndex := -1
	var current map[string]string

	for _, line := range strings.Split(response, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.HasPrefix(line, "[") {
			end := strings.IndexByte(line, ']')
			if end < 0 {
				continue
			}
			indexText := strings.TrimSpace(line[end+1:])
			index, err := strconv.Atoi(indexText)
			if err != nil {
				currentIndex = -1
				current = nil
				continue
			}
			stack := strings.TrimPrefix(line[:end], "[")
			currentIndex = index
			current = map[string]string{"__stack": stack}
			result[index] = append(result[index], current)
			continue
		}
		if currentIndex < 0 || current == nil {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if found {
			current[key] = value
		}
	}
	return result
}

func (c *Client) listSMSLegacyLocked(ctx context.Context) ([]SMSMessage, error) {
	page0 := map[string]any{
		"data": map[string]string{
			"PageNumber": "0",
			"stack":      stackValue,
			"pstack":     stackValue,
		},
		"operation":    "so",
		"oid":          "DEV2_LTE_SMS_RECVMSGBOX",
		"isuseractive": true,
	}
	if _, err := c.encryptedRequest(ctx, page0, false); err != nil {
		return nil, fmt.Errorf("mercusyssms: select inbox page 0: %w", err)
	}

	boxStatus := map[string]any{
		"data": map[string]string{
			"stack":  stackValue,
			"pstack": stackValue,
		},
		"operation": "go",
		"oid":       "DEV2_LTE_SMS_RECVMSGBOX",
	}
	if _, err := c.encryptedRequest(ctx, boxStatus, false); err != nil {
		return nil, fmt.Errorf("mercusyssms: query inbox status: %w", err)
	}

	page1 := map[string]any{
		"data": map[string]string{
			"PageNumber": "1",
			"stack":      stackValue,
			"pstack":     stackValue,
		},
		"operation": "so",
		"oid":       "DEV2_LTE_SMS_RECVMSGBOX",
	}
	if _, err := c.encryptedRequest(ctx, page1, false); err != nil {
		return nil, fmt.Errorf("mercusyssms: select inbox page 1: %w", err)
	}

	entries := map[string]any{
		"data": map[string]string{
			"stack":  stackValue,
			"pstack": stackValue,
		},
		"operation": "gl",
		"oid":       "DEV2_LTE_SMS_RECVMSGENTRY",
	}
	plain, err := c.encryptedRequest(ctx, entries, false)
	if err != nil {
		return nil, fmt.Errorf("mercusyssms: list SMS entries: %w", err)
	}

	var response smsInboxResponse
	if err := json.Unmarshal(plain, &response); err != nil {
		return nil, fmt.Errorf("mercusyssms: decode inbox response: %w", err)
	}
	if !response.Success {
		return nil, errors.New("mercusyssms: router failed to list SMS messages")
	}

	messages := make([]SMSMessage, 0, len(response.Data))
	for _, item := range response.Data {
		messages = append(messages, SMSMessage{
			Index:        item.Index,
			From:         item.From,
			Content:      item.Content,
			ReceivedTime: item.ReceivedTime,
			Unread:       item.Unread == "1",
			Stack:        item.Stack,
		})
	}
	return messages, nil
}

// MarkSMSRead marks message as read. Callers should pass an SMSMessage returned
// by ListSMS because the router identifies the Inbox slot through its opaque
// Stack value.
func (c *Client) MarkSMSRead(ctx context.Context, message SMSMessage) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if strings.TrimSpace(message.Stack) == "" {
		return ErrMessageStackRequired
	}
	if err := c.ensureLoginLocked(ctx); err != nil {
		return err
	}
	if c.model == ModelMB1154G {
		return c.markMB115SMSReadLocked(ctx, message)
	}

	payload := map[string]any{
		"data": map[string]string{
			"stack":  message.Stack,
			"unread": "0",
			"pstack": stackValue,
		},
		"operation": "so",
		"oid":       "DEV2_LTE_SMS_RECVMSGENTRY",
	}
	plain, err := c.encryptedRequest(ctx, payload, false)
	if err != nil {
		return fmt.Errorf("mercusyssms: mark SMS read: %w", err)
	}

	var response commandResponse
	if err := json.Unmarshal(plain, &response); err != nil {
		return fmt.Errorf("mercusyssms: decode mark-read response: %w", err)
	}
	if !response.Success || response.ErrorCode != 0 {
		return fmt.Errorf("mercusyssms: mark SMS read failed with error code %d", response.ErrorCode)
	}
	return nil
}

// DeleteSMS permanently removes message from the router Inbox. Callers should
// pass an SMSMessage returned by ListSMS because the router identifies the entry
// through its opaque Stack value. This operation has been verified on the
// Mercusys MB520-5G V1.
func (c *Client) DeleteSMS(ctx context.Context, message SMSMessage) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if strings.TrimSpace(message.Stack) == "" {
		return ErrMessageStackRequired
	}
	if err := c.ensureLoginLocked(ctx); err != nil {
		return err
	}
	if c.model == ModelMB1154G {
		return c.deleteMB115SMSLocked(ctx, message)
	}

	payload := map[string]any{
		"data": map[string]string{
			"stack":  message.Stack,
			"pstack": stackValue,
		},
		"operation": "do",
		"oid":       "DEV2_LTE_SMS_RECVMSGENTRY",
	}
	plain, err := c.encryptedRequest(ctx, payload, false)
	if err != nil {
		return fmt.Errorf("mercusyssms: delete SMS: %w", err)
	}

	var response commandResponse
	if err := json.Unmarshal(plain, &response); err != nil {
		return fmt.Errorf("mercusyssms: decode delete response: %w", err)
	}
	if !response.Success || response.ErrorCode != 0 {
		return fmt.Errorf("%w: error code %d", ErrDeleteFailed, response.ErrorCode)
	}
	return nil
}
