package mercusyssms

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
// The method reproduces the page-selection flow used by the MB520 web
// interface before requesting sent-message entries.
func (c *Client) ListSentSMS(ctx context.Context) ([]SentSMSMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.ensureLoginLocked(ctx); err != nil {
		return nil, err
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
// does not mark messages as read. The method reproduces the page-selection flow
// used by the MB520 web interface before requesting SMS entries.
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
