package mercusyssms

// SendSMSResult contains the router-reported state after an SMS submission.
//
// SendResult is intentionally kept as a string because the MB520 firmware's
// numeric state mapping has not yet been fully documented.
type SendSMSResult struct {
	// Success reports whether the router accepted the status query as successful.
	Success bool

	// ErrorCode is the router error code returned by the SMS submission command.
	ErrorCode int

	// SendResult is the raw firmware send-state value.
	SendResult string

	// Recipient is the destination number returned by the router status response.
	Recipient string

	// SendTime is the raw firmware send-time string, when supplied by the router.
	SendTime string
}

// SMSMessage represents one SMS returned by the router Inbox.
//
// ReceivedTime is kept as the firmware-provided string because the timezone
// semantics have not yet been fully documented. Stack is an internal firmware
// identifier required by operations such as MarkSMSRead and DeleteSMS.
type SMSMessage struct {
	// Index is the router-provided message index.
	Index string

	// From is the sender phone number as returned by the router.
	From string

	// Content is the SMS message body.
	Content string

	// ReceivedTime is the raw timestamp string returned by the firmware.
	ReceivedTime string

	// Unread reports whether the message is currently unread.
	Unread bool

	// Stack identifies the Inbox entry for state-changing router operations.
	// Callers should treat it as opaque.
	Stack string
}

type commandResponse struct {
	Success   bool `json:"success"`
	ErrorCode int  `json:"errorcode"`
}

type smsStatusResponse struct {
	Data struct {
		Index       string `json:"index"`
		To          string `json:"to"`
		TextContent string `json:"textContent"`
		SendTime    string `json:"sendTime"`
		SendResult  string `json:"sendResult"`
		Stack       string `json:"stack"`
	} `json:"data"`
	IsUserActive bool   `json:"isuseractive"`
	OID          string `json:"oid"`
	Operation    string `json:"operation"`
	Success      bool   `json:"success"`
}

type smsInboxResponse struct {
	Data []struct {
		Index        string `json:"index"`
		From         string `json:"from"`
		Content      string `json:"content"`
		ReceivedTime string `json:"receivedTime"`
		Unread       string `json:"unread"`
		Stack        string `json:"stack"`
	} `json:"data"`
	OID       string `json:"oid"`
	Operation string `json:"operation"`
	Success   bool   `json:"success"`
}

// SentSMSMessage represents one SMS returned by the router Outbox.
//
// SendTime is kept as the firmware-provided string because its timezone
// semantics have not yet been fully documented. Stack is an opaque firmware
// identifier required for state-changing operations on the Outbox entry.
type SentSMSMessage struct {
	// Index is the router-provided sent-message index.
	Index string `json:"index"`

	// To is the destination telephone number.
	To string `json:"to"`

	// Content is the SMS message body.
	Content string `json:"content"`

	// SendTime is the raw timestamp returned by the firmware.
	SendTime string `json:"sendTime"`

	// Stack identifies the Outbox entry. Callers should treat it as opaque.
	Stack string `json:"stack"`
}
