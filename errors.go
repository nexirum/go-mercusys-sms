package mercusyssms

import "errors"

var (
	// ErrAuthentication indicates that the router rejected or could not complete
	// the encrypted login flow.
	ErrAuthentication = errors.New("mercusyssms: authentication failed")

	// ErrSessionExpired indicates that an authenticated router session is no
	// longer valid. It is reserved for session-expiry handling.
	ErrSessionExpired = errors.New("mercusyssms: session expired")

	// ErrSessionActive indicates that an MB115 router reports an existing
	// web-management session. Set Config.ForceLogin only when ending that
	// session is intended.
	ErrSessionActive = errors.New("mercusyssms: router web-management session is active")

	// ErrRouterBusy indicates that an MB115 router is processing another web
	// request and should be retried later.
	ErrRouterBusy = errors.New("mercusyssms: router is busy")

	// ErrSendFailed indicates that the router did not report a successful SMS
	// submission or send-status response.
	ErrSendFailed = errors.New("mercusyssms: SMS send failed")

	// ErrDeleteFailed indicates that the router rejected an SMS delete request.
	ErrDeleteFailed = errors.New("mercusyssms: SMS delete failed")

	// ErrInvalidNumber indicates that the destination phone number is empty.
	ErrInvalidNumber = errors.New("mercusyssms: invalid phone number")

	// ErrEmptyMessage indicates that the SMS message body is empty.
	ErrEmptyMessage = errors.New("mercusyssms: SMS message is empty")

	// ErrMessageStackRequired indicates that an Inbox operation requires the
	// firmware Stack identifier returned by ListSMS.
	ErrMessageStackRequired = errors.New("mercusyssms: SMS message stack is required")
)
