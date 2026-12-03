//go:build scenario

package scenario

import (
	"context"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
)

// mailpitImage is the Mailpit of the tests, the one that the version manifest pins. Keycloak sends the
// realm's emails to it as mailpit:1025 over plain SMTP, as the scenarios' variables of the play set it
// (Q16 of the plan).
const mailpitImage = "axllent/mailpit:v1.34.1@sha256:1c0beb8db617aa61841cfcbb166529a6c246f606059038e3b0bf08d609fbfb3d"

// mailpit is the run's Mailpit.
var mailpit *testcontainers.DockerContainer

func startMailpit(ctx context.Context) error {
	var err error
	mailpit, err = testcontainers.Run(ctx, mailpitImage,
		network.WithNetwork([]string{"mailpit"}, dockerNetwork),
		testcontainers.WithExposedPorts("1025/tcp", "8025/tcp"),
		testcontainers.WithWaitStrategy(wait.ForHTTP("/livez").WithPort("8025/tcp")),
	)
	return err
}

// email is one message that Mailpit received.
type email struct {
	ID      string `json:"ID"`
	Subject string `json:"Subject"`
}

// mailTo returns the messages that Mailpit received for address.
func mailTo(t *testing.T, address string) []email {
	t.Helper()
	var found struct {
		Messages []email `json:"messages"`
	}
	mailpitAPI(t, "/api/v1/search?query="+url.QueryEscape("to:"+address), &found)
	return found.Messages
}

// mailArrives waits until Mailpit holds count messages for address, and returns them.
func mailArrives(t *testing.T, address string, count int) []email {
	t.Helper()
	var messages []email
	eventually(t, time.Minute, func() (bool, string) {
		messages = mailTo(t, address)
		return len(messages) >= count, "the messages for the address are " + describeMail(messages)
	})
	return messages
}

// describeMail lists the subjects of messages, for a failed scenario.
func describeMail(messages []email) string {
	encoded, _ := json.Marshal(messages)
	return string(encoded)
}

// actionLink is the link of Keycloak's action email in the message id, on the authentication hostname.
func actionLink(t *testing.T, id string) string {
	t.Helper()
	var message struct {
		Text string `json:"Text"`
		HTML string `json:"HTML"`
	}
	mailpitAPI(t, "/api/v1/message/"+url.PathEscape(id), &message)
	link := regexp.MustCompile(`https://` + regexp.QuoteMeta(authenticationHostname) + `/realms/` + realmName +
		`/login-actions/action-token\?[^\s"<>]+`)
	found := link.FindString(message.Text)
	if found == "" {
		found = html.UnescapeString(link.FindString(message.HTML))
	}
	if found == "" {
		t.Fatalf("the message %s holds no link of Keycloak's:\n%s", id, message.Text)
	}
	return found
}

// mailpitAPI reads path of Mailpit's API into v.
func mailpitAPI(t *testing.T, path string, v any) {
	t.Helper()
	endpoint, err := mailpit.PortEndpoint(context.Background(), "8025/tcp", "http")
	if err != nil {
		t.Fatal(err)
	}
	answer, err := http.Get(endpoint + path)
	if err != nil {
		t.Fatal(err)
	}
	defer answer.Body.Close()
	body, err := io.ReadAll(answer.Body)
	if err != nil {
		t.Fatal(err)
	}
	if answer.StatusCode != http.StatusOK {
		t.Fatalf("Mailpit answered GET %s with %d %s", path, answer.StatusCode, body)
	}
	if err := json.Unmarshal(body, v); err != nil {
		t.Fatalf("Mailpit's answer to GET %s: %v", path, err)
	}
}
