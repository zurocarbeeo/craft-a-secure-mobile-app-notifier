package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/net/websocket"
)

// Config represents the configuration for the secure mobile app notifier
type Config struct {
	ServerKey    string
	ServerSecret string
	AESKey       []byte
}

// Notifier represents the secure mobile app notifier
type Notifier struct {
	Config *Config
	Client *http.Client
}

// NewNotifier returns a new instance of the Notifier
func NewNotifier(config *Config) *Notifier {
	return &Notifier{
		Config: config,
		Client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// notify sends a notification to the mobile app
func (n *Notifier) notify(ctx context.Context, notification Notification) error {
	encryptedNotification, err := n.encryptNotification(notification)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, "POST", "https://example.com/notify", bytes.NewBuffer(encryptedNotification))
	if err != nil {
		return err
	}

	resp, err := n.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return errors.New("failed to send notification")
	}

	return nil
}

// encryptNotification encrypts the notification using AES
func (n *Notifier) encryptNotification(notification Notification) ([]byte, error) {
	block, err := aes.NewCipher(n.Config.AESKey)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}

	jsonNotification, err := json.Marshal(notification)
	if err != nil {
		return nil, err
	}

	ciphertext := gcm.Seal(nonce, nonce, jsonNotification, nil)
	return ciphertext, nil
}

// Notification represents a notification to be sent to the mobile app
type Notification struct {
	Title string `json:"title"`
	Message string `json:"message"`
}

func main() {
	config := &Config{
		ServerKey:    "your_server_key",
		ServerSecret: "your_server_secret",
		AESKey:       []byte("your_aes_key"),
	}

	notifier := NewNotifier(config)

	notification := Notification{
		Title: "Hello",
		Message: "World",
	}

	ctx := context.Background()
	err := notifier.notify(ctx, notification)
	if err != nil {
		log.Println(err)
		return
	}

	log.Println("Notification sent successfully!")
}