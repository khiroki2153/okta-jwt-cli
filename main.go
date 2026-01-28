package main

import (
	"bytes"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// 設定ファイルの構造体
type Config struct {
	ClientID        string `json:"clientId"`
	OrgURL          string `json:"orgUrl"`
	PrivateKeyPath  string `json:"privateKeyPath"`
	Scopes          string `json:"scopes"`
	TargetAPIURL    string `json:"targetApiUrl"`
	TargetAPIMethod string `json:"targetApiMethod"`
	PayloadFile     string `json:"payloadFile"` // 追加
}

// Tokenエンドポイントのレスポンス構造体
type TokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Scope       string `json:"scope"`
}

func main() {
	// 1. 設定ファイルの読み込み
	config, err := loadConfig("config.json")
	if err != nil {
		log.Fatalf("設定読み込みエラー: %v", err)
	}
	fmt.Println("✅ 設定ファイルを読み込みました")

	// 2. 秘密鍵の読み込み
	privateKey, err := loadPrivateKey(config.PrivateKeyPath)
	if err != nil {
		log.Fatalf("秘密鍵読み込みエラー: %v", err)
	}
	fmt.Println("✅ 秘密鍵を読み込みました")

	// 3. JWT生成
	signedJWT, err := generateClientAssertion(config, privateKey)
	if err != nil {
		log.Fatalf("JWT生成エラー: %v", err)
	}
	fmt.Printf("✅ JWT生成完了: %s... \n", signedJWT[:20])

	// 4. Token取得
	token, err := getAccessToken(config, signedJWT)
	if err != nil {
		log.Fatalf("トークン取得エラー: %v", err)
	}
	fmt.Printf("✅ アクセストークン取得成功: %s... \n", token[:20])

	// --- 変更部分: ファイルからペイロードを読み込む ---
	var payloadData []byte
	if config.PayloadFile != "" {
		data, err := os.ReadFile(config.PayloadFile)
		if err != nil {
			log.Fatalf("ペイロードファイル読み込みエラー (%s): %v", config.PayloadFile, err)
		}
		payloadData = data
		fmt.Printf("✅ ペイロードファイルを読み込みました: %s\n", config.PayloadFile)
	} else {
		fmt.Println("ℹ️ ペイロードファイル指定なしのため、Bodyなしで送信します")
	}

	// 6. API実行 (読み込んだバイト列をそのまま渡す)
	err = callOktaAPI(config, token, payloadData)
	if err != nil {
		log.Fatalf("API実行エラー: %v", err)
	}
	fmt.Println("\n🎉 すべての処理が完了しました")
}

// --- 以下、ヘルパー関数 ---

func loadConfig(path string) (*Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var cfg Config
	if err := json.NewDecoder(file).Decode(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func loadPrivateKey(path string) (*rsa.PrivateKey, error) {
	keyData, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return jwt.ParseRSAPrivateKeyFromPEM(keyData)
}

func generateClientAssertion(cfg *Config, key *rsa.PrivateKey) (string, error) {
	tokenUrl := fmt.Sprintf("%s/oauth2/v1/token", cfg.OrgURL)
	now := time.Now()

	claims := jwt.MapClaims{
		"iss": cfg.ClientID,
		"sub": cfg.ClientID,
		"aud": tokenUrl,
		"exp": now.Add(5 * time.Minute).Unix(),
		"iat": now.Unix(),
		"jti": uuid.New().String(),
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	return token.SignedString(key)
}

func getAccessToken(cfg *Config, assertion string) (string, error) {
	tokenUrl := fmt.Sprintf("%s/oauth2/v1/token", cfg.OrgURL)

	data := url.Values{}
	data.Set("grant_type", "client_credentials")
	data.Set("scope", cfg.Scopes)
	data.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	data.Set("client_assertion", assertion)

	req, err := http.NewRequest("POST", tokenUrl, strings.NewReader(data.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Add("Accept", "application/json")

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != 200 {
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}

	var tokenResp TokenResponse
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return "", err
	}
	return tokenResp.AccessToken, nil
}

// 修正: requestBodyを []byte で受け取るように変更
func callOktaAPI(cfg *Config, token string, requestBody []byte) error {
	fmt.Println("--------------------------------------------------")
	fmt.Printf("🚀 API実行開始: %s %s\n", cfg.TargetAPIMethod, cfg.TargetAPIURL)

	var req *http.Request
	var err error

	// Bodyがある場合はセットする
	if len(requestBody) > 0 {
		req, err = http.NewRequest(cfg.TargetAPIMethod, cfg.TargetAPIURL, bytes.NewBuffer(requestBody))
	} else {
		req, err = http.NewRequest(cfg.TargetAPIMethod, cfg.TargetAPIURL, nil)
	}

	if err != nil {
		return err
	}

	req.Header.Add("Authorization", "Bearer "+token)
	req.Header.Add("Accept", "application/json")

	// Bodyがある場合のみ Content-Type を設定
	if len(requestBody) > 0 {
		req.Header.Add("Content-Type", "application/json")
	}

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	// レスポンス表示
	body, _ := io.ReadAll(resp.Body)
	fmt.Printf("📥 Status Code: %d\n", resp.StatusCode)

	var prettyJSON map[string]interface{}
	if err := json.Unmarshal(body, &prettyJSON); err == nil {
		formatted, _ := json.MarshalIndent(prettyJSON, "", "  ")
		fmt.Printf("📥 Response Body:\n%s\n", string(formatted))
	} else {
		if len(body) == 0 {
			fmt.Println("📥 Response Body: (Empty)")
		} else {
			fmt.Printf("📥 Response Body (Raw): %s\n", string(body))
		}
	}
	fmt.Println("--------------------------------------------------")

	return nil
}
