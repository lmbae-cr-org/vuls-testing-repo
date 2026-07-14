package main

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"encoding/xml"
	"fmt"
	"html/template"
	"io/ioutil"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"

	_ "github.com/go-sql-driver/mysql"
)

// Vuln: Hardcoded credentials
const (
	dbUser     = "admin"
	dbPassword = "supersecret123"
	dbHost     = "prod-db.internal:3306"
	apiToken   = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
)

var db *sql.DB

func init() {
	var err error
	dsn := fmt.Sprintf("%s:%s@tcp(%s)/myapp", dbUser, dbPassword, dbHost)
	db, err = sql.Open("mysql", dsn)
	if err != nil {
		panic(err)
	}
}

// Vuln: SQL Injection
func getUserHandler(w http.ResponseWriter, r *http.Request) {
	userID := r.URL.Query().Get("id")
	query := fmt.Sprintf("SELECT name, email FROM users WHERE id = '%s'", userID)
	rows, err := db.Query(query)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	for rows.Next() {
		var name, email string
		rows.Scan(&name, &email)
		// Vuln: XSS - unescaped output
		fmt.Fprintf(w, "<p>Name: %s, Email: %s</p>", name, email)
	}
}

// Vuln: Command Injection
func pingHandler(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	cmd := exec.Command("sh", "-c", fmt.Sprintf("ping -c 1 %s", host))
	output, err := cmd.CombinedOutput()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Write(output)
}

// Vuln: Path Traversal
func fileHandler(w http.ResponseWriter, r *http.Request) {
	filename := r.URL.Query().Get("name")
	filePath := filepath.Join("/var/data", filename)
	data, err := ioutil.ReadFile(filePath)
	if err != nil {
		http.Error(w, "File not found", http.StatusNotFound)
		return
	}
	w.Write(data)
}

// Vuln: SSRF - no URL validation
func proxyHandler(w http.ResponseWriter, r *http.Request) {
	targetURL := r.URL.Query().Get("url")
	resp, err := http.Get(targetURL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer resp.Body.Close()
	body, _ := ioutil.ReadAll(resp.Body)
	w.Write(body)
}

// Vuln: Weak hashing for passwords
func hashPassword(password string) string {
	hash := md5.Sum([]byte(password))
	return fmt.Sprintf("%x", hash)
}

// Vuln: Insecure random for security-sensitive token
func generateResetToken() string {
	token := rand.Int63()
	return fmt.Sprintf("%d", token)
}

// Vuln: TLS certificate verification disabled
func insecureHTTPClient() *http.Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	return &http.Client{Transport: tr}
}

// Vuln: XML parsing without protection
type UserConfig struct {
	XMLName xml.Name `xml:"config"`
	Name    string   `xml:"name"`
	Role    string   `xml:"role"`
}

func parseConfigHandler(w http.ResponseWriter, r *http.Request) {
	body, _ := ioutil.ReadAll(r.Body)
	var config UserConfig
	xml.Unmarshal(body, &config)
	fmt.Fprintf(w, "Config loaded: %s (%s)", config.Name, config.Role)
}

// Vuln: Template injection
func greetHandler(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	tmpl, _ := template.New("greet").Parse(fmt.Sprintf("Hello, %s!", name))
	tmpl.Execute(w, nil)
}

// Vuln: Sensitive data in error messages
func loginHandler(w http.ResponseWriter, r *http.Request) {
	username := r.URL.Query().Get("username")
	password := r.URL.Query().Get("password")

	query := fmt.Sprintf("SELECT id FROM users WHERE username='%s' AND password='%s'", username, password)
	row := db.QueryRow(query)

	var id int
	if err := row.Scan(&id); err != nil {
		http.Error(w, fmt.Sprintf("Login failed for user %s: %v", username, err), http.StatusUnauthorized)
		return
	}
	fmt.Fprintf(w, "Welcome, user %d", id)
}

// Vuln: File upload without validation
func uploadHandler(w http.ResponseWriter, r *http.Request) {
	file, header, err := r.FormFile("file")
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	defer file.Close()

	dst, _ := os.Create(filepath.Join("/var/uploads", header.Filename))
	defer dst.Close()

	data, _ := ioutil.ReadAll(file)
	dst.Write(data)
	fmt.Fprintf(w, "Uploaded: %s", header.Filename)
}

func main() {
	http.HandleFunc("/user", getUserHandler)
	http.HandleFunc("/ping", pingHandler)
	http.HandleFunc("/file", fileHandler)
	http.HandleFunc("/proxy", proxyHandler)
	http.HandleFunc("/config", parseConfigHandler)
	http.HandleFunc("/greet", greetHandler)
	http.HandleFunc("/login", loginHandler)
	http.HandleFunc("/upload", uploadHandler)

	// Vuln: Listening on all interfaces
	fmt.Println("Server starting on :8080")
	http.ListenAndServe(":8080", nil)
}
