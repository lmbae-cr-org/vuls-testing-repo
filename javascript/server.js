const express = require('express');
const mysql = require('mysql');
const child_process = require('child_process');
const fs = require('fs');
const path = require('path');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const serialize = require('node-serialize');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Vuln: Hardcoded secrets
const JWT_SECRET = "my-secret-jwt-key-do-not-share";
const AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE";
const AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

// Vuln: Database connection with hardcoded credentials
const db = mysql.createConnection({
  host: 'localhost',
  user: 'root',
  password: 'root123',
  database: 'myapp'
});

// Vuln: SQL Injection
app.get('/api/users', (req, res) => {
  const userId = req.query.id;
  const query = `SELECT * FROM users WHERE id = ${userId}`;
  db.query(query, (err, results) => {
    if (err) return res.status(500).send(err.message);
    res.json(results);
  });
});

// Vuln: Stored XSS - no sanitization
app.post('/api/comments', (req, res) => {
  const { body } = req.body;
  const query = `INSERT INTO comments (body) VALUES ('${body}')`;
  db.query(query, (err) => {
    if (err) return res.status(500).send(err.message);
    res.send('Comment added');
  });
});

// Vuln: DOM-based XSS via innerHTML
app.get('/profile', (req, res) => {
  const name = req.query.name;
  res.send(`
    <html>
      <body>
        <div id="greeting"></div>
        <script>
          document.getElementById('greeting').innerHTML = 'Hello, ${name}!';
        </script>
      </body>
    </html>
  `);
});

// Vuln: Command Injection
app.get('/api/dns', (req, res) => {
  const domain = req.query.domain;
  child_process.exec(`dig ${domain}`, (err, stdout) => {
    if (err) return res.status(500).send(err.message);
    res.send(stdout);
  });
});

// Vuln: Path Traversal
app.get('/api/files', (req, res) => {
  const filename = req.query.name;
  const filePath = path.join(__dirname, 'uploads', filename);
  res.sendFile(filePath);
});

// Vuln: Insecure JWT - algorithm none
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  const token = jwt.sign(
    { username, role: 'user' },
    JWT_SECRET,
    { algorithm: 'none' }
  );
  res.json({ token });
});

// Vuln: JWT verification without algorithm check
app.get('/api/admin', (req, res) => {
  const token = req.headers.authorization;
  try {
    const decoded = jwt.verify(token, JWT_SECRET, { algorithms: ['none', 'HS256'] });
    if (decoded.role === 'admin') {
      res.json({ message: 'Admin access granted' });
    }
  } catch (e) {
    res.status(401).send('Unauthorized');
  }
});

// Vuln: Prototype Pollution
app.post('/api/settings', (req, res) => {
  const settings = {};
  const userInput = req.body;
  for (const key in userInput) {
    settings[key] = userInput[key];
  }
  res.json(settings);
});

// Vuln: Insecure Deserialization
app.post('/api/session', (req, res) => {
  const sessionData = Buffer.from(req.cookies.session, 'base64').toString();
  const obj = serialize.unserialize(sessionData);
  res.json(obj);
});

// Vuln: SSRF
app.get('/api/proxy', (req, res) => {
  const url = req.query.url;
  const http = require('http');
  http.get(url, (response) => {
    let data = '';
    response.on('data', chunk => data += chunk);
    response.on('end', () => res.send(data));
  });
});

// Vuln: ReDoS - Regular Expression Denial of Service
app.post('/api/validate-email', (req, res) => {
  const email = req.body.email;
  const emailRegex = /^([a-zA-Z0-9_\.\-])+\@(([a-zA-Z0-9\-])+\.)+([a-zA-Z0-9]{2,4})+$/;
  if (emailRegex.test(email)) {
    res.send('Valid email');
  } else {
    res.send('Invalid email');
  }
});

// Vuln: Insecure randomness for tokens
app.get('/api/reset-password', (req, res) => {
  const token = Math.random().toString(36).substring(2);
  res.json({ resetToken: token });
});

// Vuln: Mass Assignment
app.post('/api/update-profile', (req, res) => {
  const userId = req.user.id;
  const updates = req.body;
  const query = `UPDATE users SET ? WHERE id = ${userId}`;
  db.query(query, updates, (err) => {
    if (err) return res.status(500).send(err.message);
    res.send('Profile updated');
  });
});

// Vuln: No rate limiting on auth endpoint
// Vuln: Timing attack on password comparison
app.post('/api/auth', (req, res) => {
  const { username, password } = req.body;
  db.query(`SELECT * FROM users WHERE username = '${username}'`, (err, results) => {
    if (results.length > 0 && results[0].password === password) {
      res.json({ success: true });
    } else {
      res.json({ success: false });
    }
  });
});

// Vuln: Missing CORS, security headers
app.listen(3000, '0.0.0.0', () => {
  console.log('Server running on port 3000');
});
