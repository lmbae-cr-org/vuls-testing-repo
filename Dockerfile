# Vuln: Running as root
FROM python:3.9

# Vuln: No pinned version for base image
# Vuln: Installing with no version pinning
RUN apt-get update && apt-get install -y \
    curl \
    wget \
    netcat \
    telnet \
    && rm -rf /var/lib/apt/lists/*

# Vuln: Hardcoded secrets in environment
ENV DATABASE_URL=postgres://admin:password123@db.prod.internal:5432/myapp
ENV AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
ENV AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
ENV API_SECRET=super-secret-api-key-12345

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .

# Vuln: Exposing all ports
EXPOSE 8080 22 3306 5432

# Vuln: Running as root (no USER directive)
# Vuln: Using shell form instead of exec form
CMD python app.py
