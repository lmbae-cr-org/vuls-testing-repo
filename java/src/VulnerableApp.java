import java.io.*;
import java.net.*;
import java.sql.*;
import java.util.*;
import java.security.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import javax.servlet.*;
import javax.servlet.http.*;
import javax.xml.parsers.*;
import org.xml.sax.*;
import org.w3c.dom.*;

public class VulnerableApp extends HttpServlet {

    // Vuln: Hardcoded credentials
    private static final String DB_URL = "jdbc:mysql://localhost:3306/myapp";
    private static final String DB_USER = "root";
    private static final String DB_PASS = "admin123!";
    private static final String ENCRYPTION_KEY = "0123456789abcdef";

    // Vuln: SQL Injection
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        String userId = request.getParameter("id");
        try {
            Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASS);
            Statement stmt = conn.createStatement();
            ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE id = " + userId);

            response.setContentType("text/html");
            PrintWriter out = response.getWriter();
            while (rs.next()) {
                // Vuln: Reflected XSS
                out.println("<p>User: " + rs.getString("name") + "</p>");
            }
        } catch (SQLException e) {
            // Vuln: Stack trace exposure
            e.printStackTrace(response.getWriter());
        }
    }

    // Vuln: Command Injection
    public String runSystemCommand(String userInput) throws IOException {
        Runtime rt = Runtime.getRuntime();
        Process proc = rt.exec("sh -c " + userInput);
        BufferedReader reader = new BufferedReader(new InputStreamReader(proc.getInputStream()));
        StringBuilder output = new StringBuilder();
        String line;
        while ((line = reader.readLine()) != null) {
            output.append(line);
        }
        return output.toString();
    }

    // Vuln: Path Traversal
    public void downloadFile(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        String fileName = request.getParameter("file");
        File file = new File("/var/uploads/" + fileName);
        FileInputStream fis = new FileInputStream(file);
        byte[] buffer = new byte[1024];
        int bytesRead;
        while ((bytesRead = fis.read(buffer)) != -1) {
            response.getOutputStream().write(buffer, 0, bytesRead);
        }
        fis.close();
    }

    // Vuln: XXE (XML External Entity)
    public Document parseXml(String xmlData) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        // Missing: factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        DocumentBuilder builder = factory.newDocumentBuilder();
        return builder.parse(new InputSource(new StringReader(xmlData)));
    }

    // Vuln: Insecure Deserialization
    public Object deserializeData(HttpServletRequest request) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(request.getInputStream());
        return ois.readObject();
    }

    // Vuln: Weak cryptography - ECB mode, hardcoded key
    public byte[] encryptData(String plaintext) throws Exception {
        SecretKeySpec key = new SecretKeySpec(ENCRYPTION_KEY.getBytes(), "AES");
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(plaintext.getBytes());
    }

    // Vuln: Weak hashing - MD5 for passwords
    public String hashPassword(String password) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] digest = md.digest(password.getBytes());
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    // Vuln: SSRF
    public String fetchUrl(String url) throws IOException {
        URL targetUrl = new URL(url);
        HttpURLConnection conn = (HttpURLConnection) targetUrl.openConnection();
        BufferedReader reader = new BufferedReader(new InputStreamReader(conn.getInputStream()));
        StringBuilder result = new StringBuilder();
        String line;
        while ((line = reader.readLine()) != null) {
            result.append(line);
        }
        return result.toString();
    }

    // Vuln: LDAP Injection
    public boolean authenticateUser(String username, String password) {
        try {
            Hashtable<String, String> env = new Hashtable<>();
            env.put("java.naming.factory.initial", "com.sun.jndi.ldap.LdapCtxFactory");
            env.put("java.naming.provider.url", "ldap://localhost:389");
            String filter = "(&(uid=" + username + ")(userPassword=" + password + "))";
            // ... LDAP search with unsanitized filter
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    // Vuln: Insecure random number generation
    public String generateToken() {
        Random random = new Random();
        return String.valueOf(random.nextLong());
    }

    // Vuln: Null cipher / no TLS verification
    public String makeUnsecureRequest(String url) throws Exception {
        // Trust all certificates
        javax.net.ssl.TrustManager[] trustAllCerts = new javax.net.ssl.TrustManager[]{
            new javax.net.ssl.X509TrustManager() {
                public java.security.cert.X509Certificate[] getAcceptedIssuers() { return null; }
                public void checkClientTrusted(java.security.cert.X509Certificate[] certs, String authType) {}
                public void checkServerTrusted(java.security.cert.X509Certificate[] certs, String authType) {}
            }
        };
        javax.net.ssl.SSLContext sc = javax.net.ssl.SSLContext.getInstance("TLS");
        sc.init(null, trustAllCerts, new java.security.SecureRandom());
        javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(sc.getSocketFactory());

        URL targetUrl = new URL(url);
        return targetUrl.openConnection().getInputStream().toString();
    }
}
