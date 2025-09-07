package com.example.restapirsp;

import org.json.JSONObject;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.*;
import java.net.URL;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.security.KeyManagementException;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableKeyException;

@RestController
public class LoginController {

    @GetMapping("/external-api")
    public ResponseEntity<?> externalApiRequest(@RequestParam String email, @RequestParam String password) {
        String keystorePath = "C:\\cl\\kwickhightech_api_cert.pkcs12";
        String keystorePassword = "";
        String loginApiUrl = "https://mesh.rsp.world:8443/api/auth/login";

        try {
            KeyStore keystore = loadKeystore(keystorePath, keystorePassword);
            String tokenString = makeLoginRequest(loginApiUrl, email, password, keystore, keystorePassword);

            return ResponseEntity.ok(new ExternalApiResponse("API call successful.", tokenString));

        } catch (Exception e) {
            return ResponseEntity.status(500).body(new ExternalApiResponse("Failed to connect to external API.", e.getMessage()));
        }
    }

    private KeyStore loadKeystore(String keystorePath, String keystorePassword) throws Exception {
        FileInputStream fis = new FileInputStream(keystorePath);
        KeyStore keystore = KeyStore.getInstance("PKCS12");
        keystore.load(fis, keystorePassword.toCharArray());
        return keystore;
    }

    private String makeLoginRequest(String apiUrl, String email, String password, KeyStore keystore, String keystorePassword)
            throws IOException, NoSuchAlgorithmException, KeyManagementException, KeyStoreException, UnrecoverableKeyException {

        JSONObject jsonPayload = new JSONObject();
        jsonPayload.put("email_id", email);
        jsonPayload.put("password", password);

        SSLContext sslContext = createSSLContext(keystore, keystorePassword);

        URL url = new URL(apiUrl);
        HttpsURLConnection connection = (HttpsURLConnection) url.openConnection();
        connection.setSSLSocketFactory(sslContext.getSocketFactory());
        connection.setRequestMethod("POST");
        connection.setRequestProperty("Content-Type", "application/json");
        connection.setDoOutput(true);

        connection.getOutputStream().write(jsonPayload.toString().getBytes());

        int responseCode = connection.getResponseCode();

        if (responseCode == 200) {
            return extractTokenFromResponse(connection);
        } else {
            throw new IOException("Failed to get valid response from external API.");
        }
    }

    private static SSLContext createSSLContext(KeyStore keystore, String keystorePassword)
            throws NoSuchAlgorithmException, KeyManagementException, KeyStoreException, UnrecoverableKeyException {

        KeyManagerFactory keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagerFactory.init(keystore, keystorePassword.toCharArray());

        TrustManager[] trustAllCertificates = new TrustManager[] {
            new X509TrustManager() {
                public X509Certificate[] getAcceptedIssuers() { return null; }
                public void checkClientTrusted(X509Certificate[] certs, String authType) {}
                public void checkServerTrusted(X509Certificate[] certs, String authType) {}
            }
        };

        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(keyManagerFactory.getKeyManagers(), trustAllCertificates, new java.security.SecureRandom());
        return sslContext;
    }

    private String extractTokenFromResponse(HttpsURLConnection connection) throws IOException {
        String accessToken = null;
        String refreshToken = null;
        for (String cookie : connection.getHeaderFields().get("Set-Cookie")) {
            if (cookie.contains("workz_access_token")) {
                accessToken = extractToken(cookie, "workz_access_token");
            }
            if (cookie.contains("workz_refresh_token")) {
                refreshToken = extractToken(cookie, "workz_refresh_token");
            }
        }
        return accessToken + "," + refreshToken;
    }

    private String extractToken(String cookie, String tokenName) {
        int startIdx = cookie.indexOf(tokenName + "=") + (tokenName + "=").length();
        int endIdx = cookie.indexOf(";", startIdx);
        if (endIdx == -1) endIdx = cookie.length();
        return cookie.substring(startIdx, endIdx).trim();
    }

    @GetMapping("/tenant-profile-types")
    public ResponseEntity<?> getTenantProfileTypes(@RequestParam String accessToken, @RequestParam String refreshToken) {
        String apiUrl = "https://mesh.rsp.world:8443/api/tenant_profile_types";
        String keystorePath = "C:\\cl\\kwickhightech_api_cert.pkcs12";
        String keystorePassword = "";

        try {
            KeyStore keystore = loadKeystore(keystorePath, keystorePassword);
            String response = makeGetRequest(apiUrl, accessToken, refreshToken, keystore, keystorePassword);

            return ResponseEntity.ok(new TenantProfileTypesResponse("API call successful.", response));

        } catch (Exception e) {
            return ResponseEntity.status(500).body(new TenantProfileTypesResponse("Failed to fetch tenant profile types.", e.getMessage()));
        }
    }

    private String makeGetRequest(String apiUrl, String accessToken, String refreshToken, KeyStore keystore, String keystorePassword)
            throws IOException, NoSuchAlgorithmException, KeyManagementException, KeyStoreException, UnrecoverableKeyException {

        SSLContext sslContext = createSSLContext(keystore, keystorePassword);

        URL url = new URL(apiUrl);
        HttpsURLConnection connection = (HttpsURLConnection) url.openConnection();
        connection.setSSLSocketFactory(sslContext.getSocketFactory());
        connection.setRequestMethod("GET");

        String cookieHeader = "workz_access_token=" + accessToken + "; workz_refresh_token=" + refreshToken;
        connection.setRequestProperty("Cookie", cookieHeader);
        connection.setRequestProperty("Accept", "application/json");

        int responseCode = connection.getResponseCode();

        BufferedReader in = new BufferedReader(new InputStreamReader(connection.getInputStream()));
        String inputLine;
        StringBuilder response = new StringBuilder();

        while ((inputLine = in.readLine()) != null) {
            response.append(inputLine);
        }
        in.close();

        return response.toString();
    }

    @GetMapping("/profile-information")
    public ResponseEntity<?> getProfileInformation(@RequestParam String accessToken, @RequestParam String refreshToken, @RequestParam String iccid) {
        String apiUrl = "https://mesh.rsp.world:8443/api";
        String keystorePath = "C:\\cl\\kwickhightech_api_cert.pkcs12";
        String keystorePassword = "";

        try {
            KeyStore keystore = loadKeystore(keystorePath, keystorePassword);
            String profileData = getProfileInformation(apiUrl, accessToken, refreshToken, keystore, keystorePassword, iccid);
            return ResponseEntity.ok(new ExternalApiResponse("Profile data fetched successfully.", profileData));

        } catch (Exception e) {
            return ResponseEntity.status(500).body(new ExternalApiResponse("Failed to fetch profile data.", e.getMessage()));
        }
    }

    private static String getProfileInformation(String apiUrl, String accessToken, String refreshToken, KeyStore keystore, String keystorePassword, String iccid)
            throws IOException, NoSuchAlgorithmException, KeyManagementException, KeyStoreException, UnrecoverableKeyException {

        String profileUrl = apiUrl + "/profiles/" + iccid;
        String cookieHeader = "workz_access_token=" + accessToken + "; workz_refresh_token=" + refreshToken;
        SSLContext sslContext = createSSLContext(keystore, keystorePassword);
        URL url = new URL(profileUrl);
        HttpsURLConnection connection = (HttpsURLConnection) url.openConnection();
        connection.setSSLSocketFactory(sslContext.getSocketFactory());
        connection.setRequestMethod("GET");
        connection.setRequestProperty("Authorization", "Bearer " + accessToken);
        connection.setRequestProperty("Cookie", cookieHeader);
        connection.setRequestProperty("Accept", "application/json");

        int responseCode = connection.getResponseCode();
        if (responseCode == 401) {
            return "Unauthorized - Invalid access token.";
        }

        return readResponse(connection);
    }

    private static String readResponse(HttpsURLConnection connection) throws IOException {
        BufferedReader in = new BufferedReader(new InputStreamReader(connection.getInputStream()));
        String inputLine;
        StringBuilder response = new StringBuilder();
        while ((inputLine = in.readLine()) != null) {
            response.append(inputLine);
        }
        in.close();
        return response.toString();
    }

    @GetMapping("/profile/inventory")
    public ResponseEntity<?> getProfileInventory(@RequestParam int profile_type, int page, @RequestParam int perPage, @RequestParam String accessToken, @RequestParam String refreshToken) {
        String apiUrl = "https://mesh.rsp.world:8443/api/profile/inventory";
        String keystorePath = "C:\\cl\\kwickhightech_api_cert.pkcs12";
        String keystorePassword = "";

        try {
            KeyStore keystore = loadKeystore(keystorePath, keystorePassword);
            String response = makeGetProfileInventoryRequest(apiUrl, profile_type, page, perPage, accessToken, refreshToken, keystore, keystorePassword);

            return ResponseEntity.ok(new ExternalApiResponse("Profile inventory fetched successfully.", response));

        } catch (Exception e) {
            return ResponseEntity.status(500).body(new ExternalApiResponse("Failed to fetch profile inventory.", e.getMessage()));
        }
    }

    private String makeGetProfileInventoryRequest(String apiUrl, int profile_type, int page, int perPage, String accessToken, String refreshToken, 
                                                   KeyStore keystore, String keystorePassword) throws IOException, NoSuchAlgorithmException, 
                                                                                                      KeyManagementException, KeyStoreException, 
                                                                                                      UnrecoverableKeyException {

        SSLContext sslContext = createSSLContext(keystore, keystorePassword);

        String urlWithParams = String.format("%s?profile_type=%d&page=%d&per_page=%d", apiUrl,profile_type , page, perPage);
        URL url = new URL(urlWithParams);
        HttpsURLConnection connection = (HttpsURLConnection) url.openConnection();
        connection.setSSLSocketFactory(sslContext.getSocketFactory());
        connection.setRequestMethod("GET");

        String cookieHeader = "workz_access_token=" + accessToken + "; workz_refresh_token=" + refreshToken;
        connection.setRequestProperty("Cookie", cookieHeader);
        connection.setRequestProperty("Accept", "application/json");

        int responseCode = connection.getResponseCode();
        if (responseCode != 200) {
            throw new IOException("Failed to get valid response from external API.");
        }

        return readResponse(connection);
    }

    public static class ExternalApiResponse {
        private String message;
        private String token;

        public ExternalApiResponse(String message, String token) {
            this.message = message;
            this.token = token;
        }

        public String getMessage() {
            return message;
        }

        public void setMessage(String message) {
            this.message = message;
        }

        public String getToken() {
            return token;
        }

        public void setToken(String token) {
            this.token = token;
        }
    }

    public static class TenantProfileTypesResponse {
        private String message;
        private String tenantProfileTypes;

        public TenantProfileTypesResponse(String message, String tenantProfileTypes) {
            this.message = message;
            this.tenantProfileTypes = tenantProfileTypes;
        }

        public String getMessage() {
            return message;
        }

        public void setMessage(String message) {
            this.message = message;
        }

        public String getTenantProfileTypes() {
            return tenantProfileTypes;
        }

        public void setTenantProfileTypes(String tenantProfileTypes) {
            this.tenantProfileTypes = tenantProfileTypes;
        }
    }
}
