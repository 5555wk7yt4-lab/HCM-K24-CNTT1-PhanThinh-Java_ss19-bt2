package com.example.it211ss19bt2;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import java.util.Date;
import java.security.Key;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;

public class SecureTokenService {
    // 1. Khắc phục: Không hardcode, lấy từ biến môi trường.
    // Nếu biến môi trường chưa được thiết lập, cần có cơ chế fallback an toàn hoặc báo lỗi khởi động.
    private static final String JWT_SECRET_KEY = System.getenv("JWT_SECRET_KEY");
    
    // 2. Khắc phục: Đặt thời gian hết hạn ngắn (15 phút) theo đúng quy tắc nghiệp vụ.
    private static final long ACCESS_TOKEN_EXPIRATION_MINUTES = 15;

    private Key getSigningKey() {
        // Đảm bảo khóa bí mật có độ dài ít nhất 256 bits (32 bytes) cho HS256
        // Trong thực tế, JWT_SECRET_KEY nên là một chuỗi Base64 dài.
        if (JWT_SECRET_KEY == null || JWT_SECRET_KEY.length() < 32) {
            // Demo fallback: Tạo một khóa an toàn ngẫu nhiên nếu không có biến môi trường
            // Trong production, nên throw Exception để dừng hệ thống nếu thiếu cấu hình bảo mật.
            return Keys.secretKeyFor(SignatureAlgorithm.HS256);
        }
        return Keys.hmacShaKeyFor(JWT_SECRET_KEY.getBytes());
    }

    public String generateAccessToken(String username, long expirationValue, ChronoUnit unit) {
        Instant now = Instant.now();
        Instant expiry = now.plus(expirationValue, unit);
        return Jwts.builder()
                .setSubject(username)
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(expiry))
                .signWith(getSigningKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    public boolean validateToken(String token) {
        try {
            Jwts.parserBuilder()
                .setSigningKey(getSigningKey())
                .build()
                .parseClaimsJws(token);
            return true;
        } catch (io.jsonwebtoken.ExpiredJwtException e) {
            System.err.println("Validation failed: Token has expired.");
            return false;
        } catch (io.jsonwebtoken.security.SignatureException e) {
            System.err.println("Validation failed: Invalid signature (Possible tampering).");
            return false;
        } catch (Exception e) {
            System.err.println("Validation failed: " + e.getMessage());
            return false;
        }
    }

    public static void main(String[] args) throws InterruptedException {
        SecureTokenService service = new SecureTokenService();
        String username = "stock_trader_01";

        System.out.println("=== 1. TEST: VALID TOKEN GENERATION ===");
        String validToken = service.generateAccessToken(username, ACCESS_TOKEN_EXPIRATION_MINUTES, ChronoUnit.MINUTES);
        System.out.println("Generated Token (Expires in 15m): " + validToken);
        System.out.println("Is Valid: " + service.validateToken(validToken));

        System.out.println("\n=== 2. TEST: FORGED TOKEN (WRONG KEY) ===");
        // Giả lập kẻ tấn công dùng một key khác
        Key wrongKey = Keys.hmacShaKeyFor("ThisIsAWrongSecretKeyThatIsAtLeast32BytesLong".getBytes());
        String forgedToken = Jwts.builder()
                .setSubject("admin")
                .signWith(wrongKey, SignatureAlgorithm.HS256)
                .compact();
        System.out.println("Forged Token: " + forgedToken);
        System.out.println("Validation Result (Should be false): " + service.validateToken(forgedToken));

        System.out.println("\n=== 3. TEST: TOKEN EXPIRATION ===");
        // Để demo nhanh, tạo token hết hạn sau 2 giây
        System.out.println("Generating a short-lived token (2 seconds)...");
        String shortLivedToken = service.generateAccessToken(username, 2, ChronoUnit.SECONDS);
        System.out.println("Is Valid now: " + service.validateToken(shortLivedToken));
        
        System.out.println("Waiting 3 seconds for token to expire...");
        Thread.sleep(3000);
        
        System.out.println("Is Valid after 3s (Should be false): " + service.validateToken(shortLivedToken));
    }
}
