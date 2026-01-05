package com.jwt.security;

import io.jsonwebtoken.*;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.security.Key;
import java.util.Date;

@Component
public class JwtUtil {

    @Value("${jwt.secret}")
    private String SECRET;

    @Value("${jwt.expiration}")
    private long expiration;

//    private final String SECRET = "Zk5TQ3h3N3Z0QzZsZk5ETlN4UjVJSmF6d2M=";

    public String generateToken(String username, String role) {
        return Jwts.builder()
                .setSubject(username)
                .claim("role", role)
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + expiration))
                .signWith(getSigningKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    public String extractUsername(String token) {
        return Jwts.parser()
                .setSigningKey(getSigningKey())
                .parseClaimsJws(token)
                .getBody()
                .getSubject();
    }

    public String extractRole(String token) {
        return Jwts.parser()
                .setSigningKey(getSigningKey())
                .parseClaimsJws(token)
                .getBody()
                .get("role", String.class);
    }

    // ===============================
    // = Validate Token
    // ===============================
    public boolean validateToken(String token) {
        try {
            Claims claims = getClaims(token);

            return claims.getExpiration().after(new Date());

        } catch (ExpiredJwtException e) {
            System.out.println("JWT expired");
        } catch (MalformedJwtException e) {
            System.out.println("Invalid JWT format");
        } catch (SignatureException e) {
            System.out.println("Invalid JWT signature");
        } catch (UnsupportedJwtException e) {
            System.out.println("Unsupported JWT");
        } catch (IllegalArgumentException e) {
            System.out.println("JWT claims string is empty");
        }
        return false;
    }

    // ===============================
    // = Parse Claims
    // ===============================
    private Claims getClaims(String token) {
        return Jwts.parser()
                .setSigningKey(getSigningKey())
                .parseClaimsJws(token)
                .getBody();
    }

    private Key getSigningKey() {
//        System.out.println("SECRET ::: " + SECRET );
        byte[] keyBytes = Decoders.BASE64.decode(SECRET);
        return Keys.hmacShaKeyFor(keyBytes);
    }

    @PostConstruct
    public void checkKey() {
        byte[] bytes = Decoders.BASE64.decode(SECRET);
        System.out.println("JWT SECRET VALUE = " + SECRET);
        System.out.println("JWT KEY SIZE = " + (bytes.length * 8) + " bits");
    }
}
