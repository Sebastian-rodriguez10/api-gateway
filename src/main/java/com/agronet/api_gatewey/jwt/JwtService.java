package com.agronet.api_gatewey.jwt;

import java.util.function.Function;

import javax.crypto.SecretKey;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;

/**
 * Servicio encargado de la gestion de JSON WEB TOKEN.
 * Proporciona metodos de validacion y lectura de informacion del token.
 */
@Service
public class JwtService {

    /**
     * Clave secreta
     */
    @Value("${security.jwt.secret-key}")
    private String secretKey;

    /**
     * Transforma la clave secreta de BASE64 a SecretKey.
     *
     * @return SecretKey
     */
    private SecretKey getSignKey() {

        byte[] keyBytes = Decoders.BASE64.decode(secretKey);

        return Keys.hmacShaKeyFor(keyBytes);
    }

    /**
     * Verifica si el token es valido y no ha sido manipulado.
     *
     * @param token JWT a validar
     * @return true si es valido, false en caso contrario
     */
    public Boolean isTokenValid(String token) {

        try {

            Jwts.parser()
                    .verifyWith(getSignKey())
                    .build()
                    .parseSignedClaims(token);
            return true;

        } catch (ExpiredJwtException e) {
            return false;

        } catch (JwtException e) {
            return false;
            
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Metodo generico para extraer claims del token.
     *
     * @param token JWT actual
     * @param resolver claim especifico
     * @return informacion solicitada
     */
    private <T> T extractClaims(
            String token,
            Function<Claims, T> resolver) {

        final Claims claims = Jwts.parser()
                .verifyWith(getSignKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();

        return resolver.apply(claims);
    }

    /**
     * Extrae el correo del propietario del token.
     *
     * @param token JWT actual
     * @return correo del usuario
     */
    public String extractUsername(String token) {

        return extractClaims(token, Claims::getSubject);
    }

    /**
     * Extrae el identificador del usuario.
     *
     * @param token JWT actual
     * @return id del usuario
     */
    public Long extractUserId(String token) {

        return extractClaims(
                token,
                claims -> claims.get("id", Long.class)
        );
    }

    /**
     * Extrae el rol del usuario.
     *
     * @param token JWT actual
     * @return rol del usuario
     */
    public String extractRol(String token) {

        return extractClaims(
                token,
                claims -> claims.get("rol", String.class)
        );
    }
}
