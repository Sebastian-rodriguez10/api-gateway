package com.agronet.api_gatewey.jwt;

import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;

import reactor.core.publisher.Mono;

@Component
public class JwtAuthenticationFilter implements GlobalFilter, Ordered {

    private final JwtService jwtService;

    public JwtAuthenticationFilter(JwtService jwtService) {
        this.jwtService = jwtService;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {

        String path = exchange.getRequest().getPath().value();

        // Rutas públicas
        //if (path.startsWith("/api/usuarios/auth/")) {
          //  return chain.filter(exchange);
        //}

        if (path.equals("/api/usuarios/auth/login")
                || path.equals("/api/usuarios/auth/register")) {
            return chain.filter(exchange);
        }

        // Obtener el encabezado Authorization
        String authorizationHeader = exchange.getRequest()
                .getHeaders()
                .getFirst(HttpHeaders.AUTHORIZATION);

        // Comprobar que exista el token Bearer
        if (authorizationHeader == null || !authorizationHeader.startsWith("Bearer ")) {
            return unauthorized(exchange);
        }

        // Extraer el token
        String token = authorizationHeader.substring(7);

        // Validar el token
        if (!jwtService.isTokenValid(token)) {
            return unauthorized(exchange);
        }

        // Si el token es válido, continuar con la petición
        return chain.filter(exchange);
    }

    private Mono<Void> unauthorized(ServerWebExchange exchange) {

        exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);

        return exchange.getResponse().setComplete();
    }

    @Override
    public int getOrder() {
        return -1;
    }
}
