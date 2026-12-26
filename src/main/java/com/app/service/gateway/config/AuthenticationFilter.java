package com.app.service.gateway.config;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.cloud.gateway.filter.factory.AbstractGatewayFilterFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
// Сетевой фильтр аутентификации на уровне Spring Cloud Gateway (реактивный движок Reactor Netty).
// В отличие от сервлетного Filter в Tomcat, работает неблокирующе поверх ServerWebExchange:
// проверяет только HTTP-шапку запроса (заголовки и URL), не вскрывая и не буферизуя тело (JSON/байты),
// а после проверки вклеивает доверенные заголовки X-User-Id / X-User-Name для внутренних микросервисов.
@Component
public class AuthenticationFilter extends AbstractGatewayFilterFactory<AuthenticationFilter.Config> {
    private static final Logger log = LoggerFactory.getLogger(AuthenticationFilter.class);

    @Value("${jwt.secret}")
    private String secret;

    // Кэшированный криптографический ключ HMAC-SHA (инициализируется 1 раз при старте бина,
    // чтобы не переводить секрет в байты и не создавать объект ключа на каждый HTTP-запрос).
    private SecretKey signingKey;

    public AuthenticationFilter() {
        super(Config.class);
    }
    // Вызывается Spring автоматически 1 раз сразу после создания бина и внедрения @Value("${jwt.secret}")
    // (в обычном конструкторе поле secret в этот момент еще null).
    // Здесь заранее разогреваем и кэшируем ключ signingKey до начала приёма первого запроса.
    @PostConstruct
    public void init() {
        // просто переводит строку в UTF-8 байты, проверяет их минимальную длину
        // и оборачивает в стандартный Java-объект SecretKey (HmacSHA256) для дальнейшей проверки подписей JWT.
        this.signingKey = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
        log.info("🔒 Криптографический ключ JWT успешно сгенерирован и закэширован в памяти шлюза");
        log.info("🚀🚀🚀 [GATEWAY-SERVICE v5.0] КОНТЕЙНЕР УСПЕШНО ОБНОВЛЕН! Сетевой шлюз безопасности запущен.");
    }

    @Override
    public GatewayFilter apply(Config config) {
        return (exchange, chain) -> {
            ServerHttpRequest request = exchange.getRequest();
            String authHeader = request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
            String token = null;

            // 1. Извлекаем JWT из HTTP-шапки:
            // - стандартный заголовок "Authorization: Bearer <token>" используется для обычных REST-запросов;
            // - query-параметр "?token=<token>" в URL нужен для первого HTTP/1.1 рукопожатия WebSocket (Upgrade),
            //   так как браузерный API new WebSocket(...) не позволяет передавать кастомные HTTP-заголовки при старте.
            // то есть шлюз универсален: для REST-трафика он забирает токен по стандарту из шапки Authorization,
            // а если заголовок пуст (как при старте WebSocket), подхватывает его из ?token=... в URL.
            if (authHeader != null && authHeader.startsWith("Bearer ")) {
                token = authHeader.substring(7);
            } else {
                token = request.getQueryParams().getFirst("token");
            }

            // Если токена нет — сразу разворачиваем запрос на периметре шлюза (401), не нагружая внутренние сервисы.
            if (token == null) {
                log.warn("⚠️ Токен авторизации не найден. Маршрут: {}", request.getPath());
                return onError(exchange, HttpStatus.UNAUTHORIZED);
            }

            try {
                // 2. Разбираем и валидируем JWT внутри .parseClaimsJws(token) по шагам:
                //    1) режет строку по точкам на 3 части (Header.Payload.Signature) и декодирует Base64URL;
                //    2) заново считает HMAC-SHA256 от "Header.Payload" с помощью signingKey и побайтово сверяет
                //       с присланной Signature (при любой подмене userId или чужом ключе -> SignatureException);
                //    3) сверяет поле exp с текущим временем сервера (если токен просрочен -> ExpiredJwtException);
                //    4) при полном успехе .getBody() возвращает карту полей токена (Claims).
                Claims claims = Jwts.parserBuilder()
                        .setSigningKey(signingKey)
                        .build()
                        .parseClaimsJws(token)
                        .getBody();

                String userId = String.valueOf(claims.get("userId"));
                String username = claims.getSubject();

                log.info("🛰️ ГЕЙТВЕЙ ТРАССИРОВКА: Пользователь '{}' (ID: {}) успешно прошел аутентификацию. Маршрутизация на целевой путь: [{}] {}",
                        username, userId, request.getMethod(), request.getPath());

                // 3. Обогащаем HTTP-запрос (Exchange в WebFlux иммутабелен, поэтому создаем мутированную копию):
                // добавляем внутренние заголовки X-User-Id и X-User-Name, чтобы целевое приложение
                // (и его WebSocket HandshakeInterceptor) доверяли контексту шлюза и не парсили JWT повторно.
                // Важно: внутренние сервисы должны быть закрыты от прямого доступа извне в обход Gateway.
                ServerWebExchange mutatedExchange = exchange.mutate()
                        .request(request.mutate()
                                .header("X-User-Id", userId)
                                .header("X-User-Name", username)
                                .build())
                        .build();

                // Передаем запрос дальше по реактивной цепочке фильтров и проксируем в целевое приложение.
                return chain.filter(mutatedExchange);

            } catch (Exception e) {
                log.warn("⚠️ Сбой валидации JWT токена для IP {}: {}", request.getRemoteAddress(), e.getMessage());
                return onError(exchange, HttpStatus.UNAUTHORIZED);
            }
        };
    }

    // Формирует немедленный HTTP-ответ с ошибкой (401 Unauthorized) и завершает реактивный поток без вызова бэкенда.
    private Mono<Void> onError(ServerWebExchange exchange, HttpStatus httpStatus) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(httpStatus);
        response.getHeaders().add("WWW-Authenticate", "Bearer error=\"invalid_token\"");
        return response.setComplete();
    }
    // Обязательный класс-заглушка для контракта AbstractGatewayFilterFactory: Spring Cloud Gateway
    // создает его через рефлексию при чтении маршрутов из application.yml и передает в apply(Config).
    // Сделан вложенным static-классом, чтобы не плодить отдельный файл под пустую конфигурацию
    // (при необходимости сюда легко добавить параметры фильтра для конкретных маршрутов из YAML).
    public static class Config { }
}
