package com.cdac.api.notify;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.web.client.RestClient;

import java.time.Duration;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Sends auth emails (verification, password reset, staff invite) through notification-service,
 * which owns Resend/Twilio and logs every attempt (FR-NOT-4):
 * {@code POST {NOTIFICATION_SERVICE_URL}/api/internal/notifications} with {@code X-Api-Key}.
 *
 * <p>Rules:
 * <ul>
 *   <li>Sent only <b>after the transaction commits</b>, so a rollback never mails a token that
 *       doesn't exist.</li>
 *   <li>Sent on a background (virtual) thread and <b>never throws</b>: register and
 *       forgot-password must succeed even if notification-service is down.</li>
 *   <li>If {@code NOTIFICATION_SERVICE_URL} is empty (local dev without the stack), the link is
 *       logged instead so the flow can still be tested. Never configure it empty in production.</li>
 * </ul>
 */
@Component
public class NotificationClient {

    private static final Logger log = LoggerFactory.getLogger(NotificationClient.class);

    /** Mirrors notification-service's {@code NotificationType} names used by auth-service. */
    public enum Type { EMAIL_VERIFICATION, PASSWORD_RESET, ACCOUNT_CREATED }

    private final RestClient client;
    private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();

    public NotificationClient(@Value("${app.notification-service-url:}") String baseUrl,
                              @Value("${app.internal.api-key:}") String apiKey) {
        if (baseUrl == null || baseUrl.isBlank()) {
            this.client = null;
            return;
        }
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(Duration.ofSeconds(2));
        factory.setReadTimeout(Duration.ofSeconds(5));
        this.client = RestClient.builder()
                .baseUrl(baseUrl)
                .requestFactory(factory)
                .defaultHeader("X-Api-Key", apiKey)
                .build();
    }

    /** Queues a message with a single link (the only data auth messages carry). */
    public void sendLink(Type type, UUID userId, String link) {
        Runnable send = () -> executor.execute(() -> post(type, userId, link));
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    send.run();
                }
            });
        } else {
            send.run();
        }
    }

    private void post(Type type, UUID userId, String link) {
        if (client == null) {
            log.info("[notification skipped: NOTIFICATION_SERVICE_URL not set] type={} userId={} link={}",
                    type, userId, link);
            return;
        }
        try {
            client.post()
                    .uri("/api/internal/notifications")
                    .body(Map.of("type", type.name(), "userId", userId, "data", Map.of("link", link)))
                    .retrieve()
                    .toBodilessEntity();
        } catch (Exception ex) {
            // Never log the link here: it carries a live token.
            log.warn("Notification {} for user {} failed: {}", type, userId, ex.getMessage());
        }
    }
}
