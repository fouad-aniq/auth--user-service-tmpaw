package com.platform.auth.observability;

import ch.qos.logback.classic.pattern.MessageConverter;
import ch.qos.logback.classic.spi.ILoggingEvent;

import java.util.regex.Pattern;

/**
 * Logback message converter that masks raw bearer tokens, compact JWS shapes,
 * and internal service key material before the structured line is shipped to
 * Loki. Enforces the mandatory no-secret-leakage rule.
 *
 * <p>Registered in the JSON log encoder via a {@code conversionRule} in
 * {@code logback-spring.xml}.</p>
 */
public class SecretRedactionConverter extends MessageConverter {

    private static final String REDACTED = "[REDACTED]";

    private static final Pattern BEARER_TOKEN_PATTERN = Pattern.compile(
            "(?i)(Bearer\\s+)[A-Za-z0-9_\\-\\.]+=*");

    private static final Pattern COMPACT_JWS_PATTERN = Pattern.compile(
            "eyJ[A-Za-z0-9_\\-]+\\.[A-Za-z0-9_\\-]+\\.[A-Za-z0-9_\\-]+");

    private static final Pattern INTERNAL_KEY_PATTERN = Pattern.compile(
            "(?i)(X-Internal-Key\\s*[:=]\\s*)[^\\s,;]+|(?i)(internal-key\\s*[:=]\\s*)[^\\s,;]+");

    @Override
    public String convert(ILoggingEvent event) {
        String message = event.getFormattedMessage();
        if (message == null || message.isEmpty()) {
            return message;
        }
        String redacted = BEARER_TOKEN_PATTERN.matcher(message).replaceAll("$1" + REDACTED);
        redacted = COMPACT_JWS_PATTERN.matcher(redacted).replaceAll(REDACTED);
        redacted = INTERNAL_KEY_PATTERN.matcher(redacted).replaceAll(REDACTED);
        return redacted;
    }
}
