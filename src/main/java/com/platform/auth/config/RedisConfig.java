package com.platform.auth.config;

import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.token.infrastructure.RedisRevocationStore;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.time.Clock;

/**
 * Wires the Redis-backed revocation store.
 *
 * <p>The Lettuce-backed {@link StringRedisTemplate} shares a single non-blocking,
 * thread-safe connection across the pool and is consumed exclusively by the
 * Redis revocation store ({@code jwt:blacklist:*}, {@code session:revoked:*},
 * {@code refresh:state:*}). The {@link RedisRevocationStore} is exposed as both
 * the token module's RevocationStore port and the common/security
 * RevocationChecker extension point, replacing the no-op checker in the default
 * wiring so the validation filter honours revocation without calling the Auth
 * Service. The actuator readiness probe picks up the Redis health indicator
 * automatically via spring-boot-starter-data-redis auto-configuration.</p>
 */
@Configuration
public class RedisConfig {

    @Bean
    public StringRedisTemplate stringRedisTemplate(RedisConnectionFactory redisConnectionFactory) {
        return new StringRedisTemplate(redisConnectionFactory);
    }

    @Bean
    public RedisRevocationStore revocationStore(StringRedisTemplate stringRedisTemplate,
                                                Clock clock,
                                                AuthMetrics authMetrics) {
        return new RedisRevocationStore(stringRedisTemplate, clock, authMetrics);
    }
}
