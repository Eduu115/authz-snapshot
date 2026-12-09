package io.github.eduu115.authzsnapshot.automock.service;

import io.github.eduu115.authzsnapshot.automock.web.ReportCache;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

@Component
public class RedisReportCache implements ReportCache {

    private final StringRedisTemplate redis;

    public RedisReportCache(StringRedisTemplate redis) {
        this.redis = redis;
    }

    @Override
    public String get(String key) {
        return redis.opsForValue().get(key);
    }
}
