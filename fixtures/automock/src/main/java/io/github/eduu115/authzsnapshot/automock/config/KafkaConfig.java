package io.github.eduu115.authzsnapshot.automock.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.kafka.annotation.EnableKafka;

/** Turns on {@code @KafkaListener} processing, which looks the container factory up by name at startup. */
@Configuration
@EnableKafka
public class KafkaConfig {}
