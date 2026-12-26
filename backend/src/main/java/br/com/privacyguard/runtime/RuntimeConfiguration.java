package br.com.privacyguard.runtime;

import java.time.Clock;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class RuntimeConfiguration {
    /** One clock for capability time bounds, the activity log and the policy history, so tests can pin time. */
    @Bean
    Clock guardRuntimeClock() {
        return Clock.systemUTC();
    }
}
