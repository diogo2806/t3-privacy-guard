package br.com.privacyguard.runtime.testing;

import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.autoconfigure.jackson.JacksonAutoConfiguration;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.ComponentScan;

/**
 * Spring context with the guard runtime module alone (plus Jackson): no web layer, database or security. Tests that
 * start it also prove the module needs nothing from the rest of the application.
 */
@TestConfiguration(proxyBeanMethods = false)
@ComponentScan(basePackages = "br.com.privacyguard.runtime")
@ImportAutoConfiguration(JacksonAutoConfiguration.class)
public class RuntimeModuleContext {}
