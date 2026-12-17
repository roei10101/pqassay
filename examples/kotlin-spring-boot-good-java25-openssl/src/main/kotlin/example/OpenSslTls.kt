package example

import org.apache.catalina.core.OpenSSLLifecycleListener
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory
import org.springframework.boot.web.server.WebServerFactoryCustomizer
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration

/**
 * Makes embedded Tomcat terminate TLS with the system OpenSSL instead of
 * Java's SunJSSE. On Java 25 (LTS) SunJSSE has no post-quantum key
 * exchange; OpenSSL 3.5 offers X25519MLKEM768 by default. Tomcat calls
 * OpenSSL through the foreign function API (tomcat-coyote-ffm), so no
 * native Tomcat library is needed, only libssl.
 */
@Configuration
class OpenSslTls {
    @Bean
    fun useOpenSsl() = WebServerFactoryCustomizer<TomcatServletWebServerFactory> { factory ->
        factory.addServerCustomizers({ server -> server.addLifecycleListener(OpenSSLLifecycleListener()) })
        factory.addConnectorCustomizers({ connector ->
            connector.setProperty(
                "sslImplementationName",
                "org.apache.tomcat.util.net.openssl.panama.OpenSSLImplementation",
            )
        })
    }
}
