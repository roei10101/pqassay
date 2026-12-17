package example

import org.springframework.boot.autoconfigure.SpringBootApplication
import org.springframework.boot.runApplication
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RestController

@SpringBootApplication
@RestController
class App {
    @GetMapping("/")
    fun hello() = "hello from Kotlin on Java ${Runtime.version()}\n"
}

fun main(args: Array<String>) {
    runApplication<App>(*args)
}
